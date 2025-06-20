package protocols

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hmac"
	crand "crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"log"
	mrand "math/rand"
	"sync"
	"time"

	"synackspoofer/pkg/models"
	"synackspoofer/pkg/utils"

	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/ssh"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// Constants for SSH handler configuration
const (
	maxStreamBufferSize = 64 * 1024 // 64KB limit per session
	blockSize           = 8
	minPaddingLength    = 4
	ed25519SigLength    = 64
	aes128KeyLength     = 16
	sha256KeyLength     = 32
	curve25519KeyLength = 32
)

// SSH message types
const (
	sshMsgIgnore         = 0x02
	sshMsgKexInit        = 0x14
	sshMsgNewKeys        = 0x15
	sshMsgKexECDHInit    = 0x1E
	sshMsgKexECDHReply   = 0x1F
	sshMsgChannelRequest = 0x5E
	sshMsgChannelData    = 0x62
)

// Hardcoded Ed25519 key pair
var ed25519PrivateKeySeed = []byte{
	0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60,
	0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
	0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19,
	0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60,
}

// SSHHandshakeData contains data needed for SSH key exchange
type SSHHandshakeData struct {
	vC []byte // Client identification string
	vS []byte // Server identification string
	iC []byte // Client KEXINIT payload
	iS []byte // Server KEXINIT payload
}

// SSHCryptoData contains cryptographic keys and state
type SSHCryptoData struct {
	curve25519Private [curve25519KeyLength]byte
	curve25519Public  [curve25519KeyLength]byte
	sharedSecret      []byte // Shared secret K
	exchangeHash      []byte // Exchange hash H (also used as session_id)
	encKeyStoC        []byte // Encryption key (server-to-client)
	macKeyStoC        []byte // MAC key (server-to-client)
	sequenceNumber    uint32 // Sequence number for MAC
	newkeysExchanged  bool   // Flag to indicate newkeys stage completed
}

// SSHSession represents an individual SSH connection session
type SSHSession struct {
	sessionID           string
	lastActivity        time.Time
	lastCommand         string
	lastCommandRecorded bool
	streamBuffer        []byte
	handshake           SSHHandshakeData
	crypto              SSHCryptoData
}

// SSHHandler implements ProtocolHandler for SSH packets with session management.
// It maintains SSH sessions, handles SSH handshake protocols, and extracts commands
// from encrypted SSH traffic. The handler supports:
// - SSH version negotiation
// - Key exchange (Curve25519 with Ed25519 host keys)
// - Command extraction from channel data
// - Session management with configurable timeouts
type SSHHandler struct {
	dbQueue        chan models.TcpPacket  // Queue for database storage
	sessions       map[string]*SSHSession // Active SSH sessions
	sessionsMutex  sync.RWMutex           // Protects sessions map
	sessionTimeout time.Duration          // Session inactivity timeout
	ed25519Signer  ssh.Signer             // Ed25519 signer for host key authentication
	cleanupTicker  *time.Ticker           // Timer for cleaning up expired sessions
	stopCleanup    chan bool              // Channel to stop cleanup goroutine
}

// NewSSHHandler creates a new SSH handler with configurable session timeout
func NewSSHHandler(dbQueue chan models.TcpPacket, timeout time.Duration) *SSHHandler {
	// Adjust cleanup ticker frequency based on timeout duration
	cleanupInterval := timeout / 2
	if cleanupInterval > 5*time.Minute {
		cleanupInterval = 5 * time.Minute
	}
	if cleanupInterval < 1*time.Second {
		cleanupInterval = 1 * time.Second
	}

	h := &SSHHandler{
		dbQueue:        dbQueue,
		sessions:       make(map[string]*SSHSession),
		sessionTimeout: timeout,
		cleanupTicker:  time.NewTicker(cleanupInterval),
		stopCleanup:    make(chan bool),
	}

	// Initialize Ed25519 signer from the hardcoded private key seed
	_, priv, err := ed25519.GenerateKey(bytes.NewReader(ed25519PrivateKeySeed))
	if err != nil {
		log.Printf("Failed to generate Ed25519 key pair: %v", err)
		return h
	}
	h.ed25519Signer, err = ssh.NewSignerFromKey(priv)
	if err != nil {
		log.Printf("Failed to create Ed25519 SSH signer: %v", err)
		return h
	}

	// Start cleanup goroutine
	go h.cleanupExpiredSessions()

	return h
}

// getSessionID creates a unique identifier for an SSH session
func (h *SSHHandler) getSessionID(srcIP, dstIP string, srcPort, dstPort uint16) string {
	return fmt.Sprintf("%s:%d->%s:%d", srcIP, srcPort, dstIP, dstPort)
}

// getOrCreateSession retrieves or creates a session for the given connection
func (h *SSHHandler) getOrCreateSession(sessionID string) *SSHSession {
	h.sessionsMutex.Lock()
	defer h.sessionsMutex.Unlock()

	session, exists := h.sessions[sessionID]
	if !exists {
		session = &SSHSession{
			sessionID:    sessionID,
			lastActivity: time.Now(),
			streamBuffer: make([]byte, 0),
		}
		session.handshake.vS = []byte("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1") // Without \r\n

		// Generate Curve25519 key pair for this session
		privateKey := make([]byte, curve25519KeyLength)
		if _, err := crand.Read(privateKey); err != nil {
			log.Printf("Failed to generate Curve25519 private key for session %s: %v", sessionID, err)
		} else {
			copy(session.crypto.curve25519Private[:], privateKey)
			if pubKey, err := curve25519.X25519(privateKey, curve25519.Basepoint); err != nil {
				log.Printf("Failed to generate Curve25519 public key for session %s: %v", sessionID, err)
			} else {
				copy(session.crypto.curve25519Public[:], pubKey)
			}
		}

		h.sessions[sessionID] = session
		log.Printf("Created new SSH session: %s", sessionID)
	} else {
		session.lastActivity = time.Now()
	}

	return session
}

// cleanupExpiredSessions removes sessions that have exceeded the timeout
func (h *SSHHandler) cleanupExpiredSessions() {
	for {
		select {
		case <-h.cleanupTicker.C:
			h.sessionsMutex.Lock()
			now := time.Now()
			for sessionID, session := range h.sessions {
				if now.Sub(session.lastActivity) > h.sessionTimeout {
					delete(h.sessions, sessionID)
					log.Printf("Removed expired SSH session: %s (inactive for %v)", sessionID, now.Sub(session.lastActivity))
				}
			}
			h.sessionsMutex.Unlock()
		case <-h.stopCleanup:
			return
		}
	}
}

// HandlePacket processes SSH packets and crafts responses
func (h *SSHHandler) HandlePacket(packet gopacket.Packet, packetQueue chan []byte) error {
	tcpLayer := packet.Layer(layers.LayerTypeTCP)
	if tcpLayer == nil {
		return nil
	}

	tcp, ok := tcpLayer.(*layers.TCP)
	if !ok {
		return nil
	}

	ipLayer := packet.Layer(layers.LayerTypeIPv4)
	if ipLayer == nil {
		return nil
	}

	ip, ok := ipLayer.(*layers.IPv4)
	if !ok {
		return nil
	}

	sessionID := h.getSessionID(ip.SrcIP.String(), ip.DstIP.String(), uint16(tcp.SrcPort), uint16(tcp.DstPort))

	// Handle SYN packets (initial connection attempt)
	if tcp.SYN && !tcp.ACK {
		response := h.craftSynAckResponse(packet, ip, tcp)
		if response == nil {
			return fmt.Errorf("failed to craft SYN-ACK response")
		}
		packetQueue <- response
		return nil

	} else if tcp.ACK && len(tcp.Payload) > 0 {
		session := h.getOrCreateSession(sessionID)
		h.handleSSHDataFromACK(packet, ip, tcp, packetQueue, session)
	}

	return nil
}

// craftSynAckResponse creates a SYN-ACK response with proper MAC addresses
func (h *SSHHandler) craftSynAckResponse(originalPacket gopacket.Packet, originalIP *layers.IPv4, originalTCP *layers.TCP) []byte {
	ethernet, _, _, err := h.validatePacketLayers(originalPacket)
	if err != nil {
		return nil
	}

	ethResponseLayer := h.createEthernetResponse(ethernet)
	ipLayer := h.createIPResponse(originalIP)

	tcpLayer := &layers.TCP{
		SrcPort: originalTCP.DstPort,
		DstPort: originalTCP.SrcPort,
		Seq:     mrand.Uint32(),
		Ack:     originalTCP.Seq + 1,
		SYN:     true,
		ACK:     true,
		Window:  65535,
	}

	tcpLayer.SetNetworkLayerForChecksum(ipLayer)

	buffer := gopacket.NewSerializeBuffer()
	options := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}

	err = gopacket.SerializeLayers(buffer, options, ethResponseLayer, ipLayer, tcpLayer)
	if err != nil {
		log.Printf("Error serializing SYN-ACK packet: %v", err)
		return nil
	}

	return buffer.Bytes()
}

// handleSSHDataFromACK handles ACK packets with SSH payload for a specific session
func (h *SSHHandler) handleSSHDataFromACK(packet gopacket.Packet, ip *layers.IPv4, tcp *layers.TCP, packetQueue chan []byte, session *SSHSession) {
	payload := tcp.Payload

	if len(payload) > 0 {
		// Handle SSH version exchange
		if bytes.HasPrefix(payload, []byte("SSH-")) {
			vC := bytes.TrimSuffix(payload, []byte("\r\n"))
			session.handshake.vC = make([]byte, len(vC))
			copy(session.handshake.vC, vC)
			log.Printf("Session %s - Captured V_C: %s", session.sessionID, string(session.handshake.vC))

			versionResponse := h.craftSSHVersionResponse(packet, ip, tcp)
			if versionResponse != nil {
				packetQueue <- versionResponse
			}
			return
		}

		// Handle SSH binary protocol messages with stream reassembly
		if len(payload) >= 4 {
			// Check if appending the new payload would exceed the buffer limit
			if len(session.streamBuffer)+len(payload) > maxStreamBufferSize {
				// Reset the buffer (discard old data)
				log.Printf("Session %s - Stream buffer exceeded %d bytes, resetting buffer", session.sessionID, maxStreamBufferSize)
				session.streamBuffer = make([]byte, 0)
			}
			session.streamBuffer = append(session.streamBuffer, payload...)

			// Parse complete SSH packets from the buffer
			for len(session.streamBuffer) >= 4 {
				packetLength := binary.BigEndian.Uint32(session.streamBuffer[0:4])
				expectedTotalLength := int(packetLength) + 4

				// Add a sanity check for packetLength to prevent excessive allocation
				if packetLength > uint32(maxStreamBufferSize) {
					log.Printf("Session %s - Packet length %d exceeds max allowed %d, resetting buffer", session.sessionID, packetLength, maxStreamBufferSize)
					session.streamBuffer = make([]byte, 0)
					break
				}

				if len(session.streamBuffer) >= expectedTotalLength {
					// We have a complete SSH packet
					completePacket := session.streamBuffer[:expectedTotalLength]
					sshMessage := completePacket[4:]

					// Process the complete SSH message
					h.extractAndRecordSSHCommands(ip, tcp, sshMessage, session)
					h.parseSSHMessage(packet, sshMessage, ip, tcp, packetQueue, session)

					// Remove the processed packet from buffer
					session.streamBuffer = session.streamBuffer[expectedTotalLength:]
				} else {
					// Incomplete packet, wait for more data
					break
				}
			}
		}
	}
}

// extractAndRecordSSHCommands extracts SSH commands from packets and saves them to database
func (h *SSHHandler) extractAndRecordSSHCommands(ip *layers.IPv4, tcp *layers.TCP, sshPayload []byte, session *SSHSession) {
	if len(sshPayload) < 1 {
		return
	}

	messageType := sshPayload[0]

	switch messageType {
	case sshMsgChannelData: // SSH_MSG_CHANNEL_DATA - contains actual commands
		h.handleChannelData(ip, tcp, sshPayload, session)
	case sshMsgChannelRequest: // SSH_MSG_CHANNEL_REQUEST - might contain exec requests
		h.handleChannelRequest(ip, tcp, sshPayload, session)
	}
}

// handleChannelData processes SSH_MSG_CHANNEL_DATA messages
func (h *SSHHandler) handleChannelData(ip *layers.IPv4, tcp *layers.TCP, sshPayload []byte, session *SSHSession) {
	if len(sshPayload) >= 9 {
		dataLength := binary.BigEndian.Uint32(sshPayload[5:9])

		if len(sshPayload) >= int(9+dataLength) {
			commandData := string(sshPayload[9 : 9+dataLength])

			if h.isValidCommand(commandData) {
				h.saveSSHPacketToDatabase(ip, tcp, commandData, session)
				log.Printf("[SSH Command] Session %s: %s -> %s: %s", session.sessionID, ip.SrcIP.String(), ip.DstIP.String(), commandData)
			}
		}
	}
}

// handleChannelRequest processes SSH_MSG_CHANNEL_REQUEST messages
func (h *SSHHandler) handleChannelRequest(ip *layers.IPv4, tcp *layers.TCP, sshPayload []byte, session *SSHSession) {
	if len(sshPayload) >= 13 {
		requestTypeLength := binary.BigEndian.Uint32(sshPayload[5:9])

		if len(sshPayload) >= int(9+requestTypeLength) {
			requestType := string(sshPayload[9 : 9+requestTypeLength])

			if requestType == "exec" {
				commandStart := 9 + requestTypeLength + 1

				if len(sshPayload) >= int(commandStart+4) {
					commandLength := binary.BigEndian.Uint32(sshPayload[commandStart : commandStart+4])

					if len(sshPayload) >= int(commandStart+4+commandLength) {
						command := string(sshPayload[commandStart+4 : commandStart+4+commandLength])
						h.saveSSHPacketToDatabase(ip, tcp, command, session)
						log.Printf("[SSH Exec] Session %s: %s -> %s: %s", session.sessionID, ip.SrcIP.String(), ip.DstIP.String(), command)
					}
				}
			}
		}
	}
}

// isValidCommand checks if the extracted data looks like a valid command
func (h *SSHHandler) isValidCommand(data string) bool {
	if len(data) == 0 || len(data) > 1000 {
		return false
	}

	printableChars := 0
	for _, char := range data {
		if char >= 32 && char <= 126 {
			printableChars++
		}
	}

	return float64(printableChars)/float64(len(data)) > 0.7
}

// saveSSHPacketToDatabase saves the actual SSH packet with extracted command to database
func (h *SSHHandler) saveSSHPacketToDatabase(ip *layers.IPv4, tcp *layers.TCP, command string, session *SSHSession) {
	if h.dbQueue != nil {
		tcppacket := models.TcpPacket{
			IpPacket: models.IpPacket{
				Packet: models.Packet{
					Timestamp: time.Now().UnixNano() / 1000000,
				},
				SrcIP:      utils.Ip2int(ip.SrcIP),
				DstIP:      utils.Ip2int(ip.DstIP),
				Protocol:   uint8(ip.Protocol),
				IHL:        ip.IHL,
				TOS:        ip.TOS,
				Length:     ip.Length,
				IpId:       ip.Id,
				Flags:      uint8(ip.Flags),
				FragOffset: ip.FragOffset,
				TTL:        ip.TTL,
				Checksum:   ip.Checksum,
			},
			SrcPort:     uint16(tcp.SrcPort),
			DstPort:     uint16(tcp.DstPort),
			Seq:         tcp.Seq,
			Ack:         tcp.Ack,
			DataOffset:  tcp.DataOffset,
			SYN:         tcp.SYN,
			ACK:         tcp.ACK,
			RST:         tcp.RST,
			FIN:         tcp.FIN,
			PSH:         tcp.PSH,
			URG:         tcp.URG,
			ECE:         tcp.ECE,
			CWR:         tcp.CWR,
			NS:          tcp.NS,
			Window:      tcp.Window,
			TCPChecksum: tcp.Checksum,
			Urgent:      tcp.Urgent,
			Payload:     command,
		}

		h.dbQueue <- tcppacket

		session.lastCommand = command
		session.lastCommandRecorded = true
	}
}

// GetLastRecordedCommand retrieves the last command recorded by the handler for any session
func (h *SSHHandler) GetLastRecordedCommand() (string, bool) {
	h.sessionsMutex.RLock()
	defer h.sessionsMutex.RUnlock()

	for _, session := range h.sessions {
		if session.lastCommandRecorded {
			return session.lastCommand, true
		}
	}
	return "", false
}

// GetLastRecordedCommandForSession retrieves the last command for a specific session
func (h *SSHHandler) GetLastRecordedCommandForSession(sessionID string) (string, bool) {
	h.sessionsMutex.RLock()
	defer h.sessionsMutex.RUnlock()

	if session, exists := h.sessions[sessionID]; exists {
		return session.lastCommand, session.lastCommandRecorded
	}

	return "", false
}

// craftSSHVersionResponse creates SSH version response with proper MAC addresses
func (h *SSHHandler) craftSSHVersionResponse(originalPacket gopacket.Packet, originalIP *layers.IPv4, originalTCP *layers.TCP) []byte {
	sshVersion := "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1\r\n"

	ethernet, _, _, err := h.validatePacketLayers(originalPacket)
	if err != nil {
		return nil
	}

	ethResponseLayer := h.createEthernetResponse(ethernet)
	ipLayer := h.createIPResponse(originalIP)
	tcpLayer := h.createBaseTCPResponse(originalTCP, len(sshVersion))

	tcpLayer.SetNetworkLayerForChecksum(ipLayer)

	buffer := gopacket.NewSerializeBuffer()
	options := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}

	err = gopacket.SerializeLayers(buffer, options, ethResponseLayer, ipLayer, tcpLayer, gopacket.Payload(sshVersion))
	if err != nil {
		log.Printf("Error serializing SSH version response: %v", err)
		return nil
	}

	return buffer.Bytes()
}

func (h *SSHHandler) craftKexInitResponse(originalPacket gopacket.Packet, originalIP *layers.IPv4, originalTCP *layers.TCP, session *SSHSession) []byte {
	// SSH_MSG_KEXINIT (20)
	kexInit := []byte{
		sshMsgKexInit, // Message type

		// 16-byte random cookie
		0x01, 0x02, 0x03, 0x04,
		0x05, 0x06, 0x07, 0x08,
		0x09, 0x0A, 0x0B, 0x0C,
		0x0D, 0x0E, 0x0F, 0x10,

		// KEX algorithms: "curve25519-sha256@libssh.org" (28 bytes)
		0x00, 0x00, 0x00, 0x1C,
		'c', 'u', 'r', 'v', 'e', '2', '5', '5', '1', '9', '-', 's', 'h', 'a', '2', '5', '6',
		'@', 'l', 'i', 'b', 's', 's', 'h', '.', 'o', 'r', 'g',

		// Host key algorithms: "ssh-ed25519" (11 bytes)
		0x00, 0x00, 0x00, 0x0B,
		's', 's', 'h', '-', 'e', 'd', '2', '5', '5', '1', '9',

		// Encryption client-to-server: "aes128-ctr" (10 bytes)
		0x00, 0x00, 0x00, 0x0A,
		'a', 'e', 's', '1', '2', '8', '-', 'c', 't', 'r',

		// Encryption server-to-client: "aes128-ctr" (10 bytes)
		0x00, 0x00, 0x00, 0x0A,
		'a', 'e', 's', '1', '2', '8', '-', 'c', 't', 'r',

		// MAC client-to-server: "hmac-sha2-256" (13 bytes)
		0x00, 0x00, 0x00, 0x0D,
		'h', 'm', 'a', 'c', '-', 's', 'h', 'a', '2', '-', '2', '5', '6',

		// MAC server-to-client: "hmac-sha2-256" (13 bytes)
		0x00, 0x00, 0x00, 0x0D,
		'h', 'm', 'a', 'c', '-', 's', 'h', 'a', '2', '-', '2', '5', '6',

		// Compression client-to-server: "none" (4 bytes)
		0x00, 0x00, 0x00, 0x04,
		'n', 'o', 'n', 'e',

		// Compression server-to-client: "none" (4 bytes)
		0x00, 0x00, 0x00, 0x04,
		'n', 'o', 'n', 'e',

		// Languages client-to-server: (empty)
		0x00, 0x00, 0x00, 0x00,

		// Languages server-to-client: (empty)
		0x00, 0x00, 0x00, 0x00,

		// First KEX packet follows: false (0)
		0x00,

		// Reserved: 4 bytes
		0x00, 0x00, 0x00, 0x00,
	}

	// Capture I_S (server KEXINIT payload)
	session.handshake.iS = make([]byte, len(kexInit))
	copy(session.handshake.iS, kexInit)

	packet := h.wrapSSHPacket(kexInit)

	return h.craftTCPResponse(originalPacket, originalIP, originalTCP, packet)
}

func (h *SSHHandler) parseSSHMessage(packet gopacket.Packet, payload []byte, ip *layers.IPv4, tcp *layers.TCP, packetQueue chan []byte, session *SSHSession) {
	if len(payload) < 2 {
		return
	}

	paddingLength := payload[0]
	messageType := payload[1]

	expectedContentLength := len(payload) - int(paddingLength)
	if expectedContentLength < 1 {
		return
	}

	switch messageType {
	case sshMsgKexInit: // initial key exchange message
		session.handshake.iC = make([]byte, len(payload)-int(paddingLength)-1)
		copy(session.handshake.iC, payload[1:len(payload)-int(paddingLength)])

		response := h.craftKexInitResponse(packet, ip, tcp, session)
		if response != nil {
			packetQueue <- response
		}

	case sshMsgKexECDHInit: // client initiates ECDH key exchange
		if len(payload) < 6 {
			return
		}
		clientPublicKeyLength := binary.BigEndian.Uint32(payload[2:6])
		if len(payload) < int(6+clientPublicKeyLength) {
			return
		}
		clientPublicKey := payload[6 : 6+clientPublicKeyLength]
		if len(clientPublicKey) != curve25519KeyLength {
			return
		}

		response := h.craftKexECDHReply(packet, ip, tcp, clientPublicKey, session)
		if response != nil {
			packetQueue <- response
		}

	case sshMsgNewKeys: // new keys exchange message
		if err := h.computeSessionKeys(session); err != nil {
			log.Printf("Session %s - Failed to compute session keys: %v", session.sessionID, err)
			return
		}
		response := h.craftNewKeysResponse(packet, ip, tcp, session)
		if response != nil {
			session.crypto.newkeysExchanged = true
			packetQueue <- response
		}

	default:
		response := h.craftGenericSSHResponse(packet, ip, tcp, session)
		if response != nil {
			packetQueue <- response
		}
	}
}

// craftGenericSSHResponse creates generic SSH responses
func (h *SSHHandler) craftGenericSSHResponse(originalPacket gopacket.Packet, originalIP *layers.IPv4, originalTCP *layers.TCP, session *SSHSession) []byte {
	payload := []byte{sshMsgIgnore} // SSH_MSG_IGNORE as a placeholder

	packet := h.wrapSSHPacket(payload)

	if session.crypto.newkeysExchanged {
		encryptedPacket := h.encryptSSHPacket(packet, session)
		if encryptedPacket == nil {
			return nil
		}

		return h.craftTCPResponse(originalPacket, originalIP, originalTCP, encryptedPacket)
	}

	return h.craftTCPResponse(originalPacket, originalIP, originalTCP, packet)
}

// craftTCPResponse creates a TCP response packet using Ethernet and IP headers
func (h *SSHHandler) craftTCPResponse(originalPacket gopacket.Packet, originalIP *layers.IPv4, originalTCP *layers.TCP, sshPayload []byte) []byte {
	ethernet, _, _, err := h.validatePacketLayers(originalPacket)
	if err != nil {
		return nil
	}

	ethResponseLayer := h.createEthernetResponse(ethernet)
	ipLayer := h.createIPResponse(originalIP)
	tcpLayer := h.createBaseTCPResponse(originalTCP, len(sshPayload))

	tcpLayer.SetNetworkLayerForChecksum(ipLayer)

	buffer := gopacket.NewSerializeBuffer()
	options := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}

	err = gopacket.SerializeLayers(buffer, options, ethResponseLayer, ipLayer, tcpLayer, gopacket.Payload(sshPayload))
	if err != nil {
		log.Printf("Error serializing TCP response: %v", err)
		return nil
	}

	return buffer.Bytes()
}

func (h *SSHHandler) craftKexECDHReply(originalPacket gopacket.Packet, ip *layers.IPv4, tcp *layers.TCP, clientPublicKey []byte, session *SSHSession) []byte {
	// Host key (K_S): Use the public key from the signer
	// Format: string [ "ssh-ed25519" (string) + public key (string) ]
	hostPublicKey := h.ed25519Signer.PublicKey()
	hostKeyBytes := hostPublicKey.Marshal()
	hostKey := make([]byte, 4+len(hostKeyBytes))
	binary.BigEndian.PutUint32(hostKey[0:4], uint32(len(hostKeyBytes)))
	copy(hostKey[4:], hostKeyBytes)

	// Server's ephemeral public key (Q_S, Curve25519) - use session-specific key
	serverPublicKey := make([]byte, 4+curve25519KeyLength)
	binary.BigEndian.PutUint32(serverPublicKey[0:4], curve25519KeyLength)
	copy(serverPublicKey[4:], session.crypto.curve25519Public[:])

	// Compute the shared secret K using session-specific private key
	sharedSecret, err := curve25519.X25519(session.crypto.curve25519Private[:], clientPublicKey)
	if err != nil {
		log.Printf("Session %s - Failed to compute shared secret K: %v", session.sessionID, err)
		return nil
	}
	session.crypto.sharedSecret = make([]byte, len(sharedSecret))
	copy(session.crypto.sharedSecret, sharedSecret)

	// Compute the exchange hash H using session-specific handshake data
	vC := session.handshake.vC
	vS := session.handshake.vS
	iC := session.handshake.iC
	iS := session.handshake.iS

	if len(vC) == 0 || len(vS) == 0 || len(iC) == 0 || len(iS) == 0 {
		log.Printf("Session %s - Missing handshake data: V_C=%v, V_S=%v, I_C=%v, I_S=%v", session.sessionID, vC, vS, iC, iS)
		return nil
	}

	hash := sha256.New()
	// V_C (string)
	binary.Write(hash, binary.BigEndian, uint32(len(vC)))
	hash.Write(vC)
	// V_S (string)
	binary.Write(hash, binary.BigEndian, uint32(len(vS)))
	hash.Write(vS)
	// I_C (string)
	binary.Write(hash, binary.BigEndian, uint32(len(iC)))
	hash.Write(iC)
	// I_S (string)
	binary.Write(hash, binary.BigEndian, uint32(len(iS)))
	hash.Write(iS)
	// K_S (string, already serialized)
	hash.Write(hostKey)
	// Q_C (string)
	binary.Write(hash, binary.BigEndian, uint32(len(clientPublicKey)))
	hash.Write(clientPublicKey)
	// Q_S (string, already serialized)
	hash.Write(serverPublicKey)
	// K (mpint)
	kBytes := sharedSecret
	if kBytes[0]&0x80 != 0 {
		kBytes = append([]byte{0x00}, kBytes...)
	}
	binary.Write(hash, binary.BigEndian, uint32(len(kBytes)))
	hash.Write(kBytes)

	exchangeHash := hash.Sum(nil)
	session.crypto.exchangeHash = make([]byte, len(exchangeHash))
	copy(session.crypto.exchangeHash, exchangeHash)

	// Sign the exchange hash with the precomputed Ed25519 signer
	signature, err := h.ed25519Signer.Sign(crand.Reader, exchangeHash)
	if err != nil {
		log.Printf("Session %s - Failed to sign exchange hash: %v", session.sessionID, err)
		return nil
	}

	// Serialize the signature for SSH2_MSG_KEX_ECDH_REPLY
	algorithmName := "ssh-ed25519"
	rawSignature := signature.Blob[len(signature.Blob)-64:] // Ed25519 signature is 64 bytes

	sigField := make([]byte, 0)
	algBytes := []byte(algorithmName)
	algLength := make([]byte, 4)
	binary.BigEndian.PutUint32(algLength, uint32(len(algBytes)))
	sigField = append(sigField, algLength...)
	sigField = append(sigField, algBytes...)

	rawSigLength := make([]byte, 4)
	binary.BigEndian.PutUint32(rawSigLength, 64)
	sigField = append(sigField, rawSigLength...)
	sigField = append(sigField, rawSignature...)

	sig := make([]byte, 4+len(sigField))
	binary.BigEndian.PutUint32(sig[0:4], uint32(len(sigField)))
	copy(sig[4:], sigField)

	// Construct the payload for SSH2_MSG_KEX_ECDH_REPLY (type 31)
	payload := []byte{sshMsgKexECDHReply}
	payload = append(payload, hostKey...)
	payload = append(payload, serverPublicKey...)
	payload = append(payload, sig...)

	packet := h.wrapSSHPacket(payload)
	return h.craftTCPResponse(originalPacket, ip, tcp, packet)
}

// encryptSSHPacket encrypts an SSH packet using the session's keys
func (h *SSHHandler) encryptSSHPacket(packet []byte, session *SSHSession) []byte {
	if len(packet) < 4 {
		return nil
	}

	contentLength := binary.BigEndian.Uint32(packet[0:4])

	block, err := aes.NewCipher(session.crypto.encKeyStoC)
	if err != nil {
		log.Printf("Session %s - Failed to create AES cipher: %v", session.sessionID, err)
		return nil
	}

	iv := make([]byte, 16)
	binary.BigEndian.PutUint64(iv[8:], uint64(session.crypto.sequenceNumber))
	stream := cipher.NewCTR(block, iv)
	stream.XORKeyStream(packet[4:4+contentLength], packet[4:4+contentLength])

	mac := hmac.New(sha256.New, session.crypto.macKeyStoC)
	binary.Write(mac, binary.BigEndian, session.crypto.sequenceNumber)
	mac.Write(packet[:4+contentLength])
	macBytes := mac.Sum(nil)

	finalPacket := append(packet[:4+contentLength], macBytes...)
	session.crypto.sequenceNumber++

	return finalPacket
}

// computeSessionKeys derives session keys for encryption and MAC
func (h *SSHHandler) computeSessionKeys(session *SSHSession) error {
	if len(session.crypto.sharedSecret) == 0 || len(session.crypto.exchangeHash) == 0 {
		return fmt.Errorf("session %s - shared secret or exchange hash not set", session.sessionID)
	}

	deriveKey := func(letter byte, length int) []byte {
		hash := sha256.New()

		kBytes := session.crypto.sharedSecret
		if kBytes[0]&0x80 != 0 {
			kBytes = append([]byte{0x00}, kBytes...)
		}

		binary.Write(hash, binary.BigEndian, uint32(len(kBytes)))
		hash.Write(kBytes)
		hash.Write(session.crypto.exchangeHash)
		hash.Write([]byte{letter})
		hash.Write(session.crypto.exchangeHash)

		key := hash.Sum(nil)
		for len(key) < length {
			hash.Reset()
			hash.Write(key)
			key = append(key, hash.Sum(nil)...)
		}

		return key[:length]
	}

	session.crypto.encKeyStoC = deriveKey('D', aes128KeyLength)
	session.crypto.macKeyStoC = deriveKey('F', sha256KeyLength)
	session.crypto.sequenceNumber = 0

	return nil
}

// craftNewKeysResponse creates an SSH2_MSG_NEWKEYS response
func (h *SSHHandler) craftNewKeysResponse(originalPacket gopacket.Packet, originalIP *layers.IPv4, originalTCP *layers.TCP, session *SSHSession) []byte {
	payload := []byte{sshMsgNewKeys} // SSH2_MSG_NEWKEYS

	packet := h.wrapSSHPacket(payload)
	session.crypto.newkeysExchanged = true
	return h.craftTCPResponse(originalPacket, originalIP, originalTCP, packet)
}

// Stop cleanup goroutine when handler is no longer needed
func (h *SSHHandler) Stop() {
	if h.cleanupTicker != nil {
		h.cleanupTicker.Stop()
	}

	close(h.stopCleanup)
}

// validatePacketLayers validates that a packet has the required Ethernet and IP layers
func (h *SSHHandler) validatePacketLayers(packet gopacket.Packet) (*layers.Ethernet, *layers.IPv4, *layers.TCP, error) {
	ethLayer := packet.Layer(layers.LayerTypeEthernet)
	if ethLayer == nil {
		return nil, nil, nil, fmt.Errorf("missing Ethernet layer")
	}

	ethernet, ok := ethLayer.(*layers.Ethernet)
	if !ok {
		return nil, nil, nil, fmt.Errorf("invalid Ethernet layer")
	}

	ipLayer := packet.Layer(layers.LayerTypeIPv4)
	if ipLayer == nil {
		return nil, nil, nil, fmt.Errorf("missing IPv4 layer")
	}

	ip, ok := ipLayer.(*layers.IPv4)
	if !ok {
		return nil, nil, nil, fmt.Errorf("invalid IPv4 layer")
	}

	tcpLayer := packet.Layer(layers.LayerTypeTCP)
	if tcpLayer == nil {
		return nil, nil, nil, fmt.Errorf("missing TCP layer")
	}

	tcp, ok := tcpLayer.(*layers.TCP)
	if !ok {
		return nil, nil, nil, fmt.Errorf("invalid TCP layer")
	}

	return ethernet, ip, tcp, nil
}

// createEthernetResponse creates a response Ethernet frame with swapped MAC addresses
func (h *SSHHandler) createEthernetResponse(originalEthernet *layers.Ethernet) *layers.Ethernet {
	return &layers.Ethernet{
		SrcMAC:       originalEthernet.DstMAC,
		DstMAC:       originalEthernet.SrcMAC,
		EthernetType: layers.EthernetTypeIPv4,
	}
}

// createIPResponse creates a response IP header with swapped addresses
func (h *SSHHandler) createIPResponse(originalIP *layers.IPv4) *layers.IPv4 {
	return &layers.IPv4{
		Version:  4,
		IHL:      5,
		TTL:      64,
		Protocol: layers.IPProtocolTCP,
		SrcIP:    originalIP.DstIP,
		DstIP:    originalIP.SrcIP,
	}
}

// createBaseTCPResponse creates a base TCP response with swapped ports
func (h *SSHHandler) createBaseTCPResponse(originalTCP *layers.TCP, payloadLen int) *layers.TCP {
	ackNum := originalTCP.Seq
	if len(originalTCP.Payload) > 0 {
		ackNum += uint32(len(originalTCP.Payload))
	}

	return &layers.TCP{
		SrcPort: originalTCP.DstPort,
		DstPort: originalTCP.SrcPort,
		Seq:     originalTCP.Ack,
		Ack:     ackNum,
		PSH:     payloadLen > 0,
		ACK:     true,
		Window:  65535,
	}
}

// calculatePadding calculates SSH packet padding length
func (h *SSHHandler) calculatePadding(contentLength int) int {
	paddingLength := blockSize - (contentLength % blockSize)
	if paddingLength < minPaddingLength {
		paddingLength += blockSize
	}
	return paddingLength
}

// wrapSSHPacket wraps payload in SSH binary packet format
func (h *SSHHandler) wrapSSHPacket(payload []byte) []byte {
	contentLength := 1 + len(payload)                      // padding_length (1) + payload
	paddingLength := h.calculatePadding(4 + contentLength) // Include packet_length in alignment
	contentLength += paddingLength
	totalLength := 4 + contentLength

	packet := make([]byte, totalLength)
	binary.BigEndian.PutUint32(packet[0:4], uint32(contentLength))
	packet[4] = byte(paddingLength)
	copy(packet[5:], payload)

	// Generate random padding
	paddingStart := 5 + len(payload)
	if _, err := crand.Read(packet[paddingStart : paddingStart+paddingLength]); err != nil {
		// Fallback to zero padding if random generation fails
		for i := 0; i < paddingLength; i++ {
			packet[paddingStart+i] = 0x00
		}
	}

	return packet
}
