package protocols

import (
	"bytes"
	"crypto/aes"
    "crypto/cipher"
	"crypto/ed25519"
	crand "crypto/rand"
	"crypto/sha256"
	"crypto/hmac"
	"encoding/binary"
	"fmt"
	"log"
	mrand "math/rand"
	"synackspoofer/pkg/models"
	"synackspoofer/pkg/utils"
	"sync"
	"time"

	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/ssh"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// Hardcoded Ed25519 key pair for testing
var (
	// Private key (seed) for Ed25519
	ed25519PrivateKeySeed = []byte{
		0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60,
		0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
		0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19,
		0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60,
	}
)

const maxStreamBufferSize = 64 * 1024 // 64KB limit per session

type SSHSession struct {
    sessionID           string
    lastActivity        time.Time
    lastCommand         string
    lastCommandRecorded bool
    streamBuffer        []byte
    // Handshake data for computing exchange hash
    vC                []byte // Client identification string
    vS                []byte // Server identification string
    iC                []byte // Client KEXINIT payload
    iS                []byte // Server KEXINIT payload
    curve25519Private [32]byte
    curve25519Public  [32]byte
    // Key exchange data
    sharedSecret     []byte    // Shared secret K
    exchangeHash     []byte    // Exchange hash H (also used as session_id)
    encKeyStoC       []byte    // Encryption key (server-to-client)
    macKeyStoC       []byte    // MAC key (server-to-client)
    sequenceNumber   uint32    // Sequence number for MAC
    newkeysExchanged bool      // Flag to indicate newkeys stage completed
}

// SSHHandler implements ProtocolHandler for SSH packets with session management
type SSHHandler struct {
	dbQueue        chan models.TcpPacket
	sessions       map[string]*SSHSession
	sessionsMutex  sync.RWMutex
	sessionTimeout time.Duration
	ed25519Signer  ssh.Signer
	cleanupTicker  *time.Ticker
	stopCleanup    chan bool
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
			vS:           []byte("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1"), // Without \r\n
		}

		// Generate Curve25519 key pair for this session
		privateKey := make([]byte, 32)
		if _, err := crand.Read(privateKey); err != nil {
			log.Printf("Failed to generate Curve25519 private key for session %s: %v", sessionID, err)
		} else {
			copy(session.curve25519Private[:], privateKey)
			if pubKey, err := curve25519.X25519(privateKey, curve25519.Basepoint); err != nil {
				log.Printf("Failed to generate Curve25519 public key for session %s: %v", sessionID, err)
			} else {
				copy(session.curve25519Public[:], pubKey)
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
	ethLayer := originalPacket.Layer(layers.LayerTypeEthernet)
	if ethLayer == nil {
		return nil
	}

	ethernet, ok := ethLayer.(*layers.Ethernet)
	if !ok {
		return nil
	}

	ethResponseLayer := &layers.Ethernet{
		SrcMAC:       ethernet.DstMAC,
		DstMAC:       ethernet.SrcMAC,
		EthernetType: layers.EthernetTypeIPv4,
	}

	ipLayer := &layers.IPv4{
		Version:  4,
		IHL:      5,
		TTL:      64,
		Protocol: layers.IPProtocolTCP,
		SrcIP:    originalIP.DstIP,
		DstIP:    originalIP.SrcIP,
	}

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

	err := gopacket.SerializeLayers(buffer, options, ethResponseLayer, ipLayer, tcpLayer)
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
            session.vC = make([]byte, len(vC))
            copy(session.vC, vC)
            log.Printf("Session %s - Captured V_C: %s", session.sessionID, string(session.vC))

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
	case 98: // SSH_MSG_CHANNEL_DATA - contains actual commands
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
	case 94: // SSH_MSG_CHANNEL_REQUEST - might contain exec requests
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

	ethLayer := originalPacket.Layer(layers.LayerTypeEthernet)
	if ethLayer == nil {
		return nil
	}

	ethernet, ok := ethLayer.(*layers.Ethernet)
	if !ok {
		return nil
	}

	ethResponseLayer := &layers.Ethernet{
		SrcMAC:       ethernet.DstMAC,
		DstMAC:       ethernet.SrcMAC,
		EthernetType: layers.EthernetTypeIPv4,
	}

	ipLayer := &layers.IPv4{
		Version:  4,
		IHL:      5,
		TTL:      64,
		Protocol: layers.IPProtocolTCP,
		SrcIP:    originalIP.DstIP,
		DstIP:    originalIP.SrcIP,
	}

	tcpLayer := &layers.TCP{
		SrcPort: originalTCP.DstPort,
		DstPort: originalTCP.SrcPort,
		Seq:     originalTCP.Ack,
		Ack:     originalTCP.Seq + uint32(len(originalTCP.Payload)),
		PSH:     true,
		ACK:     true,
		Window:  65535,
	}

	tcpLayer.SetNetworkLayerForChecksum(ipLayer)

	buffer := gopacket.NewSerializeBuffer()
	options := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}

	err := gopacket.SerializeLayers(buffer, options, ethResponseLayer, ipLayer, tcpLayer, gopacket.Payload(sshVersion))
	if err != nil {
		log.Printf("Error serializing SSH version response: %v", err)
		return nil
	}

	return buffer.Bytes()
}

func (h *SSHHandler) craftKexInitResponse(originalPacket gopacket.Packet, originalIP *layers.IPv4, originalTCP *layers.TCP, session *SSHSession) []byte {
	// SSH_MSG_KEXINIT (20)
	kexInit := []byte{
		0x14, // Message type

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
	session.iS = make([]byte, len(kexInit))
	copy(session.iS, kexInit)

	// Recalculate payload length
	payloadLength := len(kexInit) // 1 + 16 + (4+28) + (4+11) + (4+10) + (4+10) + (4+13) + (4+13) + (4+4) + (4+4) + 4 + 4 + 1 + 4 = 132 bytes

	// SSH Binary Packet Wrapping
	blockSize := 8
	totalLength := 4 + 1 + payloadLength // packet_length field + padding_length + payload = 4 + 1 + 132 = 137
	paddingLength := blockSize - (totalLength % blockSize)
	if paddingLength < 4 {
		paddingLength += blockSize
	}

	contentLength := 1 + payloadLength + paddingLength // 1 + 132 + 7 = 140
	totalLength = 4 + contentLength                    // 4 + 140 = 144

	packet := make([]byte, totalLength)

	// 4-byte packet_length (excluding itself)
	binary.BigEndian.PutUint32(packet[0:4], uint32(contentLength))

	// 1-byte padding_length
	packet[4] = byte(paddingLength)

	// payload
	copy(packet[5:], kexInit)

	// padding (zero for simplicity)
	paddingStart := 5 + payloadLength
	for i := 0; i < paddingLength; i++ {
		packet[paddingStart+i] = 0x00
	}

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
    case 20: // SSH_MSG_KEXINIT
        session.iC = make([]byte, len(payload)-int(paddingLength)-1)
        copy(session.iC, payload[1:len(payload)-int(paddingLength)])

        response := h.craftKexInitResponse(packet, ip, tcp, session)
        if response != nil {
            packetQueue <- response
        }

    case 30: // SSH2_MSG_KEX_ECDH_INIT
        if len(payload) < 6 {
            return
        }
        clientPublicKeyLength := binary.BigEndian.Uint32(payload[2:6])
        if len(payload) < int(6+clientPublicKeyLength) {
            return
        }
        clientPublicKey := payload[6 : 6+clientPublicKeyLength]
        if len(clientPublicKey) != 32 {
            return
        }

        response := h.craftKexECDHReply(packet, ip, tcp, clientPublicKey, session)
        if response != nil {
            packetQueue <- response
        }

    case 21: // SSH2_MSG_NEWKEYS
        if err := h.computeSessionKeys(session); err != nil {
            log.Printf("Session %s - Failed to compute session keys: %v", session.sessionID, err)
            return
        }
        response := h.craftNewKeysResponse(packet, ip, tcp, session)
        if response != nil {
            session.newkeysExchanged = true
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
    payload := []byte{0x02} // SSH_MSG_IGNORE as a placeholder

    blockSize := 8
    encryptedPortionLength := 1 + len(payload) // padding_length (1) + payload (1)

    // Calculate padding to make encrypted portion a multiple of blockSize
    paddingLength := blockSize - (encryptedPortionLength % blockSize)
    if paddingLength < 4 {
        paddingLength += blockSize
    }
    encryptedPortionLength += paddingLength

    // Ensure the encrypted portion length is a multiple of blockSize
    if (encryptedPortionLength % blockSize) != 0 {
        paddingLength += blockSize - (encryptedPortionLength % blockSize)
        encryptedPortionLength = 1 + len(payload) + paddingLength
    }

    contentLength := encryptedPortionLength
    totalLength := 4 + contentLength

    packet := make([]byte, totalLength)

    binary.BigEndian.PutUint32(packet[0:4], uint32(contentLength))
    packet[4] = byte(paddingLength)
    copy(packet[5:], payload)

    paddingStart := 5 + len(payload)
    if _, err := crand.Read(packet[paddingStart : paddingStart+paddingLength]); err != nil {
        log.Printf("Session %s - Failed to generate random padding: %v", session.sessionID, err)
        return nil
    }

    if session.newkeysExchanged {
        block, err := aes.NewCipher(session.encKeyStoC)
        if err != nil {
            log.Printf("Session %s - Failed to create AES cipher: %v", session.sessionID, err)
            return nil
        }

        iv := make([]byte, 16)
        binary.BigEndian.PutUint64(iv[8:], uint64(session.sequenceNumber))
        stream := cipher.NewCTR(block, iv)
        stream.XORKeyStream(packet[4:4+contentLength], packet[4:4+contentLength])

        mac := hmac.New(sha256.New, session.macKeyStoC)
        binary.Write(mac, binary.BigEndian, session.sequenceNumber)
        mac.Write(packet[:4+contentLength])
        macBytes := mac.Sum(nil)

        finalPacket := append(packet[:4+contentLength], macBytes...)
        session.sequenceNumber++

        return h.craftTCPResponse(originalPacket, originalIP, originalTCP, finalPacket)
    }

    return h.craftTCPResponse(originalPacket, originalIP, originalTCP, packet)
}

// craftTCPResponse creates a TCP response packet using Ethernet and IP headers
func (h *SSHHandler) craftTCPResponse(originalPacket gopacket.Packet, originalIP *layers.IPv4, originalTCP *layers.TCP, sshPayload []byte) []byte {
	ethLayer := originalPacket.Layer(layers.LayerTypeEthernet)
	if ethLayer == nil {
		return nil
	}

	ethernet, ok := ethLayer.(*layers.Ethernet)
	if !ok {
		return nil
	}

	ethResponseLayer := &layers.Ethernet{
		SrcMAC:       ethernet.DstMAC,
		DstMAC:       ethernet.SrcMAC,
		EthernetType: layers.EthernetTypeIPv4,
	}

	ipLayer := &layers.IPv4{
		Version:  4,
		IHL:      5,
		TTL:      64,
		Protocol: layers.IPProtocolTCP,
		SrcIP:    originalIP.DstIP,
		DstIP:    originalIP.SrcIP,
	}

	ackNum := originalTCP.Seq
	if len(originalTCP.Payload) > 0 {
		ackNum += uint32(len(originalTCP.Payload))
	}

	tcpLayer := &layers.TCP{
		SrcPort: originalTCP.DstPort,
		DstPort: originalTCP.SrcPort,
		Seq:     originalTCP.Ack,
		Ack:     ackNum,
		PSH:     len(sshPayload) > 0,
		ACK:     true,
		SYN:     false,
		FIN:     false,
		RST:     false,
		Window:  65535,
	}

	tcpLayer.SetNetworkLayerForChecksum(ipLayer)

	buffer := gopacket.NewSerializeBuffer()
	options := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}

	err := gopacket.SerializeLayers(buffer, options, ethResponseLayer, ipLayer, tcpLayer, gopacket.Payload(sshPayload))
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
    serverPublicKey := make([]byte, 4+32)
    binary.BigEndian.PutUint32(serverPublicKey[0:4], 32)
    copy(serverPublicKey[4:], session.curve25519Public[:])

    // Compute the shared secret K using session-specific private key
    sharedSecret, err := curve25519.X25519(session.curve25519Private[:], clientPublicKey)
    if err != nil {
        log.Printf("Session %s - Failed to compute shared secret K: %v", session.sessionID, err)
        return nil
    }
    session.sharedSecret = make([]byte, len(sharedSecret))
    copy(session.sharedSecret, sharedSecret)

    // Compute the exchange hash H using session-specific handshake data
    vC := session.vC
    vS := session.vS
    iC := session.iC
    iS := session.iS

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
    session.exchangeHash = make([]byte, len(exchangeHash))
    copy(session.exchangeHash, exchangeHash)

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
    payload := []byte{0x1F}
    payload = append(payload, hostKey...)
    payload = append(payload, serverPublicKey...)
    payload = append(payload, sig...)

    // SSH Binary Packet Wrapping (RFC 4253, Section 6)
    blockSize := 8
    totalLength := 4 + 1 + len(payload)
    paddingLength := blockSize - (totalLength % blockSize)
    if paddingLength < 4 {
        paddingLength += blockSize
    }

    contentLength := 1 + len(payload) + paddingLength
    totalLength = 4 + contentLength

    packet := make([]byte, totalLength)

    binary.BigEndian.PutUint32(packet[0:4], uint32(contentLength))
    packet[4] = byte(paddingLength)
    copy(packet[5:], payload)

    paddingStart := 5 + len(payload)
    for i := 0; i < paddingLength; i++ {
        packet[paddingStart+i] = 0x00
    }

    return h.craftTCPResponse(originalPacket, ip, tcp, packet)
}

// computeSessionKeys derives session keys for encryption and MAC
func (h *SSHHandler) computeSessionKeys(session *SSHSession) error {
    if len(session.sharedSecret) == 0 || len(session.exchangeHash) == 0 {
        return fmt.Errorf("session %s - shared secret or exchange hash not set", session.sessionID)
    }

    deriveKey := func(letter byte, length int) []byte {
        hash := sha256.New()
        kBytes := session.sharedSecret
        if kBytes[0]&0x80 != 0 {
            kBytes = append([]byte{0x00}, kBytes...)
        }
        binary.Write(hash, binary.BigEndian, uint32(len(kBytes)))
        hash.Write(kBytes)
        hash.Write(session.exchangeHash)
        hash.Write([]byte{letter})
        hash.Write(session.exchangeHash)
        key := hash.Sum(nil)
        for len(key) < length {
            hash.Reset()
            hash.Write(key)
            key = append(key, hash.Sum(nil)...)
        }
        return key[:length]
    }

    session.encKeyStoC = deriveKey('D', 16)
    session.macKeyStoC = deriveKey('F', 32)
    session.sequenceNumber = 0

    return nil
}

// craftNewKeysResponse creates an SSH2_MSG_NEWKEYS response
func (h *SSHHandler) craftNewKeysResponse(originalPacket gopacket.Packet, originalIP *layers.IPv4, originalTCP *layers.TCP, session *SSHSession) []byte {
    payload := []byte{0x15} // SSH2_MSG_NEWKEYS

    blockSize := 8
    encryptedPortionLength := 1 + len(payload) // padding_length (1) + payload (1)

    paddingLength := blockSize - ((4 + encryptedPortionLength) % blockSize) // Include packet_length in alignment
    if paddingLength < 4 {
        paddingLength += blockSize
    }
    encryptedPortionLength += paddingLength

    contentLength := encryptedPortionLength
    totalLength := 4 + contentLength

    packet := make([]byte, totalLength)

    binary.BigEndian.PutUint32(packet[0:4], uint32(contentLength))
    packet[4] = byte(paddingLength)
    copy(packet[5:], payload)

    paddingStart := 5 + len(payload)
    if _, err := crand.Read(packet[paddingStart : paddingStart+paddingLength]); err != nil {
        log.Printf("Session %s - Failed to generate random padding: %v", session.sessionID, err)
        return nil
    }

    session.newkeysExchanged = true
    return h.craftTCPResponse(originalPacket, originalIP, originalTCP, packet)
}

// Stop cleanup goroutine when handler is no longer needed
func (h *SSHHandler) Stop() {
	if h.cleanupTicker != nil {
		h.cleanupTicker.Stop()
	}
	close(h.stopCleanup)
}
