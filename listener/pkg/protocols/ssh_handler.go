package protocols

import (
	"bytes"
	"crypto/ed25519"
	crand "crypto/rand"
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

// SSHHandler implements ProtocolHandler for SSH packets
type SSHHandler struct {
    dbQueue             chan models.TcpPacket
    lastCommand         string
    lastCommandRecorded bool
    lastCommandMutex    sync.Mutex
    streamBuffers       map[string][]byte
    streamMutex         sync.Mutex
    curve25519Private   [32]byte
    curve25519Public    [32]byte
    ed25519Signer       ssh.Signer
}

// NewSSHHandler creates a new SSH handler for packet-level processing
func NewSSHHandler(dbQueue chan models.TcpPacket) *SSHHandler {
    h := &SSHHandler{
        dbQueue:       dbQueue,
        streamBuffers: make(map[string][]byte),
    }
    // Generate Curve25519 key pair for this session
    privateKey := make([]byte, 32)
    if _, err := crand.Read(privateKey); err != nil {
        log.Printf("Failed to generate Curve25519 private key: %v", err)
        return h
    }
    copy(h.curve25519Private[:], privateKey)
    if pubKey, err := curve25519.X25519(privateKey, curve25519.Basepoint); err != nil {
        log.Printf("Failed to generate Curve25519 public key: %v", err)
        return h
    } else {
        copy(h.curve25519Public[:], pubKey)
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

    return h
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

	// Handle SYN packets (initial connection attempt)
	if tcp.SYN && !tcp.ACK {
		response := h.craftSynAckResponse(packet, ip, tcp)
		if response == nil {
			return fmt.Errorf("failed to craft SYN-ACK response")
		}
		packetQueue <- response
		return nil

	} else if tcp.ACK && len(tcp.Payload) > 0 {
		h.handleSSHDataFromACK(packet, ip, tcp, packetQueue)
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

// handleSSHDataFromACK handles ACK packets with SSH payload
func (h *SSHHandler) handleSSHDataFromACK(packet gopacket.Packet, ip *layers.IPv4, tcp *layers.TCP, packetQueue chan []byte) {
	payload := tcp.Payload

	if len(payload) > 0 {
		// Handle SSH version exchange
		if bytes.HasPrefix(payload, []byte("SSH-")) {
			versionResponse := h.craftSSHVersionResponse(packet, ip, tcp)
			if versionResponse != nil {
				packetQueue <- versionResponse
			}
			return
		}

		// Handle SSH binary protocol messages with stream reassembly
		if len(payload) >= 4 {
			streamKey := fmt.Sprintf("%s:%d->%s:%d", ip.SrcIP.String(), tcp.SrcPort, ip.DstIP.String(), tcp.DstPort)

			h.streamMutex.Lock()

			// Append new data to stream buffer
			if existingBuffer, exists := h.streamBuffers[streamKey]; exists {
				h.streamBuffers[streamKey] = append(existingBuffer, payload...)
			} else {
				h.streamBuffers[streamKey] = make([]byte, len(payload))
				copy(h.streamBuffers[streamKey], payload)
			}

			completeBuffer := h.streamBuffers[streamKey]
			h.streamMutex.Unlock()

			// Parse complete SSH packets from the buffer
			for len(completeBuffer) >= 4 {
				packetLength := binary.BigEndian.Uint32(completeBuffer[0:4])
				expectedTotalLength := int(packetLength) + 4

				if len(completeBuffer) >= expectedTotalLength {
					// We have a complete SSH packet
					completePacket := completeBuffer[:expectedTotalLength]
					sshMessage := completePacket[4:]

					// Process the complete SSH message
					h.extractAndRecordSSHCommands(ip, tcp, sshMessage)
					h.parseSSHMessage(packet, sshMessage, ip, tcp, packetQueue)

					// Remove the processed packet from buffer
					completeBuffer = completeBuffer[expectedTotalLength:]

					h.streamMutex.Lock()
					if len(completeBuffer) > 0 {
						h.streamBuffers[streamKey] = completeBuffer
					} else {
						delete(h.streamBuffers, streamKey)
					}
					h.streamMutex.Unlock()
				} else {
					// Incomplete packet, wait for more data
					break
				}
			}
		}
	}
}

// extractAndRecordSSHCommands extracts SSH commands from packets and saves them to database
func (h *SSHHandler) extractAndRecordSSHCommands(ip *layers.IPv4, tcp *layers.TCP, sshPayload []byte) {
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
					h.saveSSHPacketToDatabase(ip, tcp, commandData)
					log.Printf("[SSH Command] %s -> %s: %s", ip.SrcIP.String(), ip.DstIP.String(), commandData)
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
							h.saveSSHPacketToDatabase(ip, tcp, command)
							log.Printf("[SSH Exec] %s -> %s: %s", ip.SrcIP.String(), ip.DstIP.String(), command)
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
func (h *SSHHandler) saveSSHPacketToDatabase(ip *layers.IPv4, tcp *layers.TCP, command string) {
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

		h.lastCommandMutex.Lock()
		h.lastCommand = command
		h.lastCommandRecorded = true
		h.lastCommandMutex.Unlock()
	}
}

// GetLastRecordedCommand retrieves the last command recorded by the handler
func (h *SSHHandler) GetLastRecordedCommand() (string, bool) {
	h.lastCommandMutex.Lock()
	defer h.lastCommandMutex.Unlock()

	return h.lastCommand, h.lastCommandRecorded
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

func (h *SSHHandler) craftKexInitResponse(originalPacket gopacket.Packet, originalIP *layers.IPv4, originalTCP *layers.TCP) []byte {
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

    // Recalculate payload length
    payloadLength := len(kexInit) // 1 + 16 + (4+28) + (4+11) + (4+10) + (4+10) + (4+13) + (4+13) + (4+4) + (4+4) + 4 + 4 + 1 + 4 = 132 bytes

    // SSH Binary Packet Wrapping
    blockSize := 8
    totalLength := 4 + 1 + payloadLength // packet_length field + padding_length + payload = 4 + 1 + 132 = 137
    paddingLength := blockSize - (totalLength % blockSize)
    if paddingLength < 4 {
        paddingLength += blockSize
    }
    // totalLength % blockSize = 137 % 8 = 1
    // paddingLength = 8 - 1 = 7 (which is >= 4, so no adjustment needed)

    contentLength := 1 + payloadLength + paddingLength // 1 + 132 + 7 = 140
    totalLength = 4 + contentLength // 4 + 140 = 144 (which is a multiple of 8)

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

    // Craft TCP response and return
    return h.craftTCPResponse(originalPacket, originalIP, originalTCP, packet)
}

// parseSSHMessage parses SSH binary messages and responds appropriately
func (h *SSHHandler) parseSSHMessage(packet gopacket.Packet, payload []byte, ip *layers.IPv4, tcp *layers.TCP, packetQueue chan []byte) {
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
        response := h.craftKexInitResponse(packet, ip, tcp)
        if response != nil {
            packetQueue <- response
        }

    case 30: // SSH2_MSG_KEX_ECDH_INIT
        // Extract client's ephemeral public key (Q_C)
        if len(payload) < 6 {
            return
        }
        clientPublicKeyLength := binary.BigEndian.Uint32(payload[2:6])
        if len(payload) < int(6+clientPublicKeyLength) {
            return
        }
        clientPublicKey := payload[6 : 6+clientPublicKeyLength]
        if len(clientPublicKey) != 32 { // Curve25519 public key must be 32 bytes
            return
        }

        response := h.craftKexECDHReply(packet, ip, tcp, clientPublicKey)
        if response != nil {
            packetQueue <- response
        }

    default:
        // For now, just acknowledge other message types
        response := h.craftGenericSSHResponse(packet, ip, tcp)
        if response != nil {
            packetQueue <- response
        }
    }
}

// craftGenericSSHResponse creates generic SSH responses
func (h *SSHHandler) craftGenericSSHResponse(originalPacket gopacket.Packet, originalIP *layers.IPv4, originalTCP *layers.TCP) []byte {
	sshAck := []byte{
		0x00, 0x00, 0x00, 0x06, // packet length
		0x04,                   // padding length
		0x01,                   // Generic SSH message
		0x00, 0x00, 0x00, 0x00, // padding
	}

	return h.craftTCPResponse(originalPacket, originalIP, originalTCP, sshAck)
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

func (h *SSHHandler) craftKexECDHReply(originalPacket gopacket.Packet, ip *layers.IPv4, tcp *layers.TCP, clientPublicKey []byte) []byte {
    // Log clientPublicKey to avoid unused parameter warning (minimal usage)
    log.Printf("Received client public key (for debugging): %x", clientPublicKey)

    // Host key (K_S): Use the public key from the signer
    // Format: string [ "ssh-ed25519" (string) + public key (string) ]
    hostPublicKey := h.ed25519Signer.PublicKey()
    // Marshal the public key into SSH wire format: string "ssh-ed25519" + string raw_key
    hostKeyBytes := hostPublicKey.Marshal()
    // The marshaled format is already correct for K_S, just wrap it in a string (length prefix)
    hostKey := make([]byte, 4+len(hostKeyBytes))
    binary.BigEndian.PutUint32(hostKey[0:4], uint32(len(hostKeyBytes))) // Length of the host key string
    copy(hostKey[4:], hostKeyBytes)
    log.Printf("Serialized host key (K_S): %x", hostKey)

    // Server's ephemeral public key (Q_S, Curve25519)
    // Format: string [ 32-byte key ]
    serverPublicKey := make([]byte, 4+32)
    binary.BigEndian.PutUint32(serverPublicKey[0:4], 32) // Key length
    copy(serverPublicKey[4:], h.curve25519Public[:])
    log.Printf("Serialized server public key (Q_S): %x", serverPublicKey)

    // For the signature, we need to compute the exchange hash H
    // H = hash(V_C || V_S || I_C || I_S || K_S || Q_C || Q_S || K)
    // For simplicity, use a dummy hash (in a real implementation, compute H properly)
    exchangeHash := make([]byte, 32)
    if _, err := crand.Read(exchangeHash); err != nil {
        log.Printf("Failed to generate dummy exchange hash: %v", err)
        return nil
    }

    // Sign the exchange hash with the precomputed Ed25519 signer
    signature, err := h.ed25519Signer.Sign(crand.Reader, exchangeHash)
    if err != nil {
        log.Printf("Failed to sign exchange hash: %v", err)
        return nil
    }

    // Serialize the signature for SSH2_MSG_KEX_ECDH_REPLY
    // The signature field should be: string [ string algorithm_name + string signature_blob ]
    // For Ed25519: algorithm = "ssh-ed25519", signature_blob = 64 bytes
    algorithmName := "ssh-ed25519"
    
    // Extract just the signature bytes (last 64 bytes of signature.Blob)
    if len(signature.Blob) < 64 {
        log.Printf("Invalid signature length: %d", len(signature.Blob))
        return nil
    }
    rawSignature := signature.Blob[len(signature.Blob)-64:]
    
    // Construct the signature field: string [ string algorithm + string raw_signature ]
    sigField := make([]byte, 0)
    
    // Add algorithm name as string
    algBytes := []byte(algorithmName)
    algLength := make([]byte, 4)
    binary.BigEndian.PutUint32(algLength, uint32(len(algBytes)))
    sigField = append(sigField, algLength...)
    sigField = append(sigField, algBytes...)
    
    // Add raw signature as string
    rawSigLength := make([]byte, 4)
    binary.BigEndian.PutUint32(rawSigLength, 64)
    sigField = append(sigField, rawSigLength...)
    sigField = append(sigField, rawSignature...)
    
    // Wrap the entire signature field as a string
    sig := make([]byte, 4+len(sigField))
    binary.BigEndian.PutUint32(sig[0:4], uint32(len(sigField)))
    copy(sig[4:], sigField)
    
    log.Printf("Serialized signature: %x", sig)

    // Construct the payload for SSH2_MSG_KEX_ECDH_REPLY (type 31)
    payload := []byte{0x1F} // Message type
    payload = append(payload, hostKey...)
    payload = append(payload, serverPublicKey...)
    payload = append(payload, sig...)
    log.Printf("Constructed payload: %x", payload)

    // SSH Binary Packet Wrapping (RFC 4253, Section 6)
    blockSize := 8 // Minimum block size for SSH
    totalLength := 4 + 1 + len(payload) // packet_length (4) + padding_length (1) + payload
    paddingLength := blockSize - (totalLength % blockSize)
    if paddingLength < 4 {
        paddingLength += blockSize
    }

    contentLength := 1 + len(payload) + paddingLength // padding_length + payload + padding
    totalLength = 4 + contentLength // packet_length + content

    packet := make([]byte, totalLength)

    // 4-byte packet_length (excludes itself)
    binary.BigEndian.PutUint32(packet[0:4], uint32(contentLength))

    // 1-byte padding_length
    packet[4] = byte(paddingLength)

    // Payload
    copy(packet[5:], payload)

    // Padding (zero-filled)
    paddingStart := 5 + len(payload)
    for i := 0; i < paddingLength; i++ {
        packet[paddingStart+i] = 0x00
    }

    log.Printf("Final packet: %x", packet)

    return h.craftTCPResponse(originalPacket, ip, tcp, packet)
}
