package protocols

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"log"
	"math/rand"
	"synackspoofer/pkg/models"
	"synackspoofer/pkg/utils"
	"sync"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// SSHHandler implements ProtocolHandler for SSH packets
type SSHHandler struct {
	dbQueue             chan models.TcpPacket
	lastCommand         string
	lastCommandRecorded bool
	lastCommandMutex    sync.Mutex
	streamBuffers       map[string][]byte
	streamMutex         sync.Mutex
}

// NewSSHHandler creates a new SSH handler for packet-level processing
func NewSSHHandler(dbQueue chan models.TcpPacket) *SSHHandler {
	return &SSHHandler{
		dbQueue:       dbQueue,
		streamBuffers: make(map[string][]byte),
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
		Seq:     rand.Uint32(),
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
