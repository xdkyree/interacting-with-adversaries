package protocols

import (
	"log"
	"math/rand"
	"strconv"
	"strings"
	"synackspoofer/pkg/utils"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// TCPHandler implements the ProtocolHandler interface for TCP packets.
// It handles SYN/ACK spoofing.
type TCPHandler struct{}

// NewTCPHandler creates a new TCPHandler.
func NewTCPHandler() *TCPHandler {
	return &TCPHandler{}
}

// HandlePacket processes an incoming TCP packet and sends a SYN/ACK response if appropriate.
func (h *TCPHandler) HandlePacket(packet gopacket.Packet, packetQueue chan []byte) error {
	tcpLay := packet.Layer(layers.LayerTypeTCP)

	if tcpLay != nil {
		tcp, _ := tcpLay.(*layers.TCP)

		if http_payload, err := h.parseTCPPayload(tcp.Payload); err == nil && http_payload != "" {

			buffer := h.sendHTMLPayload(packet, http_payload, packetQueue)
			if buffer == nil {
				log.Println("Error crafting TCP response with HTML payload")
				return nil // Skip sending if there's an error
			}
			log.Printf("Sending crafted TCP resp: %s", string(buffer))
			packetQueue <- buffer // Send the crafted TCP response with HTML payload
			return nil

			// If the payload is not HTTP, we still want to send an ACK response
		}

		// Handle SYN packets (initial connection attempt)
		if tcp.SYN && !tcp.ACK {
			log.Println("SYN packet detected, sending SYN/ACK response")
			ipLay := packet.Layer(layers.LayerTypeIPv4)
			ethernetLayer := packet.Layer(layers.LayerTypeEthernet)
			if ethernetLayer == nil || ipLay == nil {
				return nil // Not enough info to respond
			}
			ethernet, _ := ethernetLayer.(*layers.Ethernet)
			ip, _ := ipLay.(*layers.IPv4)

			ethLayer := &layers.Ethernet{
				SrcMAC:       ethernet.DstMAC,
				DstMAC:       ethernet.SrcMAC,
				EthernetType: layers.EthernetTypeIPv4,
			}

			ipLayer := &layers.IPv4{
				Version:  4,
				SrcIP:    ip.DstIP,
				DstIP:    ip.SrcIP,
				Protocol: layers.IPProtocolTCP,
				Id:       uint16(rand.Intn(65536)), // Random ID for the IP packet
				TTL:      255,                      // Max TTL
			}
			tcpLayer := &layers.TCP{
				SrcPort: tcp.DstPort,
				DstPort: tcp.SrcPort,
				Seq:     tcp.Ack,     // Sequence number is the received ACK
				Ack:     tcp.Seq + 1, // Acknowledge the received SYN
				SYN:     true,
				ACK:     true,
				Window:  14600, // Common window size
			}
			tcpLayer.SetNetworkLayerForChecksum(ipLayer)

			buffer := gopacket.NewSerializeBuffer()
			options := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
			if err := gopacket.SerializeLayers(buffer, options, ethLayer, ipLayer, tcpLayer); err != nil {
				log.Printf("Error serializing SYN/ACK packet: %v", err)
				return err
			}
			packetQueue <- buffer.Bytes()
		}

		// Handle ACK packets (acknowledging data or SYN/ACK)
		if !tcp.SYN && tcp.ACK {
			// Check if the TCP payload contains HTTP data

			ipLay := packet.Layer(layers.LayerTypeIPv4)
			ethernetLayer := packet.Layer(layers.LayerTypeEthernet)
			if ethernetLayer == nil || ipLay == nil {
				return nil // Not enough info to respond
			}

			ethernet, _ := ethernetLayer.(*layers.Ethernet)
			ip, _ := ipLay.(*layers.IPv4)

			ethLayer := &layers.Ethernet{
				SrcMAC:       ethernet.DstMAC,
				DstMAC:       ethernet.SrcMAC,
				EthernetType: layers.EthernetTypeIPv4,
			}

			ipLayer := &layers.IPv4{
				Version:  4,
				SrcIP:    ip.DstIP,
				DstIP:    ip.SrcIP,
				Protocol: layers.IPProtocolTCP,
				Id:       uint16(rand.Intn(65536)),
				TTL:      255,
			}
			tcpLayer := &layers.TCP{
				SrcPort: tcp.DstPort,
				DstPort: tcp.SrcPort,
				Seq:     tcp.Ack,
				Ack:     tcp.Seq + uint32(len(tcp.Payload)), // Acknowledge received data
				SYN:     false,
				RST:     false,
				ACK:     true,
				Window:  14600,
			}
			tcpLayer.SetNetworkLayerForChecksum(ipLayer)

			buffer := gopacket.NewSerializeBuffer()
			options := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
			if err := gopacket.SerializeLayers(buffer, options, ethLayer, ipLayer, tcpLayer); err != nil {
				log.Printf("Error serializing ACK packet: %v", err)
				return err
			}
			packetQueue <- buffer.Bytes()
		}
	}
	return nil
}

func (h *TCPHandler) sendHTMLPayload(packet gopacket.Packet, webpage string, packetQueue chan []byte) []byte {
	webpage_len := len(webpage)                  // Get the length of the webpage content
	str_webpage_len := strconv.Itoa(webpage_len) // Convert the length of the webpage to a string
	// Send back a 200 OK response with the HTML payload
	response := "HTTP/1.1 200 OK\r\n" +
		"Content-Type: text/html\r\n" +
		"Content-Length: " + str_webpage_len + "\r\n" +
		"\r\n" +
		webpage

	log.Printf("Going to send message of length %d: %s", len(response), response)
	// Craft the TCP response with the HTML payload
	if webpage_len <= 1460 {
		return h.craftTCPResponse(packet, packet.Layer(layers.LayerTypeIPv4).(*layers.IPv4), packet.Layer(layers.LayerTypeTCP).(*layers.TCP), []byte(response), false)
	} else {
		h.IPFragmenter(packet, webpage, packetQueue)
		return nil
	}
}

func (h *TCPHandler) parseTCPPayload(tcpPayload []byte) (string, error) {
	log.Printf("Payload Length: %d Contents: %s \n", len(tcpPayload), string(tcpPayload))
	if len(tcpPayload) > 0 {
		payload_str := string(tcpPayload)

		if strings.Contains(payload_str, "GET") || strings.Contains(payload_str, "POST") {

			if strings.Contains(payload_str, "login") {
				log.Println("Detected login request in TCP payload")
				return utils.GetCachedHTMLPage("login.html")

			} else if strings.Contains(payload_str, "upl") {
				log.Println("Detected upload request in TCP payload")
				return utils.GetCachedHTMLPage("upload.html")
			} else if strings.Contains(payload_str, "admin") {
				log.Println("Detected admin request in TCP payload")
				return utils.GetCachedHTMLPage("admin.html")
			}
			log.Println("Detected HTTP request in TCP payload, returning login page")
			return utils.GetCachedHTMLPage("login.html")
		}
		log.Println("TCP payload does not contain HTTP request, returning empty string")
	}
	return "", nil
}

func (h *TCPHandler) craftTCPResponse(originalPacket gopacket.Packet, originalIP *layers.IPv4, originalTCP *layers.TCP, tcpPayload []byte, final bool) []byte {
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

	ackNum := originalTCP.Seq + uint32(len(originalTCP.Payload))

	tcpLayer := &layers.TCP{
		SrcPort: originalTCP.DstPort,
		DstPort: originalTCP.SrcPort,
		Seq:     originalTCP.Ack,
		Ack:     ackNum,
		PSH:     len(tcpPayload) > 0,
		ACK:     true,
		SYN:     false,
		FIN:     final,
		RST:     false,
		Window:  65535,
	}

	tcpLayer.SetNetworkLayerForChecksum(ipLayer)

	buffer := gopacket.NewSerializeBuffer()
	options := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}

	err := gopacket.SerializeLayers(buffer, options, ethResponseLayer, ipLayer, tcpLayer, gopacket.Payload(tcpPayload))
	if err != nil {
		log.Printf("Error serializing TCP response: %v", err)
		return nil
	}

	return buffer.Bytes()
}

func (h *TCPHandler) IPFragmenter(packet gopacket.Packet, webpage string, packetQueue chan []byte) {
	tcp := packet.Layer(layers.LayerTypeTCP).(*layers.TCP)
	ip := packet.Layer(layers.LayerTypeIPv4).(*layers.IPv4)
	eth := packet.Layer(layers.LayerTypeEthernet).(*layers.Ethernet)

	id := uint16(rand.Intn(65536))

	// Step 1: Create full TCP segment (TCP header + payload)
	ipLayer := &layers.IPv4{
		Version:  4,
		IHL:      5,
		TTL:      64,
		Id:       id,
		Protocol: layers.IPProtocolTCP,
		SrcIP:    ip.DstIP,
		DstIP:    ip.SrcIP,
	}

	tcpLayer := &layers.TCP{
		SrcPort: tcp.DstPort,
		DstPort: tcp.SrcPort,
		Seq:     tcp.Ack,
		Ack:     tcp.Seq + uint32(len(tcp.Payload)),
		ACK:     true,
		PSH:     true,
		Window:  65535,
	}
	tcpLayer.SetNetworkLayerForChecksum(ipLayer)

	// Serialize TCP segment (excluding IP and Ethernet)
	buffer := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	err := gopacket.SerializeLayers(buffer, opts, tcpLayer, gopacket.Payload([]byte(webpage)))
	if err != nil {
		log.Printf("Serialization error: %v", err)
		return
	}
	fullPayload := buffer.Bytes()

	const fragmentSize = 1480 
	payloadLen := len(fullPayload)

	for offset := 0; offset < payloadLen; offset += fragmentSize {
		end := min(offset + fragmentSize, payloadLen)

		frag := &layers.IPv4{
			Version:    4,
			IHL:        5,
			TTL:        64,
			Id:         id,
			Protocol:   layers.IPProtocolTCP,
			SrcIP:      ip.DstIP,
			DstIP:      ip.SrcIP,
			FragOffset: uint16(offset / 8),
		}

		if end < payloadLen {
			frag.Flags = layers.IPv4MoreFragments
		}

		ethResp := &layers.Ethernet{
			SrcMAC:       eth.DstMAC,
			DstMAC:       eth.SrcMAC,
			EthernetType: layers.EthernetTypeIPv4,
		}

		buf := gopacket.NewSerializeBuffer()
		err := gopacket.SerializeLayers(buf, opts,
			ethResp,
			frag,
			gopacket.Payload(fullPayload[offset:end]),
		)
		if err != nil {
			log.Printf("Fragment serialize error: %v", err)
			continue
		}

		packetQueue <- buf.Bytes()
	}
	// Call after all fragments are sent
	finalSeq := tcp.Ack + uint32(len(fullPayload)-20) // after all data bytes
	finalAck := tcp.Seq + uint32(len(tcp.Payload)) // whatever the client sent

	h.sendFIN(packet, finalSeq, finalAck, packetQueue)
}

func (h *TCPHandler) sendFIN(packet gopacket.Packet, seq uint32, ack uint32, packetQueue chan []byte) {
	tcp := packet.Layer(layers.LayerTypeTCP).(*layers.TCP)
	ip := packet.Layer(layers.LayerTypeIPv4).(*layers.IPv4)
	eth := packet.Layer(layers.LayerTypeEthernet).(*layers.Ethernet)

	ipLayer := &layers.IPv4{
		Version:  4,
		IHL:      5,
		TTL:      64,
		Protocol: layers.IPProtocolTCP,
		Id:       uint16(rand.Intn(65536)),
		SrcIP:    ip.DstIP,
		DstIP:    ip.SrcIP,
	}

	tcpLayer := &layers.TCP{
		SrcPort: tcp.DstPort,
		DstPort: tcp.SrcPort,
		Seq:     seq,
		Ack:     ack,
		FIN:     true,
		ACK:     true,
		Window:  65535,
	}
	tcpLayer.SetNetworkLayerForChecksum(ipLayer)

	ethLayer := &layers.Ethernet{
		SrcMAC:       eth.DstMAC,
		DstMAC:       eth.SrcMAC,
		EthernetType: layers.EthernetTypeIPv4,
	}

	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}

	err := gopacket.SerializeLayers(buf, opts,
		ethLayer,
		ipLayer,
		tcpLayer,
	)
	if err != nil {
		log.Printf("FIN packet serialization error: %v", err)
		return
	}

	packetQueue <- buf.Bytes()
}