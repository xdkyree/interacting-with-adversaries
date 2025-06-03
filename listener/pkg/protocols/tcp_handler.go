package protocols

import (
	"log"
	"math/rand"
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
			if http_payload, err := h.parseTCPPayload(tcp.Payload); err == nil && http_payload != "" {
				
				buffer := h.sendHTMLPayload(packet, http_payload)
				if buffer == nil {
					log.Println("Error crafting TCP response with HTML payload")
					return nil // Skip sending if there's an error
				}

				packetQueue <- buffer // Send the crafted TCP response with HTML payload
				
			// If the payload is not HTTP, we still want to send an ACK response
			} else {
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
	}
	return nil
}

func (h* TCPHandler) sendHTMLPayload(packet gopacket.Packet, webpage string) []byte {
	// Send back a 200 OK response with the HTML payload
	response := "HTTP/1.1 200 OK\r\n" +
		"Content-Type: text/html\r\n" +
		"Content-Length: " + string(len(webpage)) + "\r\n" +
		"\r\n" +
		webpage	

	// Craft the TCP response with the HTML payload
	return h.craftTCPResponse(packet, packet.Layer(layers.LayerTypeIPv4).(*layers.IPv4), packet.Layer(layers.LayerTypeTCP).(*layers.TCP), []byte(response))
}

func (h *TCPHandler) parseTCPPayload(tcpPayload []byte) (string, error) {
	log.Printf("Payload Length: %d \n", len(tcpPayload))
	if len(tcpPayload) > 0 {
		payload_str := string(tcpPayload)
		
		if strings.Contains(payload_str, "GET") || strings.Contains(payload_str, "POST") {
		
			if strings.Contains(payload_str, "login") {
				return utils.GetCachedHTMLPage("login.html")
			} else if strings.Contains(payload_str, "upl") {
				return utils.GetCachedHTMLPage("upload.html")
			} else if strings.Contains(payload_str, "admin") {
				return utils.GetCachedHTMLPage("admin.html")
			}
			return utils.GetCachedHTMLPage("login.html")
		}
	}
	return "", nil
}

func (h* TCPHandler) craftTCPResponse(originalPacket gopacket.Packet, originalIP *layers.IPv4, originalTCP *layers.TCP, tcpPayload []byte) []byte {
	ethLayer := originalPacket.Layer(layers.LayerTypeEthernet)
	if ethLayer == nil {
		return nil
	}

	ethernet, ok := ethLayer.(*layers.Ethernet)
	if !ok {
		return nil
	}

	ethResponseLayer := &layers.Ethernet{
		SrcMAC:			ethernet.DstMAC,
		DstMAC: 		ethernet.SrcMAC,
		EthernetType: 	layers.EthernetTypeIPv4,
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
		PSH:     len(tcpPayload) > 0,
		ACK:     true,
		SYN:     false,
		FIN:     false,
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