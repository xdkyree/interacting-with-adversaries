package protocols

import (
	"log"
	"math/rand"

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
			log.Println("Received ACK packet")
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
	return nil
}
