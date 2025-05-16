package protocols

import (
	"log"
	"os"
	"math/rand"
	"strings"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// GETHandler implements the ProtocolHandler interface for GET requests.
// It handles sending back spoofed .html login forms.
type GETHandler struct{}

// newGETHandler creates a new GETHandler.
func NewGETHandler() *GETHandler {
	return &GETHandler{}
}

func sendHTTPLogin(packet gopacket.Packet, packetQueue chan []byte)error {
	// send a spoofed .html login page located at /tmp/login.html
	html, err := os.ReadFile("/../../cached_html/login.html")
	if err != nil {
		log.Println("Error reading login page:", err)
		return err
	}


	httpResponse := "HTTP/1.1 200 OK\r\n" +
		"Content-Type: text/html\r\n" +
		"Content-Length: " + string(len(html)) + "\r\n" +
		"Connection: close\r\n\r\n" + string(html)
	// Get the TCP layer and IP layer from the packet
	tcpLay := packet.Layer(layers.LayerTypeTCP)
	ipLay := packet.Layer(layers.LayerTypeIPv4)


	
	tcp, _ := tcpLay.(*layers.TCP)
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


	payload := gopacket.Payload(httpResponse)

	buffer := gopacket.NewSerializeBuffer()
	options := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(buffer, options, ethLayer, ipLayer, tcpLayer, payload); err != nil {
		log.Printf("Error serializing SYN/ACK packet: %v", err)
		return err
	}
	packetQueue <- buffer.Bytes()
	// Insert the login page into a packet and send it to the packetQueue
	
	return nil
}

// HandlePacket processes an incoming GET request and sends a .html login page if appropriate.
func (h *GETHandler) HandlePacket(packet gopacket.Packet, packetQueue chan []byte) error {
	tcpLay := packet.Layer(layers.LayerTypeTCP)

	if tcpLay != nil {
		tcp, _ := tcpLay.(*layers.TCP)
		if len(tcp.Payload) > 0 {
			payload_str := string(tcp.Payload)
			split_payload := strings.Split(payload_str, " ")
			if(split_payload[0] == "GET") {
				
				if(split_payload[1] == "/" || strings.Contains(payload_str, "login.html")) {
					if sendHTTPLogin(packet, packetQueue) != nil {
						log.Println("Sending html login failed")
					}
				} else if(strings.Contains(payload_str, "upl.html")){
					log.Println("Upload page detected")
				}
			}
		}
	}
	return nil
}