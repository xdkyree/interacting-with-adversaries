package protocols

import (
	"bufio"
	"bytes"
	"fmt"
	"log"
	"net/http"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

type HTTPHandler struct{}

// NewHTTPHandler initializes an HTTPHandler
func NewHTTPHandler() *HTTPHandler {
	return &HTTPHandler{}
}

// HandlePacket inspects TCP packets for HTTP requests and replies with a fake response
func (h *HTTPHandler) HandlePacket(packet gopacket.Packet, packetQueue chan []byte) error {
	tcpLayer := packet.Layer(layers.LayerTypeTCP)
	ipLayer := packet.Layer(layers.LayerTypeIPv4)

	if tcpLayer == nil || ipLayer == nil {
		return nil
	}

	tcp, _ := tcpLayer.(*layers.TCP)
	ip, _ := ipLayer.(*layers.IPv4)

	// Only handle port 80 traffic with payload
	if len(tcp.Payload) == 0 || (tcp.DstPort != 80 && tcp.SrcPort != 80) {
		return nil
	}

	payload := string(tcp.Payload)
	log.Println(payload)

	// Parse HTTP request line
	reader := bytes.NewBuffer(tcp.Payload)
	req, err := http.ReadRequest(bufio.NewReader(reader))
	if err != nil {
		// It's common to see partial/incomplete requests, skip those
		return nil
	}

	// Log request info
	fmt.Printf("📡 HTTP Request:\n"+
		"Method: %s\n"+
		"URL: %s\n"+
		"From: %s:%d → %s:%d\n"+
		"Headers:\n",
		req.Method,
		req.URL.String(),
		ip.SrcIP, tcp.SrcPort,
		ip.DstIP, tcp.DstPort,
	)

	for name, values := range req.Header {
		for _, value := range values {
			fmt.Printf("  %s: %s\n", name, value)
		}
	}

	if req.ContentLength > 0 {
		bodyBuf := new(bytes.Buffer)
		_, _ = bodyBuf.ReadFrom(req.Body)
		fmt.Printf("Body:\n%s\n", bodyBuf.String())
	}

	// Build fake response: HTTP/1.1 200 OK + Hello World
	responsePayload := "HTTP/1.1 200 OK\r\n" +
		"Content-Type: text/html\r\n" +
		"Content-Length: 13\r\n" +
		"Connection: close\r\n" +
		"\r\n" +
		"Hello, World!"

	// Craft TCP/IP/ETH layers
	ethLayer := packet.Layer(layers.LayerTypeEthernet)
	if ethLayer == nil {
		return nil
	}
	ethernet, _ := ethLayer.(*layers.Ethernet)

	respEth := &layers.Ethernet{
		SrcMAC:       ethernet.DstMAC,
		DstMAC:       ethernet.SrcMAC,
		EthernetType: layers.EthernetTypeIPv4,
	}

	respIP := &layers.IPv4{
		Version:  4,
		TTL:      64,
		SrcIP:    ip.DstIP,
		DstIP:    ip.SrcIP,
		Protocol: layers.IPProtocolTCP,
		Id:       ip.Id + 1,
	}

	respTCP := &layers.TCP{
		SrcPort: tcp.DstPort,
		DstPort: tcp.SrcPort,
		Seq:     tcp.Ack,
		Ack:     tcp.Seq + uint32(len(tcp.Payload)),
		ACK:     true,
		PSH:     true,
	}
	respTCP.SetNetworkLayerForChecksum(respIP)

	// Serialize layers
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}

	err = gopacket.SerializeLayers(buf, opts,
		respEth,
		respIP,
		respTCP,
		gopacket.Payload([]byte(responsePayload)),
	)
	if err != nil {
		log.Printf("Error serializing HTTP response: %v", err)
		return err
	}

	packetQueue <- buf.Bytes()
	return nil
}
