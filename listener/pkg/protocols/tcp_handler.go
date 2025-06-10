package protocols

import (
	"bufio"
	"bytes"
	"fmt"
	"log"
	"math/rand"
	"net/http"
	"strconv"
	"strings"
	"synackspoofer/pkg/models"
	"synackspoofer/pkg/utils"
	"time"
	b64 "encoding/base64"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// TCPHandler implements the ProtocolHandler interface for TCP packets.
// It handles SYN/ACK spoofing.
type TCPHandler struct{
	httpDbQueue		chan models.HTTPRequest // Channel to send HttpRequest data to DB
	uploadQueue  	chan models.UploadRequest
}

// NewTCPHandler creates a new TCPHandler.
func NewTCPHandler(httpQueue chan models.HTTPRequest, uploadQueue chan models.UploadRequest) *TCPHandler {
	return &TCPHandler{
		httpDbQueue: httpQueue,
		uploadQueue: uploadQueue,
	}
}

// HandlePacket processes an incoming TCP packet and sends a SYN/ACK response if appropriate.
func (h *TCPHandler) HandlePacket(packet gopacket.Packet, packetQueue chan []byte) error {
	tcpLay := packet.Layer(layers.LayerTypeTCP)

	if tcpLay != nil {
		tcp, _ := tcpLay.(*layers.TCP)

		if http_payload, err := h.parseTCPPayload(tcp.Payload); err == nil && http_payload != "" {
			h.saveToDB(packet)
			err := h.sendHTMLPayload(packet, http_payload, packetQueue)
			if err != nil {
				log.Println("Error crafting TCP response with HTML payload")
				return nil // Skip sending if there's an error
			}
			return nil
		}

		new_packet := []byte{}

		// Handle SYN packets (initial connection attempt)
		if tcp.SYN && !tcp.ACK {
			new_packet = h.craftTCPResponse(packet, nil, false, int(tcp.Seq)+1, -1, false, true, true)
		}
		// Handle ACK packets (acknowledging data or SYN/ACK)
		if !tcp.SYN && tcp.ACK {
			new_packet = h.craftTCPResponse(packet, nil, false, int(tcp.Seq) + len(tcp.Payload), int(tcp.Ack), false, false, true)
		}
		if new_packet == nil {
				log.Println("Error crafting TCP SYN response")
				return fmt.Errorf("error crafting TCP SYN response") // Return an error instead of int
			}
		packetQueue <- new_packet
	}
	return nil
}

func extractFilename(line string) string {
    segments := strings.Split(line, ";")
    for _, seg := range segments {
        seg = strings.TrimSpace(seg)
        if strings.HasPrefix(seg, "filename=") {
            filename := strings.TrimPrefix(seg, "filename=")
            return strings.Trim(filename, `"`)
        }
    }
    return "unknown"
}

func (h *TCPHandler) saveToDB(packet gopacket.Packet) {
	tcpLayer := packet.Layer(layers.LayerTypeTCP)
	ipLayer := packet.Layer(layers.LayerTypeIPv4)

	if tcpLayer == nil || ipLayer == nil {
		return
	}

	tcp, _ := tcpLayer.(*layers.TCP)
	ip, _ := ipLayer.(*layers.IPv4)

	payload := tcp.Payload
	if len(payload) == 0 {
		return
	}

	// Try to parse HTTP request
	reader := bufio.NewReader(bytes.NewReader(payload))
	req, err := http.ReadRequest(reader)
	if err != nil {
		// Not a valid HTTP request
		return
	}

	// Extract headers
	var headers strings.Builder
	for name, values := range req.Header {
		for _, value := range values {
			headers.WriteString(name + ": " + value + "\n")
		}
	}

	// Extract body
	var bodyBuf bytes.Buffer
	if req.ContentLength > 0 {
		bodyBuf.ReadFrom(req.Body)
	}
	bodyString := bodyBuf.String()

	// Save HTTP request metadata
	httpRequest := models.HTTPRequest{
		Method:     req.Method,
		URL:        req.URL.String(),
		Headers:    headers.String(),
		Body:       bodyString,
		RemoteAddr: ip.SrcIP.String(),
		UserAgent:  req.UserAgent(),
		TimeStamp:  time.Now(),
	}
	log.Printf("💾 HttpRequest: %+v", httpRequest)
	h.httpDbQueue <- httpRequest

	// Check for file upload in POST /upl
	if req.Method == "POST" && strings.Contains(req.URL.Path, "upl") {
		contentType := req.Header.Get("Content-Type")
		if strings.HasPrefix(contentType, "multipart/form-data") {
			parts := strings.Split(contentType, "boundary=")
			if len(parts) != 2 {
				log.Println("⚠️ No multipart boundary found")
				return
			}
			boundary := strings.Trim(parts[1], " \r\n")

			multipartData := bodyString
			formParts := strings.Split(multipartData, "--"+boundary)

			for _, part := range formParts {
				if strings.Contains(part, "Content-Disposition: form-data") &&
					strings.Contains(part, "filename=") {
					lines := strings.Split(part, "\r\n")
					if len(lines) < 2 {
						log.Println("⚠️ Invalid multipart part, not enough lines")
						continue
					}
					filenameLine := lines[1]
					filename := extractFilename(filenameLine)

					contentType := ""
					if strings.Contains(part, "Content-Type:") {
						contentType = strings.Split(part, "Content-Type:")[1]
						contentType = strings.TrimSpace(strings.Split(contentType, "\r\n")[0])
					}

					fileStart := strings.Index(part, "\r\n\r\n")
					if fileStart != -1 {
						fileData := part[fileStart+4:]
						fileData = strings.TrimSuffix(fileData, "\r\n")
						base64Content := b64.StdEncoding.EncodeToString([]byte(fileData))

						upload := models.UploadRequest{
							Timestamp:     time.Now(),
							Filename:      filename,
							ContentBase64: base64Content,
							ContentType:   contentType,
							RemoteAddr:    ip.SrcIP.String(),
							UserAgent:     req.UserAgent(),
						}
						log.Printf("📤 Upload captured: %+v", upload)
						h.uploadQueue <- upload
					}
				}
			}
		}
	}
}

func (h *TCPHandler) sendHTMLPayload(packet gopacket.Packet, webpage string, packetQueue chan []byte) error {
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
		h.IPFragmenter(packet, response, packetQueue)
		return nil
	} else {
		h.IPFragmenter(packet, response, packetQueue)
		return nil
	}
}

func (h *TCPHandler) parseTCPPayload(tcpPayload []byte) (string, error) {
	if len(tcpPayload) > 0 {
		payload_str := string(tcpPayload)

		if strings.Contains(payload_str, "GET") || strings.Contains(payload_str, "POST") {

			if strings.Contains(payload_str, "login") {
				return utils.GetCachedHTMLPage("login.html")
			} else if strings.Contains(payload_str, "upl") {
				return utils.GetCachedHTMLPage("upl.html")
			} else if strings.Contains(payload_str, "admin") {
				return utils.GetCachedHTMLPage("admin.html")
			} else if strings.Contains(payload_str, "logout") {
				log.Println("Detected logout request in TCP payload")
				return utils.GetCachedHTMLPage("logout.html")
			}
			log.Println("Detected HTTP request in TCP payload, returning login page")
			return utils.GetCachedHTMLPage("login.html")
		}
		log.Println("TCP payload does not contain HTTP request, returning empty string")
	}
	return "", nil
}

func (h *TCPHandler) craftTCPResponse(originalPacket gopacket.Packet, tcpPayload []byte, final bool, ackNum int, seqNum int, fragmented bool, syn bool, ack bool) []byte {
	ethLayer := originalPacket.Layer(layers.LayerTypeEthernet)
	originalIP := originalPacket.Layer(layers.LayerTypeIPv4).(*layers.IPv4)
	originalTCP := originalPacket.Layer(layers.LayerTypeTCP).(*layers.TCP)

	if ethLayer == nil {
		return nil
	}

	ethernet, ok := ethLayer.(*layers.Ethernet)
	if !ok {
		return nil
	}

	if ackNum == -1 {
		ackNum = int(originalTCP.Seq) + len(tcpPayload)
	}
	if seqNum == -1 {
		seqNum = int(originalTCP.Ack)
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
		Seq:     uint32(seqNum),
		Ack:     uint32(ackNum),
		PSH:     len(tcpPayload) > 0,
		ACK:     ack,
		SYN:     syn,
		FIN:     final,
		Window:  65535,
	}

	tcpLayer.SetNetworkLayerForChecksum(ipLayer)

	buffer := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	
	if !fragmented {
		// If not fragmented, we can serialize the TCP response directly
		err := gopacket.SerializeLayers(buffer, opts, ethResponseLayer, ipLayer, tcpLayer, gopacket.Payload(tcpPayload))
		if err != nil {
			log.Printf("Error serializing TCP response: %v", err)
			return nil
		}
	} else {
		// If fragmented, we serialize only the TCP header and payload
		err := gopacket.SerializeLayers(buffer, opts, tcpLayer, gopacket.Payload([]byte(tcpPayload)))

		if err != nil {
			log.Printf("Error serializing TCP response: %v", err)
			return nil
		}
	}

	return buffer.Bytes()
}

func (h *TCPHandler) IPFragmenter(packet gopacket.Packet, webpage string, packetQueue chan []byte) error {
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
		return err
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
			return err
		}

		packetQueue <- buf.Bytes()
	}
	// Call after all fragments are sent
	finalSeq := tcp.Ack + uint32(len(fullPayload)-20) // remove tcp header size (20 bytes)
	finalAck := tcp.Seq + uint32(len(tcp.Payload))

	packetQueue <- h.sendFIN(packet, finalSeq, finalAck, packetQueue)
	return nil
}

func (h *TCPHandler) sendFIN(packet gopacket.Packet, seq uint32, ack uint32, packetQueue chan []byte) []byte {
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
		return nil
	}

	return buf.Bytes()
}