package protocols

import (
	"bufio"
	"bytes"
	b64 "encoding/base64"
	"fmt"
	"log"
	"math/rand"
	"net/http" // For reading index.html
	"strconv"
	"strings"
	"synackspoofer/pkg/models"
	"synackspoofer/pkg/pagecontent" // <-- IMPORT YOUR NEW PACKAGE
	"synackspoofer/pkg/utils"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

/*
################################
LOADING HTML CONTENT SECTION
################################
*/

func (h *HTTPHandler) selectHtmlForResponse(req *http.Request) (string, error) {
	path := req.URL.Path

	log.Printf("[HTTP] Routing request for path: %s", path)

	if strings.Contains(path, "login") {
		return utils.GetCachedHTMLPage("login.html")
	} else if strings.Contains(path, "upl") {
		return utils.GetCachedHTMLPage("upl.html")
	} else if strings.Contains(path, "admin") {
		return utils.GetCachedHTMLPage("admin.html")
	} else if strings.Contains(path, "logout") {
		return utils.GetCachedHTMLPage("logout.html")
	} else if strings.Contains(path, "env") {
		return utils.GetCachedHTMLPage("env.html")
	}
	// } else if strings.Contains(path, "download") {
	// 	return h.generateFileDownloadResponse()
	// }

	// Default to the login page for any other path (like "/" or "/index.html")
	log.Printf("[HTTP] Path did not match a specific rule, serving default login page.")
	return utils.GetCachedHTMLPage("login.html")
}

func (h *HTTPHandler) generateFileDownloadResponse() ([]byte, error) {
	data, err := utils.ReadBinaryFile()
	if err != nil {
		log.Printf("Failed to read secret file: %v", err)
		return nil, err
	}

	// HTTP headers
	headers := "HTTP/1.1 200 OK\r\n" +
		"Content-Type: application/octet-stream\r\n" +
		"Content-Disposition: attachment; filename=\"secret.png\"\r\n" +
		"Content-Length: " + strconv.Itoa(len(data)) + "\r\n\r\n"

	// Concatenate headers and binary content
	var buffer bytes.Buffer
	buffer.WriteString(headers)
	buffer.Write(data) // ✅ Raw binary

	return buffer.Bytes(), nil
}

/*
################################
DEFINING HANDLER
################################
*/

// HTTPHandler actively serves HTTP requests on port 80.
type HTTPHandler struct {
	httpDbQueue chan models.HTTPRequest // Channel to send HttpRequest data to DB
	uploadQueue chan models.UploadRequest
}

/*
################################
Main packet handling loop
################################
*/

// NewHTTPHandler creates a new HTTP handler.
func NewHTTPHandler(dbQueue chan models.HTTPRequest, uploadQueue chan models.UploadRequest) *HTTPHandler {
	handler := &HTTPHandler{
		httpDbQueue: dbQueue,
		uploadQueue: uploadQueue,
	}

	return handler
}

func (h *HTTPHandler) HandlePacket(packet gopacket.Packet, packetQueue chan []byte) error {
	log.Println("[HTTPHandler] Processing packet for HTTP handler...")
	tcpLayer := packet.Layer(layers.LayerTypeTCP)

	if tcpLayer == nil {
		return nil
	}
	tcp, _ := tcpLayer.(*layers.TCP)
	if tcp == nil {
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
			return fmt.Errorf("[Http Handler] Failed to craft SYN-ACK response")
		}
		packetQueue <- response
		return nil
		// Don't respond to empty payloads
	} else if tcp.ACK && len(tcp.Payload) > 0 {
		// Reading from disk and making an API call are bottle_necks so launch handling the packet as a go routine
		go func(pkt gopacket.Packet, innerIP *layers.IPv4, innerTCP *layers.TCP, pq chan []byte) {
			// Try to gracefully handle and log errors from the goroutine, should any come up
			defer func() {
				if r := recover(); r != nil {
					log.Printf("[PANIC] Recovered in handleDataFromACK goroutine: %v", r)
				}
			}()
			h.handleDataFromACK(pkt, innerIP, innerTCP, pq)
		}(packet, ip, tcp, packetQueue) // Pass copies/values of what's needed
	}

	return nil
}

func (h *HTTPHandler) handleDataFromACK(packet gopacket.Packet, ip *layers.IPv4, tcp *layers.TCP, packetQueue chan []byte) {
	// Check if payload contains an HTTP 1.X request
	if req, err := readHTTPRequest(tcp.Payload); err == nil {
		// Log and save request to db
		log.Printf("Received http request from %s", ip.SrcIP.String())
		h.saveHttpRequestToDatabase(req, ip)

		// Get response
		webpage := pagecontent.GetCraftedHTTPResponse(req)

		// Send webpage as response
		h.IPFragmenter(packet, webpage, packetQueue)
	} else {
		log.Printf("[HTTP Handler] Warning while processing request: %e", err)
	}
}

/*
################################
Processing of received packet
################################
*/

// Sanity check on http requests, only reads http 1.x request as this handler doesn't
// handle setting up a secure connection
func readHTTPRequest(payload []byte) (*http.Request, error) {
	reader := bufio.NewReader(bytes.NewReader(payload))
	req, err := http.ReadRequest(reader)
	if err != nil {
		return nil, err
	}

	switch req.Method {
	case http.MethodGet, http.MethodPost, http.MethodHead:
		return req, nil
	default:
		return nil, fmt.Errorf("unsupported HTTP method: %s", req.Method)
	}
}

// saveHttpRequestToDatabase formats and sends the captured request to the database.
func (h *HTTPHandler) saveHttpRequestToDatabase(req *http.Request, ip *layers.IPv4) {
	if h.httpDbQueue == nil {
		log.Println("[HTTP Handler] No HTTP database queue. Exiting")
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

	// We can reuse the TcpPacket model and just put the full HTTP request in the payload field.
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

	h.httpDbQueue <- httpRequest
	log.Printf("[HTTP Handler] HttpRequest send to database queue for saving:\n %+v\n", httpRequest)

	// Check for file upload in POST /upl
	if req.Method == "POST" && strings.Contains(req.URL.Path, "upl") {
		log.Println("UPLOADING VIA HHTP_HANDLER")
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

/*
####################
Sending responses
####################
*/
func (h *HTTPHandler) sendHTMLPayload(packet gopacket.Packet, webpage string, packetQueue chan []byte) {
	webpage_len := len(webpage)                  // Get the length of the webpage content
	str_webpage_len := strconv.Itoa(webpage_len) // Convert the length of the webpage to a string
	// Send back a 200 OK response with the HTML payload
	response := "HTTP/1.1 200 OK\r\n" +
		"Content-Type: text/html\r\n" +
		"Content-Length: " + str_webpage_len + "\r\n" +
		"\r\n" +
		webpage

	log.Printf("Going to send response message of length %d", len(response))
	h.IPFragmenter(packet, response, packetQueue)
}

// craftSynAckResponse creates a SYN-ACK response with proper MAC addresses
func (h *HTTPHandler) craftSynAckResponse(originalPacket gopacket.Packet, originalIP *layers.IPv4, originalTCP *layers.TCP) []byte {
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

func (h *HTTPHandler) IPFragmenter(packet gopacket.Packet, webpage string, packetQueue chan []byte) error {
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
		end := min(offset+fragmentSize, payloadLen)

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

func (h *HTTPHandler) sendFIN(packet gopacket.Packet, seq uint32, ack uint32, packetQueue chan []byte) []byte {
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
