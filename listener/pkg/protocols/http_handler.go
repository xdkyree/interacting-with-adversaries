package protocols

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os" // For reading index.html
	"strings"
	"synackspoofer/pkg/models"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

/*
################################
LOADING HTML CONTENT SECTION
################################
*/

var (
	indexHTMLContent []byte
	indexHTMLError   error
)

const defaultIndexHTMLPath = "./pkg/webserver/cached_html/login.html" // Or configure this path
const HTMLCachePath = "./pkg/webserver/cached_html/"

// loadStaticIndexHTML loads the index.html file content once.
func loadStaticIndexHTML(path string) {
	log.Printf("[HTTPHandler] Loading static index.html from: %s", path)
	indexHTMLContent, indexHTMLError = os.ReadFile(path)
	if indexHTMLError != nil {
		log.Printf("[HTTPHandler] CRITICAL: Could not load index.html from %s: %v. Serving a default error page.", path, indexHTMLError)
		// Define a fallback page if index.html is missing
		indexHTMLContent = []byte("<html><head><title>Error</title></head><body><h1>Service Temporarily Unavailable</h1><p>The requested page could not be loaded. Please try again later.</p></body></html>")
	} else {
		log.Printf("[HTTPHandler] Successfully loaded index.html (%d bytes)", len(indexHTMLContent))
	}
}

/*
################################
DEFINING HANDLER
################################
*/

// HTTPHandler actively serves HTTP requests on port 80.
type HTTPHandler struct {
	httpDbQueue         chan models.HTTPRequest // Channel to send HttpRequest data to DB
	lastRequestInfo     string
	lastRequestRecorded bool
}

/*
################################
SETTING UP HTTP SERVER
################################
*/

// NewHTTPHandler creates a new HTTP handler.
// It starts an active HTTP server.
func NewHTTPHandler(dbQueue chan models.HTTPRequest) *HTTPHandler {
	log.Println("Starting HTTP server")
	loadStaticIndexHTML(defaultIndexHTMLPath) // Ensure index.html is loaded (or attempted) at least once with the default path

	handler := &HTTPHandler{
		httpDbQueue: dbQueue,
	}

	go handler.startHTTPServer() // Start the active listener

	return handler
}

// startHTTPServer creates a single net.Listener on port 80.
// For each accepted connection, it spawns a goroutine to handle the HTTP request.
func (h *HTTPHandler) startHTTPServer() {
	const httpPort = "80"
	listener, err := net.Listen("tcp", "0.0.0.0:"+httpPort) // Listen on port 80
	if err != nil {
		log.Printf("[HTTPHandler] FATAL: Failed to start HTTP server on port %s: %v", httpPort, err)
		log.Printf("[HTTPHandler] This might be due to lack of permissions (port < 1024) or port already in use.")
		return // Cannot continue if listener fails
	}
	defer listener.Close()
	log.Printf("[HTTPHandler] Actively listening for HTTP connections on port %s", httpPort)

	// Endlessly loop for connections
	for {
		conn, err := listener.Accept() // Blocks until a new TCP connection is established
		if err != nil {
			log.Printf("[HTTPHandler] Failed to accept HTTP connection: %v", err)
			// If the listener breaks then it should exit the loop
			if ne, ok := err.(net.Error); ok && !ne.Temporary() {
				log.Printf("[HTTPHandler] Non-temporary error accepting connection; listener might be closing. Exiting accept loop.")
				return
			}
			continue
		}
		
		// Handle each connection in a new goroutine to allow concurrent requests
		go h.handleHTTPConnection(conn)
	}
}

// TODO: This function now only prints the request data and doesn't keep the session open. Change this to allow for interactions in sessions!
// It parses the request, logs it, and serves the static index.html.
func (h *HTTPHandler) handleHTTPConnection(conn net.Conn) {
	defer conn.Close() // Ensure the connection is closed when this function returns

	// Log remote addr
	clientAddr := conn.RemoteAddr().String()
	log.Printf("[HTTPHandler] New HTTP connection from %s", clientAddr)

	// Create a IOReader to automatically parse and read the http requests from raw TCP payloads
	reader := bufio.NewReader(conn)
	httpRequest, err := http.ReadRequest(reader)
	if err != nil {
		if err != io.EOF && err != io.ErrUnexpectedEOF { // EOF/UnexpectedEOF are common
			log.Printf("[HTTPHandler] Error reading HTTP request from %s: %v", clientAddr, err)
		}
		return
	}
	
	reqURI := httpRequest.RequestURI
	log.Println("[HTTPHandler] Processing HTTP request:", reqURI)
	if strings.Contains(reqURI, "upl") {
		loadStaticIndexHTML(HTMLCachePath + "upl.html") // Load upl.html if requested
		log.Println("[HTTPHandler] Loading upload.html for request:", reqURI)
	} else if strings.Contains(reqURI, "login") {
		loadStaticIndexHTML(HTMLCachePath + "login.html") // Load login.html if requested
	} else if strings.Contains(reqURI, "index") || strings.Contains(reqURI, "admin") {
		loadStaticIndexHTML(HTMLCachePath + "admin.html")
	} else if strings.Contains(reqURI, "logout") {
		loadStaticIndexHTML(HTMLCachePath + "logout.html")
	} else {
		loadStaticIndexHTML(defaultIndexHTMLPath) // Load default index.html
	}

	defer httpRequest.Body.Close() // Make sure the reading resources are freed

	// Log extracted HTTP request details
	log.Printf("[HTTPHandler] <<< Request from %s: %s %s %s", clientAddr, httpRequest.Method, httpRequest.URL.String(), httpRequest.Proto)
	var headersForDB strings.Builder
	for name, values := range httpRequest.Header {
		for _, value := range values {
			// log.Printf("[HTTPHandler] Header: %s: %s", name, value)
			headersForDB.WriteString(fmt.Sprintf("%s: %s\n", name, value))
		}
	}
	bodyBytes, _ := io.ReadAll(httpRequest.Body) // Body is in raw bytes so read and convert to string
	bodyString := string(bodyBytes)
	if len(bodyString) > 0 {
		log.Printf("[HTTPHandler] Body (%d bytes): %s", len(bodyString), firstN(bodyString, 200))
	} else {
		log.Printf("[HTTPHandler] Body: (empty)")
	}
	log.Printf("[HTTPHandler] --- End of Request from %s ---", clientAddr)

	// Queue data for database
	if h.httpDbQueue != nil {
		dbEntry := models.HTTPRequest{
			Method:     httpRequest.Method,
			URL:        httpRequest.URL.String(),
			Headers:    headersForDB.String(),
			Body:       bodyString,
			RemoteAddr: clientAddr,
			UserAgent:  httpRequest.UserAgent(),
			TimeStamp:  time.Now(),
		}
		h.httpDbQueue <- dbEntry
		// log.Printf("[HTTPHandler] Queued HTTP request from %s for DB.", clientAddr)
	}

	h.lastRequestInfo = fmt.Sprintf("HTTP %s %s from %s", httpRequest.Method, httpRequest.URL.Path, clientAddr)
	h.lastRequestRecorded = true

	// RESPONSE SECTION

	// Serve the static index.html content
	// Check if index.html was loaded successfully during initialization
	if indexHTMLError != nil {
		// Serve an error if index.html couldn't be loaded (already logged)
		http.Error(connWriter{conn}, "Internal Server Error: Could not load page.", http.StatusInternalServerError)
		log.Printf("[HTTPHandler] >>> Served 500 Internal Server Error (index.html load failed) to %s", clientAddr)
		return
	}

	resp := http.Response{
		StatusCode:    http.StatusOK,
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        make(http.Header),
		ContentLength: int64(len(indexHTMLContent)),
		Body:          io.NopCloser(bytes.NewReader(indexHTMLContent)),
	}
	resp.Header.Set("Content-Type", "text/html; charset=utf-8")
	resp.Header.Set("Server", "Apache/2.4.52 (Ubuntu)") // Common fake server
	resp.Header.Set("Connection", "close")              // Close connection after response

	err = resp.Write(conn)
	if err != nil {
		log.Printf("[HTTPHandler] Error writing static HTTP response to %s: %v", clientAddr, err)
	} else {
		log.Printf("[HTTPHandler] >>> Sent static index.html (200 OK) to %s", clientAddr)
	}

}

/*
######################################################
Creating http.ResponseWriter interface implementation
to send errors conveniently (not really necessary tbh)
######################################################
*/

/*
################################
Logging of sniffed tcp packets
################################
*/

// GetLastRecordedRequest retrieves summary of the last processed request.
func (h *HTTPHandler) GetLastRecordedRequest() (string, bool) {
	return h.lastRequestInfo, h.lastRequestRecorded
} // Helper to use http.Error with net.Conn by providing a minimal http.ResponseWriter
type connWriter struct {
	net.Conn
}

func (cw connWriter) Header() http.Header { return make(http.Header) } // Minimal implementation
func (cw connWriter) WriteHeader(statusCode int) {
	// Minimal: construct a basic status line if needed, but http.Error does this.
	// For simplicity, http.Error will handle writing the status line based on statusCode.
}

// HandlePacket (from gopacket) is now mostly for observation/logging.
// The active listener (startHTTPServer) does the primary request handling.
func (h *HTTPHandler) HandlePacket(packet gopacket.Packet, packetQueue chan []byte) error {
	tcpLayer := packet.Layer(layers.LayerTypeTCP)
	if tcpLayer == nil {
		return nil
	}
	tcp, _ := tcpLayer.(*layers.TCP)
	if tcp == nil {
		return nil
	}

	if tcp.DstPort == 80 || tcp.SrcPort == 80 { // Or other HTTP ports you might sniff
		ipLayer := packet.Layer(layers.LayerTypeIPv4)
		if ipLayer == nil {
			return nil
		}
		ip, _ := ipLayer.(*layers.IPv4)
		if ip == nil {
			return nil
		}

		log.Printf("[HTTPHandler-Sniffer] Sniffed TCP packet on port 80: %s:%d -> %s:%d Flags: %s",
			ip.SrcIP, tcp.SrcPort, ip.DstIP, tcp.DstPort, tcpFlagsToString(tcp))
	}
	return nil
}

// Utility functions (can be shared)
func firstN(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

func tcpFlagsToString(tcp *layers.TCP) string {
	flags := ""
	if tcp.FIN {
		flags += "FIN,"
	}
	if tcp.SYN {
		flags += "SYN,"
	}
	if tcp.RST {
		flags += "RST,"
	}
	if tcp.PSH {
		flags += "PSH,"
	}
	if tcp.ACK {
		flags += "ACK,"
	}
	if tcp.URG {
		flags += "URG,"
	}

	if len(flags) > 0 {
		return flags[:len(flags)-1]
	}
	return "none"
}

