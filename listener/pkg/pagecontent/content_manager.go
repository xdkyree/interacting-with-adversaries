package pagecontent

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	// "synackspoofer/pkg/utils" // If utils.GetCachedHTMLPage is still used for pre-created
)

// --- Structs ---

// CachedHTTPResponse holds the complete raw HTTP response string (headers + body)
// This is what your current HTTPHandler.sendHTMLPayload expects (after IP fragmentation).
type CachedHTTPResponse struct {
	RawResponse string    // Full "HTTP/1.1 200 OK\r\n...\r\n\r\n<html>...</html>"
	Timestamp   time.Time // When this entry was put into the in-memory cache
}

// --- 1) Routing decision: only logic, no I/O ---
type RouteDecision struct {
	UseAI          bool
	AIPrompt       string
	PrecreatedFile string
	StatusCode     int
}

// --- Constants and Globals ---

const (
	// Base path where pre-created and AI-generated HTML files are stored.
	ContentStoreBasePath      = "./pkg/cached_html/" // Matches your utils.GetCachedHTMLPage usage
	AIGeneratedDir            = "ai_generated_raw"   // Store raw HTML content here
	PrecreatedDir             = ""                   // Assuming GetCachedHTMLPage looks directly in ContentStoreBasePath
	DefaultCacheTTL           = 15 * time.Minute
	DefaultPrecreatedHTMLFile = "login.html"   // Your current default
	Default404HTMLFile        = "404_raw.html" // A pre-created 404 page (just content, not full HTTP response)
)

var (
	inMemoryCache      = make(map[string]CachedHTTPResponse) // Key: RequestSignature
	inMemoryCacheMutex = sync.RWMutex{}
	loc                *time.Location

	// No separate metadata file in this version, directly check for hashed AI files.
	criticalErrorFallbackContent = []byte("<html><head><title>Server Error</title></head><body><h1>Internal Server Error</h1><p>The server encountered an unexpected condition.</p></body></html>")
)

// --- Initialization ---

func init() {
	mkdirs(ContentStoreBasePath) // For pre-created
	mkdirs(filepath.Join(ContentStoreBasePath, AIGeneratedDir))
	// Make sure to use the time in the netherlands
	var err error
	loc, err = time.LoadLocation("Europe/Amsterdam")
	if err != nil {
		log.Fatalf("Failed to load timezone: %v", err)
	}
}

func mkdirs(path string) {
	if err := os.MkdirAll(path, 0755); err != nil {
		log.Printf("[PageContent] Warning: Could not create directory %s: %v", path, err)
	}
}

// --- AI Generation Placeholder & File Saving ---

// aiGenerateHTML simulates your AI function.
// IMPORTANT: This should return ONLY the HTML body content as []byte.
// The HTTP headers will be constructed separately.
func AiGenerateHTMLBody(prompt string, originalRequest *http.Request) ([]byte, error) {
	log.Printf("[PageContent-AI] Generating HTML body for prompt: '%s', Path: %s", prompt, originalRequest.URL.Path)
	// Simulate AI based on request details
	time.Sleep(20 * time.Millisecond)
	htmlBody := fmt.Sprintf("<h1>AI Generated for: %s %s</h1><p>Prompt: %s</p><p>User-Agent: %s</p>",
		originalRequest.Method, originalRequest.URL.Path, prompt, originalRequest.UserAgent())
	return []byte(htmlBody), nil
}

// Generates a filename for AI content based on the request signature.
func getAIGeneratedFilePath(requestSignature string) string {
	hash := sha256.Sum256([]byte(requestSignature))
	filename := hex.EncodeToString(hash[:16]) + ".html" // Store as .html (just body content)
	return filepath.Join(ContentStoreBasePath, AIGeneratedDir, filename)
}

// --- Core Content Retrieval and HTTP Response Construction ---

func GetCraftedHTTPResponse(req *http.Request) string {
	// Check the cache
	signature := makeRequestSignature(req)
	if response := getCachedResponse(signature); response != "" {
		return response
	}

	// Get the HTML files from disk
	htmlBody, statusCode := getHTMLBodyAndStatus(req, signature)

	// Build the response as a string
	rawResponse := buildRawHTTPResponse(htmlBody, statusCode)

	// Update the cache
	cacheResponse(signature, rawResponse)

	return rawResponse
}

// Process the HTTP method and url, to construct a request signature
func makeRequestSignature(req *http.Request) string {
	normalizedPath := strings.TrimSuffix(req.URL.Path, "/")
	if normalizedPath == "" {
		normalizedPath = "/"
	}
	return fmt.Sprintf("%s:%s", req.Method, normalizedPath)
}

// Try to read from the cache
func getCachedResponse(signature string) string {
	inMemoryCacheMutex.RLock()
	cached, found := inMemoryCache[signature]
	inMemoryCacheMutex.RUnlock()
	if found && time.Since(cached.Timestamp) < DefaultCacheTTL {
		log.Printf("[PageContent] IN-MEMORY CACHE HIT for %s", signature)
		// Update the the timestamp
		return cached.RawResponse
	}
	log.Printf("[PageContent] IN-MEMORY MISS/STALE for %s", signature)
	return ""
}

func decideRoute(req *http.Request) RouteDecision {
	normalizedPath := strings.TrimSuffix(req.URL.Path, "/")
	if normalizedPath == "" {
		normalizedPath = "/"
	}

	decision := RouteDecision{
		StatusCode: http.StatusOK,
	}

	switch req.Method {
	case http.MethodGet:
		switch normalizedPath {
		case "/", "/index.html", "/index.php", "/index", "/login", "/login.php", "/login.html":
			decision.PrecreatedFile = "login.html"
		case "/admin", "/admin.php", "/admin.html", "/administrator", "/wp-admin":
			decision.PrecreatedFile = "admin.html"
		case "/upl", "/upl.html", "/upload":
			decision.PrecreatedFile = "upl.html"
		case "/logout", "/logout.php", "/logout.html":
			decision.PrecreatedFile = "logout.html"
		default:
			decision.UseAI = true
			decision.AIPrompt = fmt.Sprintf("a plausible HTML webpage body for a GET request to '%s'", req.URL.Path)
		}
	case http.MethodPost:
		log.Printf("[RouteDecision] POST to %s", normalizedPath)

		switch normalizedPath {
		case "/login", "/login.php", "/login.html", "/admin.php", "/admin.html", "/wp-login.php":
			decision.PrecreatedFile = "login_failed_fake.html"
		default:
			decision.UseAI = true
			decision.AIPrompt = fmt.Sprintf("a plausible HTML response for POST to '%s'", req.URL.Path)
		}

	default:
		decision.PrecreatedFile = Default404HTMLFile
		decision.StatusCode = http.StatusMethodNotAllowed
	}

	return decision
}

// --- 2) Resolve content: runs AI or loads file based on decision ---
func resolveHTMLBody(decision RouteDecision, requestSignature string, req *http.Request) ([]byte, int) {
	var content []byte
	status := decision.StatusCode

	if decision.UseAI {
		if req.Method == http.MethodPost {
			bodyBytes, err := io.ReadAll(req.Body)
			if err == nil {
				// Update the prompt with the body content
				bodySample := firstNBytes(string(bodyBytes), 50)
				decision.AIPrompt = fmt.Sprintf("%s with body starting: %s", decision.AIPrompt, bodySample)
			}
		}
		aiBody, err := AiGenerateHTMLBody(decision.AIPrompt, req)
		if err != nil {
			log.Printf("[Resolver] AI generation failed: %v", err)
			status = http.StatusInternalServerError
			// fallback to default 404 or error page
			content, _ = os.ReadFile(filepath.Join(ContentStoreBasePath, PrecreatedDir, Default404HTMLFile))
		} else {
			content = aiBody
			aiPath := getAIGeneratedFilePath(requestSignature)
			if writeErr := os.WriteFile(aiPath, content, 0644); writeErr != nil {
				log.Printf("[Resolver] Failed to persist AI file: %v", writeErr)
			} else {
				log.Printf("[Resolver] AI-generated HTML saved: %s", aiPath)
			}
		}
	} else if decision.PrecreatedFile != "" {
		prePath := filepath.Join(ContentStoreBasePath, PrecreatedDir, decision.PrecreatedFile)
		body, err := os.ReadFile(prePath)
		if err != nil {
			log.Printf("[Resolver] Error reading %s: %v. Falling back.", prePath, err)
			content, _ = os.ReadFile(filepath.Join(ContentStoreBasePath, PrecreatedDir, DefaultPrecreatedHTMLFile))
		} else {
			content = body
		}
	}

	if content == nil {
		log.Printf("[Resolver] CRITICAL fallback for %s", requestSignature)
		content = criticalErrorFallbackContent
		if status == http.StatusOK {
			status = http.StatusInternalServerError
		}
	}

	return content, status
}

// --- 3) Orchestrator: simple glue function ---
func routeRequestAndServe(req *http.Request, requestSignature string) ([]byte, int) {
	decision := decideRoute(req)
	body, status := resolveHTMLBody(decision, requestSignature, req)
	return body, status
}

// Check precreated files or serve AI generated files
func getHTMLBodyAndStatus(req *http.Request, signature string) ([]byte, int) {
	// Try AI-generated file first
	aiFilePath := getAIGeneratedFilePath(signature)
	if content, err := os.ReadFile(aiFilePath); err == nil {
		log.Printf("[PageContent] DISK HIT: %s", aiFilePath)
		return content, http.StatusOK
	}

	// Otherwise, route to static, AI, binary or fallback
	return routeRequestAndServe(req, signature)
}

func cacheResponse(signature, response string) {
	inMemoryCacheMutex.Lock()
	inMemoryCache[signature] = CachedHTTPResponse{
		RawResponse: response,
		Timestamp:   time.Now(),
	}
	inMemoryCacheMutex.Unlock()
	log.Printf("[PageContent] IN-MEMORY CACHE UPDATED for NEW ENTRY %s", signature)
}

func buildRawHTTPResponse(htmlBody []byte, statusCode int) string {
	var b strings.Builder
	b.WriteString(fmt.Sprintf("HTTP/1.1 %d %s\r\n", statusCode, http.StatusText(statusCode)))
	b.WriteString("Content-Type: text/html; charset=utf-8\r\n")
	b.WriteString("Server: Apache/2.4.52\r\n")
	b.WriteString("Connection: close\r\n")
	b.WriteString(fmt.Sprintf("Content-Length: %d\r\n", len(htmlBody)))
	b.WriteString("\r\n")
	b.Write(htmlBody)
	return b.String()
}

// generateBinaryFileDownloadResponse is a special case if you have it
// This needs to be called directly if the route matches "/download"
func generateBinaryFileDownloadResponse(filenameToServe string) string {
	// Assuming utils.ReadBinaryFile reads raw bytes from your "pkg/data/"
	// data, err := utils.ReadBinaryFile(filepath.Join("pkg/data", filenameToServe))
	// For this example, let's assume data is already []byte
	data := []byte("dummy binary content for " + filenameToServe) // Replace with actual file read

	var httpResponse strings.Builder
	httpResponse.WriteString("HTTP/1.1 200 OK\r\n")
	httpResponse.WriteString("Content-Type: application/octet-stream\r\n")
	httpResponse.WriteString(fmt.Sprintf("Content-Disposition: attachment; filename=\"%s\"\r\n", filenameToServe))
	httpResponse.WriteString(fmt.Sprintf("Content-Length: %d\r\n", len(data)))
	httpResponse.WriteString("Connection: close\r\n")
	httpResponse.WriteString("\r\n")
	httpResponse.Write(data) // Write binary data directly

	log.Printf("[PageContent] Prepared binary download response for %s", filenameToServe)
	return httpResponse.String()
}

// --- Utility ---
func firstNBytes(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}
