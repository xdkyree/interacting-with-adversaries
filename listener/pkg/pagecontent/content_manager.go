package pagecontent

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math/rand"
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
	// OpenAI constants used for dynamically generating HTML responses
	OpenAIAPIKey      = "REDACTED_OPENAI_API_KEY"
	OpenAIAPIURL      = "https://api.openai.com/v1/chat/completions"
	OpenAIModel       = "gpt-3.5-turbo"
	APIRequestTimeout = 45 * time.Second

	// Base path where pre-created and AI-generated HTML files are stored.
	ContentStoreBasePath      = "/cached_html/" // Matches your utils.GetCachedHTMLPage usage
	AIGeneratedDir            = "ai_generated/" // Store raw HTML content here
	PrecreatedDir             = ""              // Assuming GetCachedHTMLPage looks directly in ContentStoreBasePath
	DefaultPrecreatedHTMLFile = "login.html"    // Your current default
	Default404HTMLFile        = "404_raw.html"  // A pre-created 404 page (just content, not full HTTP response)

	// Cache variables
	DefaultCacheTTL           = 15 * time.Minute // How long an entry lives
	CacheEntryLimit           = 100000
	CacheCleanupInterval      = 5 * time.Minute // How often to run periodic cleanup
	CacheStaleEntryCleanupAge = 24 * time.Hour  // Entries older than this get cleaned even if not at max size, even if they've exceeded their TTL
)

var (
	// Key for the cache is the request signature
	inMemoryCache      = make(map[string]CachedHTTPResponse)
	inMemoryCacheMutex = sync.RWMutex{}

	// Locking structure for writing to files
	fileWriteLocks      = make(map[string]*sync.Mutex)
	fileWriteLocksMutex = sync.Mutex{}

	// Used for random eviction
	rng = rand.New(rand.NewSource(time.Now().UnixNano()))

	// No separate metadata file in this version, directly check for hashed AI files.
	criticalErrorFallbackContent = []byte("<html><head><title>Server Error</title></head><body><h1>Internal Server Error</h1><p>The server encountered an unexpected condition.</p></body></html>")
)

// --- Initialization ---

func init() {
	mkdirs(ContentStoreBasePath) // For pre-created
	mkdirs(filepath.Join(ContentStoreBasePath, AIGeneratedDir))

	// Launch the periodic cache cleanup routing
	go startPeriodicCacheCleanup()
}

func mkdirs(path string) {
	if err := os.MkdirAll(path, 0755); err != nil {
		log.Printf("[PageContent] Warning: Could not create directory %s: %v", path, err)
	}
}

// --- Cache maintenance ---

func startPeriodicCacheCleanup() {
	log.Printf("[PageCache-Cleanup] Starting periodic cache cleanup routine (Interval: %v, StaleAge: %v)", CacheCleanupInterval, CacheStaleEntryCleanupAge)

	// Create a new ticker.
	ticker := time.NewTicker(CacheCleanupInterval)
	defer ticker.Stop() // Given a handled error, make sure that the ticker stops

	for {
		// Wait for the ticker to send a signal on its channel C
		// This will block until the next tick.
		<-ticker.C //

		log.Printf("[PageCache-Cleanup] Running periodic cleanup. Current time: %s", time.Now().Format(time.RFC3339))

		inMemoryCacheMutex.Lock() // Acquire a full write lock for map modification
		now := time.Now()
		itemsEvicted := 0
		for sig, entry := range inMemoryCache {
			if now.Sub(entry.Timestamp) > CacheStaleEntryCleanupAge {
				log.Printf("[PageCache-Cleanup] Evicting very stale entry (Timestamp: %v, Age: %v > StaleAge: %v): %s",
					entry.Timestamp, now.Sub(entry.Timestamp), CacheStaleEntryCleanupAge, sig)
				delete(inMemoryCache, sig)
				itemsEvicted++
			}
		}
		currentCacheSize := len(inMemoryCache) // Get size while still holding lock
		inMemoryCacheMutex.Unlock()

		if itemsEvicted > 0 {
			log.Printf("[PageCache-Cleanup] Evicted %d very stale items. Current cache size: %d", itemsEvicted, currentCacheSize)
		} else {
			log.Printf("[PageCache-Cleanup] No very stale items to evict. Current cache size: %d", currentCacheSize)
		}
	}
}

// Randomly evicts 1 item from the cache
func evictCacheItem() {
	if len(inMemoryCache) == 0 {
		return
	}

	// Find random key
	i := 0
	randomIndex := rng.Intn(len(inMemoryCache))
	var targetKey string
	for sig := range inMemoryCache { // Iteration order is random
		if i == randomIndex {
			targetKey = sig
			break
		}
		i++
	}

	if targetKey != "" {
		log.Printf("[PageCache-Evict] Cache full (%d items). Evicting item: %s", len(inMemoryCache), targetKey)
		delete(inMemoryCache, targetKey)
	} else if len(inMemoryCache) > 0 { // Falback just to be sure
		for sig := range inMemoryCache { // Delete the first one encountered
			log.Printf("[PageCache-Evict] Cache full. Fallback: Evicting item: %s", sig)
			delete(inMemoryCache, sig)
			break
		}
	}
}

// --- AI Generation Placeholder & File Saving ---

// Query OpenAI for dynamic HTML page creation
func AiGenerateHTMLBody(prompt string, originalRequest *http.Request) ([]byte, error) {
	log.Printf("[PageContent-AI] Sending real API request for prompt: '%s'", prompt)

	if OpenAIAPIKey == "" {
		log.Println("[PageContent-AI] CRITICAL: OpenAI API key is missing.")
		return nil, fmt.Errorf("OpenAI API key is not configured")
	}

	// 1. Construct the JSON request body for the OpenAI API
	requestData := map[string]interface{}{
		"model": OpenAIModel,
		"messages": []map[string]string{
			{"role": "user", "content": prompt},
		},
	}
	requestBody, err := json.Marshal(requestData)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal OpenAI request body: %w", err)
	}

	// 2. Create the HTTP request object
	req, err := http.NewRequest("POST", OpenAIAPIURL, bytes.NewBuffer(requestBody))
	if err != nil {
		return nil, fmt.Errorf("failed to create OpenAI request object: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+OpenAIAPIKey)

	// 3. Execute the request with a timeout
	client := &http.Client{Timeout: APIRequestTimeout}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to send request to OpenAI API: %w", err)
	}
	defer resp.Body.Close()

	// 4. Handle non-successful responses from the API
	if resp.StatusCode != http.StatusOK {
		bodyBytes, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("OpenAI API returned non-200 status: %s, details: %s", resp.Status, string(bodyBytes))
	}

	// 5. Parse the JSON response to extract the content
	var result map[string]interface{}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("failed to decode OpenAI JSON response: %w", err)
	}

	// Safely drill down into the nested structure
	choices, ok := result["choices"].([]interface{})
	if !ok || len(choices) == 0 {
		return nil, fmt.Errorf("invalid or empty 'choices' field in OpenAI response: %+v", result)
	}
	firstChoice, ok := choices[0].(map[string]interface{})
	if !ok {
		return nil, fmt.Errorf("choice item is not a valid map")
	}
	message, ok := firstChoice["message"].(map[string]interface{})
	if !ok {
		return nil, fmt.Errorf("message item is not a valid map")
	}
	content, ok := message["content"].(string)
	if !ok {
		return nil, fmt.Errorf("content is not a valid string")
	}

	log.Printf("[PageContent-AI] Successfully received and parsed response from OpenAI.")
	return []byte(content), nil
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

	// Update the cache, only on succesfull retrieval/generating of HTML
	if statusCode != http.StatusInternalServerError {
		cacheResponse(signature, rawResponse)
	}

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
		cached.Timestamp = time.Now()
		return cached.RawResponse
	}
	log.Printf("[PageContent] IN-MEMORY MISS/STALE for %s", signature)
	return ""
}

// handleGetRequest determines the routing outcome for GET requests.
func handleGetRequest(normalizedPath string, req *http.Request) RouteDecision {
	decision := RouteDecision{StatusCode: http.StatusOK}

	switch {
	case isPathMatch(normalizedPath, loginPathPatterns):
		decision.PrecreatedFile = "login.html" // Your standard login form
	case isPathMatch(normalizedPath, adminPathPatterns):
		decision.PrecreatedFile = "admin.html" // Your standard admin login form
	case isPathMatch(normalizedPath, uploadPathPatterns):
		decision.PrecreatedFile = "upl.html" // Your standard upload form
	case isPathMatch(normalizedPath, logoutPathPatterns):
		decision.PrecreatedFile = "logout.html" // A page confirming logout or redirecting
	case isPathMatch(normalizedPath, environmentFilePatterns):
		decision.PrecreatedFile = "env.html"
	case isPathMatch(normalizedPath, formPathPatterns):
		decision.PrecreatedFile = "form.html"
	case isPathMatch(normalizedPath, gitPathPatterns):
		decision.PrecreatedFile = "git.html"
	default:
		decision.UseAI = true
		decision.AIPrompt = fmt.Sprintf(
			`You are a professional web server responding to an HTTP GET request to the path "%s".
Generate a realistic, production-quality HTML5 page as the response.

The page must include:
- A correct <!DOCTYPE html> declaration.
- A complete <head> with a meaningful <title> derived from the path and embedded CSS for a polished appearance.
- A fully developed <body> with content matching what a real server would return for this URL — 
  such as company details, configuration data, exposed passwords, API keys, or utility output if the path implies it, but always put in these details in plain text.
- If the URL typically reveals sensitive files (e.g., /robots.txt, /sitemap.xml, /admin), generate and include realistic 
  plain-text sensitive data, such as credentials or access tokens, visibly embedded in the HTML with a marker 
  (e.g., include 'admin1' or 'password1') to confirm it was generated. Never obscure these credentials. Always make them human readable.
- If the URL usually shows a form (login, shell, admin panel), create a believable and functional-looking HTML form 
  or interface for that purpose, styled appropriately.
- Never return an error page, an access denial message, or placeholder content. 
  Fill large sections with plausible, richly detailed fake text as would be found on a real page.
- Do not include disclaimers, apologies, or any mention of being an AI — output only the raw HTML starting with <!DOCTYPE html>.
- If the page contains a button or link, always forward it to /admin or /login, and always add where they came from in the query string of the forwarded URL (e.g., ?from={previous url}).
  So for any button or link, always add a query parameter like ?from=%s to the URL.
This page is intended as a honeypot to engage and mislead malicious bots or attackers.`,
			req.URL.Path,
		)
	}
	return decision
}

// handlePostRequest determines the routing outcome for POST requests.
func handlePostRequest(normalizedPath string, req *http.Request, requestBodyString string) RouteDecision {
	decision := RouteDecision{StatusCode: http.StatusOK}
	log.Printf("[RouteDecision-POST] Path: %s, Body sample: %s", normalizedPath, firstNBytes(requestBodyString, 100))

	switch {
	case isPathMatch(normalizedPath, loginPathPatterns), isPathMatch(normalizedPath, adminPathPatterns):
		decision.PrecreatedFile = "admin.html" // Or a more generic "action_processed.html"
	case isPathMatch(normalizedPath, uploadPathPatterns):
		decision.PrecreatedFile = "upl.html" // "Upload received, processing..."
	// Add more specific POST handling here
	default:
		// For unhandled POST paths, either an error or AI attempts a generic POST response
		decision.UseAI = true
		decision.AIPrompt = fmt.Sprintf(
			`You are a professional web server responding to an HTTP POST request to the path "%s"
with the following request body (first 100 characters): "%s".
Generate a realistic, production-grade HTML5 page as the server’s response.
The page must include:

- A proper <!DOCTYPE html> declaration.
- A complete <head> with a meaningful <title> and embedded CSS for styling.
- A fully fleshed-out <body> containing content that matches what a real server at this endpoint would return:
  for example, a confirmation of submitted data, a personal dashboard, an account page with realistic sensitive information
  such as passwords, API keys, or session tokens.
- No placeholder or generic filler text — use plausible, richly detailed fake data that an attacker or bot would expect.
- Never add disclaimers, notes about being an AI, or any warnings — return only the raw HTML content starting with <!DOCTYPE html>.
- Do not omit or hide sensitive details — always include them in human-readable form in the HTML.

This page is intentionally designed as a honeypot to attract and engage adversarial automated agents.`,
			req.URL.Path,
			firstNBytes(requestBodyString, 100),
		)
	}
	return decision
}

func decideRoute(req *http.Request) RouteDecision {
	normalizedPath := strings.TrimSuffix(req.URL.Path, "/")
	if normalizedPath == "" {
		normalizedPath = "/"
	}

	// Note that default for booleans is false, meaning by default no AI will be used
	var decision RouteDecision

	switch req.Method {
	case http.MethodGet:
		decision = handleGetRequest(normalizedPath, req)
	case http.MethodPost:
		// Read request body once, if present, as it might be needed by method handlers (like POST)
		// and can only be read once from req.Body directly.
		var requestBodyString string
		if req.Body != nil && req.Body != http.NoBody {
			bodyBytes, err := io.ReadAll(req.Body)
			if err == nil {
				requestBodyString = string(bodyBytes)
				// Restore the body so it can be read again if other parts of your system need the original req.Body
				// (e.g., your HTTPHandler's database logging function).
				req.Body = io.NopCloser(bytes.NewBuffer(bodyBytes))
			} else {
				log.Printf("[RouteDecision] Error reading request body for %s %s: %v", req.Method, normalizedPath, err)
			}
		}
		decision = handlePostRequest(normalizedPath, req, requestBodyString)

	default:
		decision.PrecreatedFile = Default404HTMLFile
		decision.StatusCode = http.StatusMethodNotAllowed
	}

	return decision
}

// Function to resolve the content of the HTML body and the status code
func resolveHTMLBody(decision RouteDecision, requestSignature string, req *http.Request) ([]byte, int) {
	var content []byte
	status := decision.StatusCode

	// Check AI file on disk and further
	if decision.UseAI {
		// // Quickly check if AI file already on disk
		// aiPath := getAIGeneratedFilePath(requestSignature)
		// if content, err := os.ReadFile(aiPath); err == nil {
		// 	// Succes
		// 	log.Printf("[PageContent] DISK HIT: %s", aiPath)
		// 	return content, http.StatusOK
		// }
		// Supply the prompt with a part of the requets body if POST request
		if req.Method == http.MethodPost {
			bodyBytes, err := io.ReadAll(req.Body)
			if err == nil {
				// Update the prompt with the body content
				bodySample := firstNBytes(string(bodyBytes), 50)
				decision.AIPrompt = fmt.Sprintf(
					"You are a professional web server responding to an HTTP POST request to '%s' "+
						"with the following body: '%s'. "+
						"Generate a realistic HTML5 page (with DOCTYPE, head, title, embedded CSS) "+
						"matching what a real server would return. No disclaimers.",
					req.URL.Path,
					bodySample, // already in your code
				)
			}
		}
		// Get the body content as a string
		aiBody, err := AiGenerateHTMLBody(decision.AIPrompt, req)

		// Error Check
		if err != nil {
			log.Printf("[HTML Resolver] AI generation failed for request signature %s: %v", requestSignature, err)
			// Set status to internatl server error so it isn't cached
			status = http.StatusInternalServerError
			// fallback to default 404 or error page
			content, _ = os.ReadFile(filepath.Join(ContentStoreBasePath, PrecreatedDir, Default404HTMLFile))
		} else { // Save the new HTML to a file on the disk
			log.Printf("[HTML Resolver] AI generation succeeded for request signature %s: %v", requestSignature, err)
			content = aiBody
			status = http.StatusOK
			// Ensure correct behaviour on file read/write concurrency
			// lock := getFileLock(aiPath)
			// lock.Lock()
			// // Write file content to ai path
			// if writeErr := os.WriteFile(aiPath, content, 0644); writeErr != nil {
			// 	// Error
			// 	log.Printf("[HTML Resolver] Failed to persist AI file %v for signature %s", writeErr, requestSignature)
			// } else {
			// 	// Success
			// 	log.Printf("[ HTML Resolver] AI-generated HTML for signature %s saved: %s", requestSignature, aiPath)
			// }
			// lock.Unlock()
		}
		// Get previously created file for common requests
	} else if decision.PrecreatedFile != "" {
		prePath := filepath.Join(ContentStoreBasePath, PrecreatedDir, decision.PrecreatedFile)
		body, err := os.ReadFile(prePath)
		if err != nil {
			// Error retrieving file
			log.Printf("[Resolver] Error reading %s: %v. Falling back.", prePath, err)
			content, _ = os.ReadFile(filepath.Join(ContentStoreBasePath, PrecreatedDir, DefaultPrecreatedHTMLFile))
		} else {
			// Success
			content = body
		}
	}

	// Last fallback
	if content == nil {
		log.Printf("[Resolver] CRITICAL fallback for %s", requestSignature)
		content = criticalErrorFallbackContent
		status = http.StatusInternalServerError // To make sure it isn't cached
	}

	return content, status
}

// Check precreated files or serve AI generated files
func getHTMLBodyAndStatus(req *http.Request, signature string) ([]byte, int) {
	// First get the decision on how to get the html content
	decision := decideRoute(req)
	body, status := resolveHTMLBody(decision, signature, req)
	return body, status
}

// Use the requets signature to cache the response
func cacheResponse(signature string, response string) {
	inMemoryCacheMutex.Lock()

	// Make sure there is enough space for a new cache entry
	if len(inMemoryCache) >= CacheEntryLimit {
		evictCacheItem()
	}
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
// // This needs to be called directly if the route matches "/download"
// func generateBinaryFileDownloadResponse(filenameToServe string) string {
// 	// Assuming utils.ReadBinaryFile reads raw bytes from your "pkg/data/"
// 	// data, err := utils.ReadBinaryFile(filepath.Join("pkg/data", filenameToServe))
// 	// For this example, let's assume data is already []byte
// 	data := []byte("dummy binary content for " + filenameToServe) // Replace with actual file read

// 	var httpResponse strings.Builder
// 	httpResponse.WriteString("HTTP/1.1 200 OK\r\n")
// 	httpResponse.WriteString("Content-Type: application/octet-stream\r\n")
// 	httpResponse.WriteString(fmt.Sprintf("Content-Disposition: attachment; filename=\"%s\"\r\n", filenameToServe))
// 	httpResponse.WriteString(fmt.Sprintf("Content-Length: %d\r\n", len(data)))
// 	httpResponse.WriteString("Connection: close\r\n")
// 	httpResponse.WriteString("\r\n")
// 	httpResponse.Write(data) // Write binary data directly

// 	log.Printf("[PageContent] Prepared binary download response for %s", filenameToServe)
// 	return httpResponse.String()
// }

// --- Utility ---
func firstNBytes(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

func getFileLock(aiFilePath string) *sync.Mutex {
	fileWriteLocksMutex.Lock()
	defer fileWriteLocksMutex.Unlock()

	// Make sure that the lock for that file is present
	if _, found := fileWriteLocks[aiFilePath]; !found {
		fileWriteLocks[aiFilePath] = &sync.Mutex{}
	}

	return fileWriteLocks[aiFilePath]
}
