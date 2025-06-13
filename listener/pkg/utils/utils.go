package utils

import (
	"encoding/binary"
	"encoding/json"
	"log"
	"net"
	"os"
	"io/ioutil"
	"github.com/google/gopacket/layers"
	"github.com/joho/godotenv"
)

// Ip2int converts an IP address to a uint32.
func Ip2int(ip net.IP) uint32 {
	if len(ip) == 16 {
		// IPv6 addresses are 16 bytes, IPv4 are 4 bytes.
		// This function is designed for IPv4. If an IPv6 is passed,
		// it's better to panic or return an error than to truncate silently.
		panic("Ip2int: IPv6 address passed, but this function handles IPv4 only")
	}
	// Ensure the IP is an IPv4 address (or an IPv4-mapped IPv6 address)
	ip = ip.To4()
	if ip == nil {
		panic("Ip2int: invalid IP address format")
	}
	return binary.BigEndian.Uint32(ip)
}

// SerializeTCPOptions converts TCP options to a JSON string.
func SerializeTCPOptions(options []layers.TCPOption) string {
	// Convert each TCPOption to a map[string]interface{} for JSON encoding
	convertedOptions := make([]map[string]interface{}, len(options))
	for i, opt := range options {
		convertedOptions[i] = map[string]interface{}{
			"OptionType":   opt.OptionType,
			"OptionLength": opt.OptionLength,
			"OptionData":   opt.OptionData,
		}
	}

	// Marshal the converted options to JSON
	tcpOptionsJSON, err := json.Marshal(convertedOptions)
	if err != nil {
		// Log the error or handle it as appropriate for your application
		log.Printf("Error marshalling TCP options to JSON: %v", err)
		return ""
	}

	return string(tcpOptionsJSON)
}

// GoDotEnvVariable loads a variable from the .env file.
// It's good practice to load the .env file once at application startup
// rather than on every call to this function for performance.
// However, for simplicity in this refactoring, we'll keep it as is.
// Consider refactoring this further if performance becomes an issue.
func GoDotEnvVariable(key string) string {
	// load .env file
	err := godotenv.Load(".env") // Assumes .env is in the current working directory or an ancestor

	if err != nil {
		// Depending on the application's needs, this might be a fatal error
		// or it might be acceptable if environment variables are set directly.
		log.Printf("Warning: Error loading .env file: %v. Relying on environment variables.", err)
	}

	val := os.Getenv(key)
	if val == "" {
		log.Printf("Warning: Environment variable %s not found.", key)
	}
	return val
}

// ReadBinaryFile reads a binary file from the specified path and returns its content as a byte slice.
func ReadBinaryFile() ([]byte, error) {

	path := "/data/secret.png"

	return ioutil.ReadFile(path)
}

// Get the specified cached html page from the cache directory
// And return the content as a string
func GetCachedHTMLPage(pageName string) (string, error) {
	cacheDir := GoDotEnvVariable("CACHE_DIR")
	if cacheDir == "" {
		cacheDir = "/cached_html/" // Default cache directory if not set
	}

	// Print current working directory
	name, err := os.Getwd()
	if err != nil {
		log.Println("[HTML Loader] Could not get current working directory:", err)
		return "", err // Return error if file not found or read fails
	}
	log.Printf("Current working directory: %s", name)

	filePath := cacheDir + pageName
	content, err := os.ReadFile(filePath)

	if err != nil {
		log.Println("[HTML Loader] Could not read cached HTML page:", filePath, "Error:", err)
		return "", err // Return error if file not found or read fails
	}

	return string(content), nil
}
