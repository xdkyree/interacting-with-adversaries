package utils

import (
    "fmt"
    "log"
    "net"
    "os"

    "github.com/google/gopacket/layers"
    "github.com/joho/godotenv"
)

// Ip2int converts a net.IP to a uint32
func Ip2int(ip net.IP) uint32 {
    if len(ip) == 16 {
        return uint32(ip[12])<<24 | uint32(ip[13])<<16 | uint32(ip[14])<<8 | uint32(ip[15])
    }
    return uint32(ip[0])<<24 | uint32(ip[1])<<16 | uint32(ip[2])<<8 | uint32(ip[3])
}

// SerializeTCPOptions converts TCP options to a string representation
func SerializeTCPOptions(options []layers.TCPOption) string {
    if len(options) == 0 {
        return "[]"
    }
    // Simple serialization - could be improved with proper JSON formatting
    return fmt.Sprintf("[%d options]", len(options))
}

// GoDotEnvVariable loads a variable from the .env file or from environment variables
func GoDotEnvVariable(key string, defaultValue string) string {
    val := os.Getenv(key)
    if val == "" {
        return defaultValue
    }
    return val
}

func init() {
    // Load .env file if present
    if err := godotenv.Load(); err != nil {
        log.Println("No .env file found, using environment variables")
    }
}