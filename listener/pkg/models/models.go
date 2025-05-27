package models

import (
	"time"
)

// Packet is a base struct for network packets, including a timestamp and a flush flag.
type Packet struct {
	Timestamp int64
	Flush     bool `default:"false"`
}

// IpPacket represents an IP packet, embedding the base Packet struct and adding IP-specific fields.	ype IpPacket struct {
type IpPacket struct {
	Packet       // Embed the base Packet struct
	SrcIP, DstIP uint32
	IHL          uint8
	TOS          uint8
	Length       uint16
	IpId         uint16
	Flags        uint8
	FragOffset   uint16
	TTL          uint8
	Protocol     uint8
	Checksum     uint16
}

// TcpPacket represents a TCP packet, embedding the IpPacket struct and adding TCP-specific fields.	ype TcpPacket struct {
type TcpPacket struct {
	IpPacket
	SrcPort, DstPort                           uint16
	Seq                                        uint32
	Ack                                        uint32
	DataOffset                                 uint8
	FIN, SYN, RST, PSH, ACK, URG, ECE, CWR, NS bool
	Window                                     uint16
	TCPChecksum                                uint16 // Note: This field was commented out in the original SaveTCPPackets function in main.go
	Urgent                                     uint16
	Options                                    string // JSON string of TCP options
	Payload                                    string // Base64 encoded payload
}

// HTTPReqest represents an HTTP request to the listener
type HTTPRequest struct {
	Method     string
	URL        string
	Headers    string
	Body       string
	RemoteAddr string
	UserAgent  string
	TimeStamp  time.Time
}

type UploadRequest struct {
	Timestamp     time.Time
	Filename      string
	ContentBase64 string
	ContentType   string
	RemoteAddr    string
	UserAgent     string
}
