package models

// Packet is a base struct for network packets, including a timestamp and a flush flag.
type Packet struct {
    Timestamp int64
    Flush     bool `default:"false"`
}

// IpPacket represents an IP packet, embedding the base Packet struct and adding IP-specific fields.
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

// ListenerResponsePacket represents a TCP packet response from the listener
type ListenerResponsePacket struct {
    IpPacket
    SrcPort, DstPort                           uint16
    Seq                                        uint32
    Ack                                        uint32
    DataOffset                                 uint8
    FIN, SYN, RST, PSH, ACK, URG, ECE, CWR, NS bool
    Window                                     uint16
    TCPChecksum                                uint16
    Urgent                                     uint16
    Options                                    string // JSON string of TCP options
    Payload                                    string // Base64 encoded payload
    OriginalPacketID                           uint32 // Reference to the original packet's ID
}