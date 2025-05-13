package protocols

import (
	"github.com/google/gopacket"
)

// ProtocolHandler defines the interface for handling different network protocols.
// Each protocol-specific handler will implement this interface to process packets
// and potentially forge responses.
type ProtocolHandler interface {
	// HandlePacket processes an incoming packet and sends any responses to the packetQueue.
	HandlePacket(packet gopacket.Packet, packetQueue chan []byte) error
}
