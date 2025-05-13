package main

import (
	"log"
	"net"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

func main() {
	time.Sleep(10 * time.Second) // wait for listener to be up

	iface := "eth0"
	dstIP := net.ParseIP("192.168.97.3") // listener container IP
	srcIP := net.ParseIP("192.168.97.4") // adversary container IP

	dstPort := layers.TCPPort(12345) // any port
	srcPort := layers.TCPPort(44444) // any port

	// Open raw socket
	handle, err := pcap.OpenLive(iface, 65536, false, pcap.BlockForever)
	if err != nil {
		log.Fatalf("Error opening interface %s: %v", iface, err)
	}
	defer handle.Close()

	// Build IPv4 layer
	ipLayer := &layers.IPv4{
		Version:  4,
		TTL:      64,
		SrcIP:    srcIP,
		DstIP:    dstIP,
		Protocol: layers.IPProtocolTCP,
	}

	// Build TCP SYN layer
	tcpLayer := &layers.TCP{
		SrcPort: srcPort,
		DstPort: dstPort,
		Seq:     1105024978,
		SYN:     true,
		Window:  14600,
	}
	tcpLayer.SetNetworkLayerForChecksum(ipLayer)

	// Serialize layers
	buffer := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{
		ComputeChecksums: true,
		FixLengths:       true,
	}
	err = gopacket.SerializeLayers(buffer, opts, ipLayer, tcpLayer)
	if err != nil {
		log.Fatalf("Failed to serialize packet: %v", err)
	}

	// Send packet
	err = handle.WritePacketData(buffer.Bytes())
	if err != nil {
		log.Fatalf("Failed to send packet: %v", err)
	}

	log.Println("✅ SYN packet sent to listener")
}
