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

	// Get source MAC address
	srcMAC, err := getInterfaceMAC(iface)
	if err != nil {
		log.Printf("Warning: Failed to get source MAC: %v", err)
		// Use Docker-style MAC address as fallback
		srcMAC = net.HardwareAddr{0x02, 0x42, 0xc0, 0xa8, 0x61, 0x04} // 192.168.97.4
	}

	// Use Docker-style MAC for destination (192.168.97.3)
	dstMAC := net.HardwareAddr{0x02, 0x42, 0xc0, 0xa8, 0x61, 0x03}

	// Build Ethernet layer
	ethLayer := &layers.Ethernet{
		SrcMAC:       srcMAC,
		DstMAC:       dstMAC,
		EthernetType: layers.EthernetTypeIPv4,
	}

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

	// Serialize layers - including the new Ethernet layer
	buffer := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{
		ComputeChecksums: true,
		FixLengths:       true,
	}
	err = gopacket.SerializeLayers(buffer, opts, ethLayer, ipLayer, tcpLayer)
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

// Helper function to get MAC address for an interface
func getInterfaceMAC(ifaceName string) (net.HardwareAddr, error) {
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return nil, err
	}
	return iface.HardwareAddr, nil
}
