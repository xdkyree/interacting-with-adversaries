package main

import (
	"encoding/base64"
	"encoding/csv"
	"fmt"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
	"github.com/joho/godotenv"
)

func main() {
	time.Sleep(10 * time.Second) // wait for listener to be up

	// Load environment variables from .env file
	err := godotenv.Load()
	if err != nil {
		log.Println("Warning: Error loading .env file:", err)
	}

	// Get CSV filename from environment variable, with default fallback
	csvFilename := os.Getenv("PACKET_CSV_FILE")
	if csvFilename == "" {
		csvFilename = "ack_packets_22.csv" // Default filename if not specified
		log.Printf("No CSV file specified in .env, using default: %s", csvFilename)
	}

	// Get packet limit from environment variable, with default fallback
	packetLimitStr := os.Getenv("PACKET_LIMIT")
	packetLimit := 0 // 0 means no limit
	if packetLimitStr != "" {
		limit, err := strconv.Atoi(packetLimitStr)
		if err != nil {
			log.Printf("Warning: Invalid PACKET_LIMIT value '%s', using no limit: %v", packetLimitStr, err)
		} else {
			packetLimit = limit
			log.Printf("Using packet limit: %d", packetLimit)
		}
	} else {
		log.Println("No packet limit specified, will send all packets from the CSV")
	}

	iface := "eth0"
	dstIP := net.ParseIP("192.168.97.3") // listener container IP
	srcIP := net.ParseIP("192.168.97.4") // adversary container IP

	// Get source MAC address
	srcMAC, err := getInterfaceMAC(iface)
	if err != nil {
		log.Printf("Warning: Failed to get source MAC: %v", err)
		// Use Docker-style MAC address as fallback
		srcMAC = net.HardwareAddr{0x02, 0x42, 0xc0, 0xa8, 0x61, 0x04} // 192.168.97.4
	}

	// Use Docker-style MAC for destination (192.168.97.3)
	dstMAC := net.HardwareAddr{0x02, 0x42, 0xc0, 0xa8, 0x61, 0x03}

	// Open raw socket
	handle, err := pcap.OpenLive(iface, 65536, false, pcap.BlockForever)
	if err != nil {
		log.Fatalf("Error opening interface %s: %v", iface, err)
	}
	defer handle.Close()

	// Process the CSV file and send packets
	log.Printf("Reading packets from CSV file: %s", csvFilename)
	err = processCSVAndSendPackets(csvFilename, handle, srcMAC, dstMAC, srcIP, dstIP, packetLimit)
	if err != nil {
		log.Fatalf("Error processing CSV and sending packets: %v", err)
	}

	log.Println("✅ All packets from CSV file sent to listener")
}

// Helper function to get MAC address for an interface
func getInterfaceMAC(ifaceName string) (net.HardwareAddr, error) {
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return nil, err
	}
	return iface.HardwareAddr, nil
}

// Function to parse boolean value from string
func parseBool(s string) bool {
	return strings.ToLower(s) == "true"
}

// Function to process CSV file and send packets
func processCSVAndSendPackets(filename string, handle *pcap.Handle, srcMAC, dstMAC net.HardwareAddr, srcIP, dstIP net.IP, packetLimit int) error {
	// Open CSV file
	csvPath := fmt.Sprintf("./packets/%s", filename)
	file, err := os.Open(csvPath)
	if err != nil {
		return fmt.Errorf("failed to open CSV file: %v", err)
	}
	defer file.Close()

	// Create CSV reader
	reader := csv.NewReader(file)

	// Read header row
	_, err = reader.Read()
	if err != nil {
		return fmt.Errorf("failed to read CSV header: %v", err)
	}

	// Read and process each row
	packetCount := 0
	for {
		// Check if we've reached the packet limit
		if packetLimit > 0 && packetCount >= packetLimit {
			log.Printf("Reached packet limit of %d packets", packetLimit)
			break
		}

		row, err := reader.Read()
		if err != nil {
			if err.Error() == "EOF" {
				break
			}
			return fmt.Errorf("error reading CSV row: %v", err)
		}

		if len(row) < 29 {
			return fmt.Errorf("invalid CSV row format, expected at least 29 columns")
		}

		// Parse packet data (ignoring rn column and using our own IPs)
		srcPort, err := strconv.ParseUint(row[11], 10, 16)
		if err != nil {
			return fmt.Errorf("error parsing source port: %v", err)
		}

		dstPort, err := strconv.ParseUint(row[12], 10, 16)
		if err != nil {
			return fmt.Errorf("error parsing destination port: %v", err)
		}

		seq, err := strconv.ParseUint(row[13], 10, 32)
		if err != nil {
			return fmt.Errorf("error parsing sequence number: %v", err)
		}

		ack, err := strconv.ParseUint(row[14], 10, 32)
		if err != nil {
			return fmt.Errorf("error parsing acknowledgment number: %v", err)
		}
		data_offset, err := strconv.ParseUint(row[15], 10, 8)
		if err != nil {
			return fmt.Errorf("error parsing data offset: %v", err)
		}

		// Parse TCP flags
		fin := parseBool(row[16])
		syn := parseBool(row[17])
		rst := parseBool(row[18])
		psh := parseBool(row[19])
		ack_flag := parseBool(row[20])
		urg := parseBool(row[21])
		ece := parseBool(row[22])
		cwr := parseBool(row[23])
		ns := parseBool(row[24])

		window, err := strconv.ParseUint(row[25], 10, 16)
		if err != nil {
			window = 14600 // Default window size
		}

		// Get payload (base64 encoded)
		var payload []byte
		if row[28] != "[]" && row[28] != "" {
			// Remove the '+b' prefix if present
			payloadStr := row[28]
			if strings.HasPrefix(payloadStr, "(+b") {
				payloadStr = payloadStr[3:]
				payloadStr = payloadStr[:len(payloadStr)-1]
			}

			// Decode base64
			payload, err = base64.StdEncoding.DecodeString(payloadStr)
			if err != nil {
				log.Printf("Warning: Failed to decode payload (%s): %v", row[28], err)
				payload = []byte{}
			}
		}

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

		// Build TCP layer
		tcpLayer := &layers.TCP{
			SrcPort: layers.TCPPort(srcPort),
			DstPort: layers.TCPPort(dstPort),
			DataOffset: uint8(data_offset),
			Seq:     uint32(seq),
			Ack:     uint32(ack),
			FIN:     fin,
			SYN:     syn,
			RST:     rst,
			PSH:     psh,
			ACK:     ack_flag,
			URG:     urg,
			ECE:     ece,
			CWR:     cwr,
			NS:      ns,
			Window:  uint16(window),
		}

		// Set payload if available
		if len(payload) > 0 {
			tcpLayer.Payload = payload
		}
		tcpLayer.SetNetworkLayerForChecksum(ipLayer)

		// Serialize layers
		buffer := gopacket.NewSerializeBuffer()
		opts := gopacket.SerializeOptions{
			ComputeChecksums: true,
			FixLengths:       true,
		}
		err = gopacket.SerializeLayers(buffer, opts, ethLayer, ipLayer, tcpLayer)
		if err != nil {
			return fmt.Errorf("failed to serialize packet: %v", err)
		}

		// Send packet
		err = handle.WritePacketData(buffer.Bytes())
		if err != nil {
			return fmt.Errorf("failed to send packet: %v", err)
		}

		packetCount++

		// Add a small delay between packets
		time.Sleep(10 * time.Millisecond)
	}

	log.Printf("Sent %d packets from CSV file", packetCount)
	return nil
}
