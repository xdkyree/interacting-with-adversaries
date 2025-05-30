package main

import (
	"encoding/base64"
	"encoding/csv"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"adversary/pkg/database"
	"adversary/pkg/models"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
	"github.com/joho/godotenv"
)

// Global variables
var (
	responseQueue chan models.ListenerResponsePacket
)

func main() {
	var interfaceFlag = flag.String("interface", "eth0", "Network interface to use for packet capture and sending")
	flag.Parse()

	time.Sleep(10 * time.Second) // wait for listener to be up

	// Load environment variables from .env file
	err := godotenv.Load()
	if err != nil {
		log.Println("Warning: Error loading .env file:", err)
	}

	if sleep := os.Getenv("ENABLE_SLEEP"); strings.ToLower(sleep) != "false" {
		log.Println("Waiting 10 seconds...")
		time.Sleep(10 * time.Second) // wait for listener to be up
	}

	// Set up database connection
	conn, dbErr := database.Connect()
	if dbErr != nil {
		log.Printf("Warning: Failed to connect to database: %v", dbErr)
		log.Println("Continuing without database functionality")
	} else {
		// Create responses table if it doesn't exist
		if err := database.EnsureListenerResponsesTableExists(conn); err != nil {
			log.Printf("Warning: Failed to create responses table: %v", err)
		} else {
			// Initialize response queue and start worker
			responseQueue = make(chan models.ListenerResponsePacket, 10000)
			go database.SaveListenerResponsePackets(conn, responseQueue)

			// Start capturing responses in a separate goroutine and wait for it to be ready
			readyChan := make(chan bool)
			go captureResponses(*interfaceFlag, readyChan)
			<-readyChan
			log.Println("Response capture and database saving initialized and ready")
		}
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

	// Use CLI flag for interface
	iface := *interfaceFlag
	log.Printf("Using network interface: %s", iface)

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
	sentPackets, err := processCSVAndSendPackets(csvFilename, handle, srcMAC, dstMAC, srcIP, dstIP, packetLimit)
	if err != nil {
		log.Fatalf("Error processing CSV and sending packets: %v", err)
	}

	log.Printf("✅ All packets from CSV file sent to listener (%d packets)", sentPackets)

	// Initialize response tracking if database is available
	if responseQueue != nil {
		// Parameter for waiting - 20 seconds of inactivity before exit
		noResponseTimeout := 20 * time.Second // Max time to wait after the last response

		log.Printf("Waiting for responses from listener (idle timeout %d seconds)...",
			int(noResponseTimeout.Seconds()))

		// Set initial last response time to now
		database.ResponseMutex.Lock()
		database.LastResponseTime = time.Now()
		database.ResponseMutex.Unlock()

		// Start the wait loop
		for {
			// Check if we got all expected responses
			database.ResponseMutex.Lock()
			currentResponseCount := database.ResponseCount
			timeSinceLastResponse := time.Since(database.LastResponseTime)
			database.ResponseMutex.Unlock()

			// Exit conditions
			if currentResponseCount >= sentPackets {
				log.Printf("✅ Received all expected responses (%d of %d)", currentResponseCount, sentPackets)
				break
			}

			if timeSinceLastResponse > noResponseTimeout {
				log.Printf("⚠️ No new responses in %d seconds (got %d of %d expected)",
					int(noResponseTimeout.Seconds()), currentResponseCount, sentPackets)
				break
			}

			// Wait a bit before checking again
			time.Sleep(100 * time.Millisecond)
		}

		// Send a flush signal to ensure all remaining responses are saved
		log.Println("Sending flush signal to save any remaining responses...")
		responseQueue <- models.ListenerResponsePacket{IpPacket: models.IpPacket{Packet: models.Packet{Flush: true}}}
		time.Sleep(1 * time.Second) // Give time for final batch to be processed
		log.Println("Done saving responses.")
	}

	// NEW: Keep capturing packets infinitely to keep container alive
	log.Println("🔄 Entering infinite packet capture mode to keep container alive...")
	log.Println("   - Capturing ALL TCP traffic from listener for analysis")
	log.Println("   - Container will stay running until manually stopped")

	// Open a new handle for infinite capture (or reuse existing one)
	captureHandle, err := pcap.OpenLive(iface, 65536, true, pcap.BlockForever)
	if err != nil {
		log.Fatalf("Error opening interface for infinite capture: %v", err)
	}
	defer captureHandle.Close()

	// Set filter to capture ONLY TCP packets from listener
	filter := "tcp and host 192.168.97.3" // Only TCP traffic from/to listener
	err = captureHandle.SetBPFFilter(filter)
	if err != nil {
		log.Printf("Warning: Failed to set capture filter, capturing all traffic: %v", err)
	}

	log.Printf("📡 Infinite TCP packet capture started on %s - capturing TCP traffic from listener", iface)

	// Infinite packet capture loop
	packetSource := gopacket.NewPacketSource(captureHandle, captureHandle.LinkType())
	packetCount := 0
	for packet := range packetSource.Packets() {
		packetCount++

		// Log every 100 packets to show activity
		if packetCount%100 == 0 {
			log.Printf("📊 Captured %d TCP packets (keeping container alive)", packetCount)
		}

		// Log ONLY TCP packets from listener
		if ipLayer := packet.Layer(layers.LayerTypeIPv4); ipLayer != nil {
			ip, _ := ipLayer.(*layers.IPv4)

			// Log TCP packets only
			if tcpLayer := packet.Layer(layers.LayerTypeTCP); tcpLayer != nil {
				tcp, _ := tcpLayer.(*layers.TCP)
				log.Printf("🔍 TCP traffic: %s:%d -> %s:%d [%s%s%s%s%s%s]",
					ip.SrcIP, tcp.SrcPort, ip.DstIP, tcp.DstPort,
					func() string {
						if tcp.SYN {
							return "SYN "
						} else {
							return ""
						}
					}(),
					func() string {
						if tcp.ACK {
							return "ACK "
						} else {
							return ""
						}
					}(),
					func() string {
						if tcp.FIN {
							return "FIN "
						} else {
							return ""
						}
					}(),
					func() string {
						if tcp.RST {
							return "RST "
						} else {
							return ""
						}
					}(),
					func() string {
						if tcp.PSH {
							return "PSH "
						} else {
							return ""
						}
					}(),
					func() string {
						if tcp.URG {
							return "URG "
						} else {
							return ""
						}
					}())
			}
		}
	}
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

// Function to capture response packets from listener
func captureResponses(interfaceName string, readyChan chan bool) {
	// Open the network interface for packet capture
	handle, err := pcap.OpenLive(interfaceName, 65536, true, pcap.BlockForever)
	if err != nil {
		log.Fatalf("Error opening interface for response capture: %v", err)
	}
	defer handle.Close()

	// Create a packet capture filter to capture ONLY TCP packets from listener IP
	filter := "tcp and src host 192.168.97.3 and dst host 192.168.97.4" // Only TCP traffic from listener
	err = handle.SetBPFFilter(filter)
	if err != nil {
		log.Fatalf("Error setting BPF filter for response capture: %v", err)
	}

	log.Printf("Capturing TCP responses on interface: %s (from listener 192.168.97.3)", interfaceName)

	// Signal that we're ready to capture
	readyChan <- true

	// Packet capture loop
	packetSource := gopacket.NewPacketSource(handle, handle.LinkType())
	for packet := range packetSource.Packets() {
		// Process each TCP packet from listener
		database.ProcessAndQueueResponsePacket(packet, responseQueue)

		// Log TCP packets only
		if ipLayer := packet.Layer(layers.LayerTypeIPv4); ipLayer != nil {
			ip, _ := ipLayer.(*layers.IPv4)

			if tcpLayer := packet.Layer(layers.LayerTypeTCP); tcpLayer != nil {
				tcp, _ := tcpLayer.(*layers.TCP)
				log.Printf("📨 TCP Response captured: %s:%d -> %s:%d",
					ip.SrcIP, tcp.SrcPort, ip.DstIP, tcp.DstPort)
			}
		}
	}
}

// Function to process CSV file and send packets
func processCSVAndSendPackets(filename string, handle *pcap.Handle, srcMAC, dstMAC net.HardwareAddr, srcIP, dstIP net.IP, packetLimit int) (int, error) {
	// Open CSV file
	csvPath := fmt.Sprintf("./packets/%s", filename)
	file, err := os.Open(csvPath)
	if err != nil {
		return 0, fmt.Errorf("failed to open CSV file: %v", err)
	}
	defer file.Close()

	// Create CSV reader
	reader := csv.NewReader(file)

	// Read header row
	_, err = reader.Read()
	if err != nil {
		return 0, fmt.Errorf("failed to read CSV header: %v", err)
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
			return 0, fmt.Errorf("error reading CSV row: %v", err)
		}

		if len(row) < 29 {
			return 0, fmt.Errorf("invalid CSV row format, expected at least 29 columns")
		}

		// Increment the packet ID for tracking
		database.CurrentOriginalPacketID = uint32(packetCount + 1)

		// Parse packet data (ignoring rn column and using our own IPs)
		srcPort, err := strconv.ParseUint(row[11], 10, 16)
		if err != nil {
			return 0, fmt.Errorf("error parsing source port: %v", err)
		}

		dstPort, err := strconv.ParseUint(row[12], 10, 16)
		if err != nil {
			return 0, fmt.Errorf("error parsing destination port: %v", err)
		}

		seq, err := strconv.ParseUint(row[13], 10, 32)
		if err != nil {
			return 0, fmt.Errorf("error parsing sequence number: %v", err)
		}

		ack, err := strconv.ParseUint(row[14], 10, 32)
		if err != nil {
			return 0, fmt.Errorf("error parsing acknowledgment number: %v", err)
		}

		data_offset, err := strconv.ParseUint(row[15], 10, 8)
		if err != nil {
			return 0, fmt.Errorf("error parsing data offset: %v", err)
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
			SrcPort:    layers.TCPPort(srcPort),
			DstPort:    layers.TCPPort(dstPort),
			DataOffset: uint8(data_offset),
			Seq:        uint32(seq),
			Ack:        uint32(ack),
			FIN:        fin,
			SYN:        syn,
			RST:        rst,
			PSH:        psh,
			ACK:        ack_flag,
			URG:        urg,
			ECE:        ece,
			CWR:        cwr,
			NS:         ns,
			Window:     uint16(window),
		}

		// Set payload if available
		Payload := gopacket.Payload(payload)
		tcpLayer.SetNetworkLayerForChecksum(ipLayer)

		// Serialize layers
		buffer := gopacket.NewSerializeBuffer()
		opts := gopacket.SerializeOptions{
			ComputeChecksums: true,
			FixLengths:       true,
		}
		err = gopacket.SerializeLayers(buffer, opts, ethLayer, ipLayer, tcpLayer, Payload)
		if err != nil {
			return 0, fmt.Errorf("failed to serialize packet: %v", err)
		}

		// Send packet
		err = handle.WritePacketData(buffer.Bytes())
		if err != nil {
			return 0, fmt.Errorf("failed to send packet: %v", err)
		}
		log.Printf("Sent packet %d", packetCount)

		packetCount++

		// Add a small delay between packets
		time.Sleep(10 * time.Millisecond)
	}

	log.Printf("Sent %d packets from CSV file", packetCount)
	return packetCount, nil
}
