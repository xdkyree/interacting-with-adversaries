package database

import (
	"context"
	"encoding/base64"
	"fmt"
	"log"
	"os"
	"sync"
	"time"

	"adversary/pkg/models"
	"adversary/pkg/utils"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

var (
	// CurrentOriginalPacketID tracks the current packet being sent
	CurrentOriginalPacketID uint32

	// ResponseCount tracks how many responses have been received
	ResponseCount int

	// ResponseMutex protects response count
	ResponseMutex sync.Mutex

	// LastResponseTime tracks when the last response was received
	LastResponseTime time.Time
)

// Connect establishes a connection to the ClickHouse database.
func Connect() (driver.Conn, error) {
	// Get database configuration from environment variables.
	dbHost := os.Getenv("DATABASE_HOST")
	if dbHost == "" {
		dbHost = "clickhouse"
	}

	dbPort := os.Getenv("DATABASE_PORT")
	if dbPort == "" {
		dbPort = "9000"
	}

	dbName := os.Getenv("DATABASE")
	if dbName == "" {
		dbName = "views"
	}

	dbUser := os.Getenv("DATABASE_USER")
	dbPassword := os.Getenv("DATABASE_PASSWORD")
	if dbUser == "" || dbPassword == "" {
		return nil, fmt.Errorf("DATABASE_USER and DATABASE_PASSWORD are required")
	}

	// Create a ClickHouse connection
	conn, err := clickhouse.Open(&clickhouse.Options{
		Addr: []string{fmt.Sprintf("%s:%s", dbHost, dbPort)},
		Auth: clickhouse.Auth{
			Database: dbName,
			Username: dbUser,
			Password: dbPassword,
		},
		Settings: clickhouse.Settings{
			"max_execution_time": 60,
		},
		DialTimeout:     time.Second * 10,
		MaxOpenConns:    5,
		MaxIdleConns:    5,
		ConnMaxLifetime: time.Hour,
	})

	if err != nil {
		return nil, fmt.Errorf("failed to connect to ClickHouse: %v", err)
	}

	// Test connection with a ping
	ctx := context.Background()
	if err := conn.Ping(ctx); err != nil {
		return nil, fmt.Errorf("failed to ping ClickHouse: %v", err)
	}

	log.Println("Connected to ClickHouse database successfully")
	return conn, nil
}

// EnsureListenerResponsesTableExists creates the responses table if it doesn't exist
func EnsureListenerResponsesTableExists(conn driver.Conn) error {
	ctx := context.Background()
	query := `
        CREATE TABLE IF NOT EXISTS listener_responses (
            timestamp DateTime64(3),
            original_packet_id UInt32,
            SrcIP UInt32,
            DstIP UInt32,
            IHL UInt8,
            TOS UInt8,
            Length UInt16,
            IpId UInt16,
            Flags UInt8,
            FragOffset UInt16,
            TTL UInt8,
            Protocol UInt8,
            SrcPort UInt16,
            DstPort UInt16,
            Seq UInt32,
            Ack UInt32,
            DataOffset UInt8,
            FIN Boolean,
            SYN Boolean,
            RST Boolean,
            PSH Boolean,
            ACK Boolean,
            URG Boolean,
            ECE Boolean,
            CWR Boolean,
            NS Boolean,
            Window UInt16,
            TCPChecksum UInt16,
            Urgent UInt16,
            Options String,
            Payload String
        ) ENGINE = MergeTree()
        ORDER BY (timestamp, SrcIP, DstIP)
    `
	return conn.Exec(ctx, query)
}

// PrepareListenerResponsesBatch prepares a batch for inserting listener response packets
func PrepareListenerResponsesBatch(conn driver.Conn) (driver.Batch, error) {
	ctx := context.Background()
	return conn.PrepareBatch(ctx, "INSERT INTO listener_responses")
}

// ProcessAndQueueResponsePacket extracts information from a gopacket.Packet,
// converts it into a models.ListenerResponsePacket, and sends it to the responseQueue for database saving.
func ProcessAndQueueResponsePacket(packet gopacket.Packet, responseQueue chan models.ListenerResponsePacket) {
	timestamp := packet.Metadata().Timestamp.UnixNano() / 1000000 // milliseconds

	// Get IP layer
	ipLayer := packet.Layer(layers.LayerTypeIPv4)
	if ipLayer == nil {
		return // Not an IPv4 packet
	}

	ip, _ := ipLayer.(*layers.IPv4)

	// Get TCP layer
	tcpLayer := packet.Layer(layers.LayerTypeTCP)
	if tcpLayer == nil {
		return // Not a TCP packet
	}

	tcp, _ := tcpLayer.(*layers.TCP)

	// Create a base IP packet
	ipPacket := models.IpPacket{
		Packet:     models.Packet{Timestamp: timestamp},
		SrcIP:      utils.Ip2int(ip.SrcIP),
		DstIP:      utils.Ip2int(ip.DstIP),
		IHL:        ip.IHL,
		TOS:        ip.TOS,
		Length:     ip.Length,
		IpId:       ip.Id,
		Flags:      uint8(ip.Flags),
		FragOffset: ip.FragOffset,
		TTL:        ip.TTL,
		Protocol:   uint8(ip.Protocol),
		Checksum:   ip.Checksum,
	}

	// Create response packet and update response tracking
	responsePacket := models.ListenerResponsePacket{
		IpPacket:         ipPacket,
		SrcPort:          uint16(tcp.SrcPort),
		DstPort:          uint16(tcp.DstPort),
		Seq:              tcp.Seq,
		Ack:              tcp.Ack,
		DataOffset:       tcp.DataOffset,
		FIN:              tcp.FIN,
		SYN:              tcp.SYN,
		RST:              tcp.RST,
		PSH:              tcp.PSH,
		ACK:              tcp.ACK,
		URG:              tcp.URG,
		ECE:              tcp.ECE,
		CWR:              tcp.CWR,
		NS:               tcp.NS,
		Window:           tcp.Window,
		TCPChecksum:      tcp.Checksum,
		Urgent:           tcp.Urgent,
		Options:          utils.SerializeTCPOptions(tcp.Options),
		Payload:          base64.StdEncoding.EncodeToString(tcp.Payload),
		OriginalPacketID: CurrentOriginalPacketID,
	}

	// Update response count and time atomically
	ResponseMutex.Lock()
	ResponseCount++
	LastResponseTime = time.Now()
	ResponseMutex.Unlock()

	log.Printf("Received response packet #%d (for original packet ID: %d)",
		ResponseCount, CurrentOriginalPacketID)

	responseQueue <- responsePacket
}

// SaveListenerResponsePackets continuously reads from responseQueue and batches packets for insertion into the database.
func SaveListenerResponsePackets(conn driver.Conn, responseQueue chan models.ListenerResponsePacket) {
	batch, err := PrepareListenerResponsesBatch(conn)
	if err != nil {
		log.Panicf("Failed to prepare response batch: %v", err)
	}

	log.Println("Response batch created for database saving...")

	packetCount := 0
	flushBatch := false

	for {
		select {
		case packet := <-responseQueue:
			if packet.Flush {
				flushBatch = true
				continue
			}

			// Fatih: you need to adjust packet threshold here if sending less packets
			if packetCount >= 10000 || flushBatch {
				log.Println("Saving response packets to database...")
				err = batch.Send()
				if err != nil {
					log.Printf("Error sending response batch to database: %v", err)
				}
				batch, err = PrepareListenerResponsesBatch(conn)
				if err != nil {
					log.Panicf("Failed to re-prepare response batch: %v", err)
				}
				packetCount = 0
				flushBatch = false
			}

			// Convert timestamp to time.Time for ClickHouse DateTime64
			timestamp := time.Unix(packet.Timestamp/1000, (packet.Timestamp%1000)*1000000)

			err = batch.Append(
				timestamp,
				packet.OriginalPacketID,
				packet.SrcIP,
				packet.DstIP,
				packet.IHL,
				packet.TOS,
				packet.Length,
				packet.IpId,
				packet.Flags,
				packet.FragOffset,
				packet.TTL,
				packet.Protocol,
				packet.SrcPort,
				packet.DstPort,
				packet.Seq,
				packet.Ack,
				packet.DataOffset,
				packet.FIN,
				packet.SYN,
				packet.RST,
				packet.PSH,
				packet.ACK,
				packet.URG,
				packet.ECE,
				packet.CWR,
				packet.NS,
				packet.Window,
				packet.TCPChecksum,
				packet.Urgent,
				packet.Options,
				packet.Payload,
			)

			if err != nil {
				log.Printf("ERROR in batching response packet: %v", err)
			}
			packetCount++
		}
	}
}
