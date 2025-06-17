package database

import (
	"context"
	b64 "encoding/base64"
	"fmt"
	"log"
	"time"

	"synackspoofer/pkg/models"
	"synackspoofer/pkg/protocols"
	"synackspoofer/pkg/utils"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// Connect establishes a connection to the ClickHouse database.
func Connect() (driver.Conn, error) {
	var (
		ctx     = context.Background()
		retries = 5
		conn    driver.Conn
		err     error
	)

	for i := 1; i <= retries; i++ {
		conn, err = clickhouse.Open(&clickhouse.Options{
			Addr: []string{utils.GoDotEnvVariable("DATABASE_HOST") + ":" + utils.GoDotEnvVariable("DATABASE_PORT")},
			Auth: clickhouse.Auth{
				Database: utils.GoDotEnvVariable("DATABASE"),
				Username: utils.GoDotEnvVariable("DATABASE_USER"),
				Password: utils.GoDotEnvVariable("DATABASE_PASSWORD"),
			},
			ClientInfo: clickhouse.ClientInfo{
				Products: []struct {
					Name    string
					Version string
				}{
					{Name: utils.GoDotEnvVariable("DATABASE_CLIENT_NAME"), Version: utils.GoDotEnvVariable("VERSION")},
				},
			},
			Debugf: func(format string, v ...interface{}) {
				fmt.Printf(format, v...)
			},
		})

		if err == nil {
			if err = conn.Ping(ctx); err == nil {
				fmt.Println("✅ Successfully connected to ClickHouse!")
				return conn, nil
			}
		}

		fmt.Printf("⚠️ ClickHouse connection attempt %d/%d failed: %v\n", i, retries, err)
		time.Sleep(3 * time.Second)
	}

	return nil, fmt.Errorf("❌ failed to connect to ClickHouse after %d retries: %w", retries, err)
}

// Query executes a query against the database.
func Query(conn driver.Conn, query string) (driver.Rows, error) {
	ctx := context.Background()
	rows, err := conn.Query(ctx, query)
	if err != nil {
		return nil, err
	}
	return rows, nil
}

// ProcessAndQueuePacketForDB extracts information from a gopacket.Packet,
// converts it into a models.TcpPacket, and sends it to the tcpQueue for database saving.
// Accepts an sshHandler to try and getthe command for SSH packet payloads.
func ProcessAndQueuePacketForDB(packet gopacket.Packet, tcpQueue chan (models.TcpPacket), sshHandler *protocols.SSHHandler) {
	timestamp := packet.Metadata().Timestamp.Unix() * 1000
	// Get IP layer
	ipLayer := packet.Layer(layers.LayerTypeIPv4)

	if ipLayer != nil {
		ip, _ := ipLayer.(*layers.IPv4)

		var ippacket models.IpPacket
		ippacket.Timestamp = timestamp
		ippacket.SrcIP = utils.Ip2int(ip.SrcIP)
		ippacket.DstIP = utils.Ip2int(ip.DstIP)
		ippacket.IHL = ip.IHL
		ippacket.TOS = ip.TOS
		ippacket.Length = ip.Length
		ippacket.IpId = ip.Id
		ippacket.Flags = uint8(ip.Flags)
		ippacket.FragOffset = ip.FragOffset
		ippacket.TTL = ip.TTL
		ippacket.Protocol = uint8(ip.Protocol)
		ippacket.Checksum = ip.Checksum

		// Let's see the type of the packet
		tcpLayer := packet.Layer(layers.LayerTypeTCP)

		if tcpLayer != nil {
			tcp, _ := tcpLayer.(*layers.TCP)

			var tcppacket models.TcpPacket

			// Save IP header to packet
			tcppacket.IpPacket = ippacket

			// Save TCP header to Packet
			tcppacket.SrcPort = uint16(tcp.SrcPort)
			tcppacket.DstPort = uint16(tcp.DstPort)
			tcppacket.Seq = tcp.Seq
			tcppacket.Ack = tcp.Ack
			tcppacket.DataOffset = tcp.DataOffset
			tcppacket.SYN = tcp.SYN
			tcppacket.ACK = tcp.ACK
			tcppacket.RST = tcp.RST
			tcppacket.FIN = tcp.FIN
			tcppacket.PSH = tcp.PSH
			tcppacket.URG = tcp.URG
			tcppacket.ECE = tcp.ECE
			tcppacket.CWR = tcp.CWR
			tcppacket.NS = tcp.NS
			tcppacket.Window = tcp.Window
			tcppacket.TCPChecksum = tcp.Checksum // Renamed from Checksum in original struct to avoid conflict with IpPacket.Checksum
			tcppacket.Urgent = tcp.Urgent
			tcppacket.Options = utils.SerializeTCPOptions(tcp.Options)

			// Handle payload
			if (tcp.DstPort == 22 || tcp.SrcPort == 22) && len(tcp.Payload) > 0 {
				commandUsedAsPayload := false
				if sshHandler != nil {
					if cmd, cmdOk := sshHandler.GetLastRecordedCommand(); cmdOk {
						tcppacket.Payload = cmd
						commandUsedAsPayload = true
					}
				}

				if !commandUsedAsPayload {
					// If no command was available from sshHandler, or sshHandler was nil,
					// store the raw payload (likely encrypted SSH traffic or handshake data).
					tcppacket.Payload = string(tcp.Payload)
				}
			} else if len(tcp.Payload) > 0 {
				tcppacket.Payload = b64.StdEncoding.EncodeToString(tcp.Payload)
			} else {
				tcppacket.Payload = ""
			}

			tcpQueue <- tcppacket
		}
	}
}

func prepareTCPBatch(conn driver.Conn) (driver.Batch, error) {
	ctx := context.Background()
	return conn.PrepareBatch(ctx, "INSERT INTO tcppackets", driver.WithReleaseConnection())
}

// EnsureHTTPRequestsTableExists creates the requests table if it doesn't exist
func EnsureHTTPRequestsTableExists(conn driver.Conn) error {
	ctx := context.Background()
	query := `
		CREATE TABLE IF NOT EXISTS http_requests (
			method String,
			url String,
			headers String,
			body String,
			remote_addr String,
			user_agent String,
			timestamp DateTime DEFAULT now(),
		) ENGINE = MergeTree()
		ORDER BY (timestamp, remote_addr)
	`
	return conn.Exec(ctx, query)
}

// Makes sure that the secondary table for http requests exists, used for comparison of results of new version
func EnsureHTTPRequestsTable2Exists(conn driver.Conn) error {
	ctx := context.Background()
	query := `
		CREATE TABLE IF NOT EXISTS http_requests2 (
			method String,
			url String,
			headers String,
			body String,
			remote_addr String,
			user_agent String,
			timestamp DateTime DEFAULT now(),
		) ENGINE = MergeTree()
		ORDER BY (timestamp, remote_addr)
	`
	return conn.Exec(ctx, query)
}

func EnsureUploadsTableExists(conn driver.Conn) error {
	ctx := context.Background()
	query := `
		CREATE TABLE IF NOT EXISTS http_uploads (
			filename String,
			content_base64 String,
			content_type String,
			remote_addr String,
			user_agent String,
			timestamp DateTime DEFAULT now()
		) ENGINE = MergeTree()
		ORDER BY (timestamp, remote_addr)
	`
	return conn.Exec(ctx, query)
}

// EnsureHTTPRequestsTableExists prepares a batch for inserting HTTP requests
func PrepareHTTPRequestsBatch(conn driver.Conn) (driver.Batch, error) {
	/*
		SET TO SAVE PACKETS TO http_requests2
	*/
	ctx := context.Background()
	log.Printf("Preparing HTTP requests batch for database...")
	return conn.PrepareBatch(ctx, `
	INSERT INTO http_requests2
	(method, url, headers, body, remote_addr, user_agent, timestamp)
	VALUES (?, ?, ?, ?, ?, ?, ?)
`)
}

func PrepareUploadBatch(conn driver.Conn) (driver.Batch, error) {
	ctx := context.Background()
	return conn.PrepareBatch(ctx, "INSERT INTO http_uploads")
}

func SaveHTTPRequests(conn driver.Conn, responsequeue chan models.HTTPRequest) {
	/*
		SET TO SAVE PACKETS TO http_requests2
	*/
	batch, err := PrepareHTTPRequestsBatch(conn)
	if err != nil {
		log.Panicf("Failed to prepare HTTP requests batch: %v", err)
	}

	log.Println("HTTP requests batch created for database saving...")
	httpPackets := 0
	flush := false
	for {
		select {
		case request := <-responsequeue:
			log.Printf("HTTP PACKETS %d", httpPackets)
			if httpPackets >= 5 {
				flush = true
			}
			if flush {
				log.Println("Flushing HTTP requests batch to database...")
				err = batch.Send()
				log.Print("Batch: ", batch)
				if err != nil {
					log.Printf("Error sending HTTP requests batch to database: %v", err)
				}
				batch, err = PrepareHTTPRequestsBatch(conn)
				if err != nil {
					log.Panicf("Failed to re-prepare HTTP requests batch: %v", err)
				}
				httpPackets = 0
				flush = false
			} else {
				// log.Printf("Received HTTP request: %s %s %s %s %s %s %s\n ",
				// 	request.Method,
				// 	request.URL,
				// 	request.Headers,
				// 	request.Body,
				// 	request.RemoteAddr,
				// 	request.UserAgent,
				// 	request.TimeStamp)

				err = batch.Append(
					request.Method,
					request.URL,
					request.Headers,
					request.Body,
					request.RemoteAddr,
					request.UserAgent,
					request.TimeStamp,
				)
				if err != nil {
					log.Printf("ERROR in batching HTTP request: %v", err)
				}
				httpPackets++
			}
		}
	}
}

func SaveUploadRequests(conn driver.Conn, uploadQueue chan models.UploadRequest) {
	batch, err := PrepareUploadBatch(conn)
	if err != nil {
		log.Panicf("Failed to prepare Upload batch: %v", err)
	}

	fmt.Println("Upload batch created for database saving...")
	uploadCount := 0
	flush := false

	for {
		select {
		case upload := <-uploadQueue:
			if uploadCount >= 5 {
				flush = true
			}
			if flush {
				log.Println("Flushing upload batch to database...")
				if err = batch.Send(); err != nil {
					log.Printf("Error sending upload batch: %v", err)
				}
				batch, err = PrepareUploadBatch(conn)
				if err != nil {
					log.Panicf("Failed to re-prepare upload batch: %v", err)
				}
				uploadCount = 0
				flush = false
			} else {
				err = batch.Append(
					upload.Timestamp,
					upload.Filename,
					upload.ContentBase64,
					upload.ContentType,
					upload.RemoteAddr,
					upload.UserAgent,
				)
				if err != nil {
					log.Printf("ERROR batching upload: %v", err)
				}
				uploadCount++
			}
		}
	}
}

// SaveTCPPackets continuously reads from tcpQueue and batches packets for insertion into the database.
func SaveTCPPackets(conn driver.Conn, tcpQueue chan (models.TcpPacket)) {
	tcpbatch, err := prepareTCPBatch(conn)
	if err != nil {
		log.Panicf("Failed to prepare TCP batch: %v", err)
	}

	fmt.Println("TCP batch created for database saving...")

	tcppackets := 0
	save := false
	for {
		if tcppackets >= 50000 || save {
			fmt.Println("Saving packets to database...")
			err = tcpbatch.Send()
			if err != nil {
				fmt.Printf("Error sending TCP batch to database: %v\n", err)
			}
			tcpbatch, err = prepareTCPBatch(conn) // Re-prepare batch for next set
			if err != nil {
				log.Panicf("Failed to re-prepare TCP batch: %v", err)
			}
			tcppackets = 0
			save = false
		}

		// Blocking call to receive from the queue
		packet := <-tcpQueue
		if packet.Flush {
			save = true
			continue
		}
		err = tcpbatch.Append(
			packet.Timestamp,
			// IP Header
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
			// IP Checksum is part of IpPacket, but was commented out in original main.go's SaveTCPPackets Append call

			//Start of the TCP header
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
			// packet.TCPChecksum, // This was also commented out in original main.go's SaveTCPPackets
			packet.Urgent,
			packet.Options,
			packet.Payload,
		)
		if err != nil {
			fmt.Printf("ERROR in batching TCPPacket: %v\n", err)
		}
		tcppackets++
	}
}
