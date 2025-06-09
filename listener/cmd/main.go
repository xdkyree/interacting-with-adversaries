package main

import (
	"fmt"
	"log"
	"os"
	"strconv"
	"time"

	"synackspoofer/pkg/database"
	"synackspoofer/pkg/models"
	"synackspoofer/pkg/protocols"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
	"github.com/urfave/cli"
)

var packetQueue chan []byte

const MaxPacketSize = 65536 // Maximum packet size

func main() {
	app := cli.NewApp()
	app.Name = "Packet Capture Client"
	app.Usage = "Capture packets from a network interface and spoof replies"
	app.Flags = []cli.Flag{
		cli.StringFlag{
			Name:  "interface",
			Usage: "Name of the network interface to capture packets from",
			Value: "eth0",
		},
		cli.StringFlag{
			Name:  "subnet",
			Usage: "Addresses to spoof",
		},
	}

	app.Action = func(c *cli.Context) error {
		interfaceName := c.String("interface")
		serverAddrStr := c.String("subnet")
		synspoofing := true

		// Read SSH session timeout from environment variable
		sessionTimeoutStr := os.Getenv("SSH_SESSION_TIMEOUT")
		var sessionTimeout time.Duration = 30 * time.Minute // default 30 minutes
		if sessionTimeoutStr != "" {
			if timeoutSeconds, err := strconv.Atoi(sessionTimeoutStr); err == nil {
				sessionTimeout = time.Duration(timeoutSeconds) * time.Second
			} else {
				log.Printf("Invalid SSH_SESSION_TIMEOUT value, using default: %v", sessionTimeout)
			}
		}
		log.Printf("SSH session timeout set to: %v", sessionTimeout)

		// Set up database connection first
		// Initialize SSH handler if flag is set
		var httpHandler *protocols.HTTPHandler

		connection, err := database.Connect()
		if err != nil {
			log.Fatalf("Couldn't establish connection to database: %v", err)
		}
		database.EnsureHTTPRequestsTableExists(connection)
		database.EnsureUploadsTableExists(connection)
		tcpQueue := make(chan models.TcpPacket, 10000)    // Use models package
		httpQueue := make(chan models.HTTPRequest, 10000) // Use http requests
		uploadQueue := make(chan models.UploadRequest, 100)

		go database.SaveTCPPackets(connection, tcpQueue)    // Use database package
		go database.SaveHTTPRequests(connection, httpQueue) // Use database package
		go database.SaveUploadRequests(connection, uploadQueue)

		fmt.Println("Database connection set up!")

		// Initialize the SSH packet handler with timeout
		log.Println("Initializing SSH packet handler")
		sshHandler := protocols.NewSSHHandler(tcpQueue, sessionTimeout)
		if sshHandler == nil {
			log.Println("Failed to initialize SSH handler. Continuing without it.")
		} else {
			log.Println("SSH packet handler initialized successfully.")
		}
		// Initialize the HTTP handler
		httpHandler = protocols.NewHTTPHandler(httpQueue)
		if httpHandler == nil {
			log.Fatalln("Failed to create HTTP handler")
		} else {
			log.Println("Succesfully created handler")
		}

		if serverAddrStr == "" {
			log.Panic("Please provide a subnet to spoof...")
		}

		
		tcpHandler := protocols.NewTCPHandler(httpQueue, uploadQueue)
		if tcpHandler == nil {
			log.Fatalln("Failed to create TCP handler")
		} else {
			log.Println("Succesfully created TCP handler")
		}

		// Open the network interface for packet capture
		handle, err := pcap.OpenLive(interfaceName, MaxPacketSize, true, pcap.BlockForever)
		if err != nil {
			log.Fatalf("Error opening interface: %v", err)
		}
		defer handle.Close()

		// create outbound thread
		packetQueue = make(chan []byte)
		go sendthread(interfaceName, packetQueue)

		// Create a packet capture filter
		filter := "inbound and (tcp[tcpflags] & tcp-fin) == 0 and (tcp[tcpflags] & tcp-rst) == 0 and net " + serverAddrStr
		// filter := "(tcp[tcpflags] & tcp-fin) == 0 and (tcp[tcpflags] & tcp-rst) == 0 and net " + serverAddrStr + " and src host 192.168.97.4 and dst host 192.168.97.3"

		err = handle.SetBPFFilter(filter)
		if err != nil {
			log.Fatalf("Error setting BPF filter: %v", err)
		}

		fmt.Printf("Listening on interface: %s\n", interfaceName)

		// Make the TCP thread a loop for if it ever fails
		for {
			// Packet capture loop
			packetSource := gopacket.NewPacketSource(handle, handle.LinkType())
			for packet := range packetSource.Packets() {
				log.Printf("Captured packet: %s", packet)

				if synspoofing {
					// Determine which handler should process this packet
					handled := false

					// Check if it's an SSH packet first (port 22)
					if tcpLayer := packet.Layer(layers.LayerTypeTCP); tcpLayer != nil {
						if tcp, ok := tcpLayer.(*layers.TCP); ok && tcp.DstPort == 22 {
							// This is SSH traffic - let SSH handler handle it exclusively
							if sshHandler != nil {
								if err := sshHandler.HandlePacket(packet, packetQueue); err != nil {
									log.Printf("Error handling SSH packet: %v", err)
								}
								handled = true
							}
						}
					} 
					// ==== Temporarily disabled HTTP handling to avoid conflicts ====

					// else if tcpLayer := packet.Layer(layers.LayerTypeTCP); tcpLayer != nil {
					// 	if tcp, ok := tcpLayer.(*layers.TCP); ok && tcp.DstPort == 80 {
					// 		// This is HTTP traffic - let HTTP handler handle it exclusively
					// 		if httpHandler != nil {
					// 			if err := httpHandler.HandlePacket(packet, packetQueue); err != nil {
					// 				log.Printf("Error handling HTTP packet: %v", err)
					// 			}
					// 			handled = true
					// 		}
					// 	}
					// }
					// If not handled by SSH handler, use TCP handler
					
					if !handled {
						if err := tcpHandler.HandlePacket(packet, packetQueue); err != nil {
							log.Printf("Error handling TCP packet by handler: %v", err)
						}
					}
				}
				database.ProcessAndQueuePacketForDB(packet, tcpQueue, sshHandler)
			}
		}
	}

	err := app.Run(os.Args)
	if err != nil {
		log.Fatal(err)
	}
}

func sendthread(interfaceName string, packetQueue chan []byte) {
	log.Printf("Starting send thread on interface: %s", interfaceName)

	// Open the network interface for packet capture
	handle, err := pcap.OpenLive(interfaceName, MaxPacketSize, true, pcap.BlockForever)
	if err != nil {
		log.Fatalf("Error opening interface for sending: %v", err)
	}
	defer handle.Close()

	log.Printf("Send thread ready, waiting for packets...")

	for {
		log.Printf("Waiting for packet from queue...")
		packet := <-packetQueue
		log.Printf("Received packet from queue: %d bytes", len(packet))

		// Send the packet
		err = handle.WritePacketData(packet)
		if err != nil {
			log.Printf("Error sending packet: %v", err)
			log.Printf("Packet: %x", packet)
		} else {
			log.Printf("Packet sent successfully: %d bytes", len(packet))
		}
	}
}
