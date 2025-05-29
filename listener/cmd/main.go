package main

import (
	"fmt"
	"log"
	"os"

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
		cli.BoolFlag{
			Name:  "ssh-spoof",
			Usage: "Enable SSH on port 22 (requires root privileges)",
		},
	}

	app.Action = func(c *cli.Context) error {
		interfaceName := c.String("interface")
		serverAddrStr := c.String("subnet")
		synspoofing := true
		tcpHandler := protocols.NewTCPHandler()

		// Initialize SSH handler if flag is set
		var sshHandler *protocols.SSHHandler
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

		// Now initialize SSH handler with the queue
		if c.Bool("ssh-spoof") {
			log.Println("Starting SSH on port 22. Note: This feature requires root privileges.")
			sshHandler = protocols.NewSSHHandler(tcpQueue)
			if sshHandler == nil {
				log.Println("Failed to initialize SSH. Continuing without it.")
			} else {
				log.Println("SSH initialized successfully.")
			}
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
		// go webserver.StartHTTPServer(httpQueue, uploadQueue)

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
		// filter := "(tcp[tcpflags] & tcp-fin) == 0 and (tcp[tcpflags] & tcp-rst) == 0 and net " + serverAddrStr + " and not src host 192.168.97.3"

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
				if synspoofing {
					if tcpLayer := packet.Layer(layers.LayerTypeTCP); tcpLayer != nil {
						tcp, ok := tcpLayer.(*layers.TCP)
						if !ok {
							log.Println("Failed to cast TCP layer")
						} else {
							// Port-based protocol dispatch
							switch tcp.DstPort {
							case 22: // SSH
								if sshHandler != nil {
									if err := sshHandler.HandlePacket(packet, packetQueue); err != nil {
										log.Printf("Error handling SSH packet: %v", err)
									}
								}
							case 80, 8080: // HTTP
								if httpHandler != nil {
									if err := httpHandler.HandlePacket(packet, packetQueue); err != nil {
										log.Printf("Error handling HTTP packet: %v", err)
									}
								}
							default: // Default to TCP handler
								if err := tcpHandler.HandlePacket(packet, packetQueue); err != nil {
									log.Printf("Unhandled TCP port: %d", tcp.DstPort)
								}
							}
						}
					} else {
						log.Printf("No TCP layer detected in packet")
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
	// Open the network interface for packet capture
	handle, err := pcap.OpenLive(interfaceName, MaxPacketSize, true, pcap.BlockForever)
	if err != nil {
		log.Fatalf("Error opening interface: %v", err)
	}
	defer handle.Close()

	for {
		packet := <-packetQueue

		// Send the packet
		err = handle.WritePacketData(packet)
		if err != nil {
			log.Printf("Error sending packet: %v\n", err)
			log.Printf("Packet: %x\n", packet)
		}
	}
}
