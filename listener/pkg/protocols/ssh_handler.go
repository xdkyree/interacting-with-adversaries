package protocols

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"log"
	"net"
	"strconv"
	"strings"
	"synackspoofer/pkg/models"
	"synackspoofer/pkg/utils"
	"sync"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"golang.org/x/crypto/ssh"
)

// SSHHandler implements ProtocolHandler for SSH packets
type SSHHandler struct {
	config              *ssh.ServerConfig
	activeConn          map[string]*ssh.ServerConn
	mutex               sync.Mutex
	lastCommand         string
	lastCommandMutex    sync.Mutex
	lastCommandRecorded bool
	dbQueue             chan models.TcpPacket // Add this field
}

// NewSSHHandler creates a new SSH handler with generated server keys
func NewSSHHandler(dbQueue chan models.TcpPacket) *SSHHandler {
	handler := &SSHHandler{
		activeConn: make(map[string]*ssh.ServerConn),
		mutex:      sync.Mutex{},
		dbQueue:    dbQueue,
	}

	// Generate server key
	key, err := generateSSHKey()
	if err != nil {
		log.Printf("Error generating SSH key: %v", err)
		return nil
	}

	// Configure SSH server
	config := &ssh.ServerConfig{
		ServerVersion: "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1",
		// Accept all key types
		PublicKeyCallback: func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			log.Printf("[SSH] Login attempt with key from %s", conn.RemoteAddr().String())
			// Allow all keys but record them
			fingerprint := ssh.FingerprintSHA256(key)
			log.Printf("[SSH] Received public key %s from %s", fingerprint, conn.RemoteAddr().String())
			return &ssh.Permissions{}, nil
		},
		// Accept any password
		PasswordCallback: func(conn ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
			username := conn.User()
			clientIP := conn.RemoteAddr().String()
			log.Printf("[SSH] Login attempt: %s:%s from %s", username, string(password), clientIP)
			// Always allow
			return &ssh.Permissions{}, nil
		},
	}

	config.AddHostKey(key)
	handler.config = config

	// Start SSH server listener
	go handler.startServer()

	return handler
}

// generateSSHKey creates a deterministic RSA key for the SSH server
// we do this deterministic as otherwise clients will see a different key each time
// which will prevent them to connect if they are using default settings on most
// SSH clients, other way would be storing the keys, but as we don't care about
// security, we just generate a key each time
func generateSSHKey() (ssh.Signer, error) {
	log.Printf("[SSH] Generating deterministic host key...")

	privateKeyPEM := []byte(`
-----BEGIN RSA PRIVATE KEY-----
MIICXQIBAAKBgQDI59Oit5vGWdUdSY87qzU0dNhJONiyc+i6EFsPN4qR6B/48h20
YNfBjFof/Vxg9sZ5wQgAVYFr0/T0YfalJ9vQbE0A4YxW9RDgniZzw0Wwc15PL4fw
mD/3zu3fiSuUsqL1gwrOnAjtvOJ5RPmqp8eEpG+VLbAkgcSDZYwjIVfniwIDAQAB
AoGAJG5FZkA9Mx6fEoyAOKW3JCf8AGsagGGcVgEZQg0kR4j8IzxkPo1BEovM2/gp
hDu7ieCC/uyCZ3cr+BS7kP9FUJdgJvO9iKxieWPUXp3yJOZc9JFi/G65iQe9Udbl
VwUwegZpCrfkjv/sDNw7F1m7h1A51zIvUar4QXINVVwdiKECQQD7xkrIDUJl4S/y
ZYR5DKhGnKHZXrX9Z7gAhU8qOavSt4Tff2l9rRHEl61Je7Kj9jF9Sh0KGPczWO6A
nTKPT36vAkEAzEb7+5YT6jI8pDgi2oju1L2mep52R/8dkiCq0bxx/zV5R4n99RnL
KDiZT4FWm5SkJ41l9Re9f9aXV+fM89r75QJBAMFhZ5TKYmJgGPSkNqDHMQSzT7jm
fv/4xyJXQhvbmfbKEFudwEfQQ6JtIaMcSHSZJx/lafKUhGJC/0V3+BqM428CQQC9
EQIOJCSAgUixMafIni52xqU8HkgZcNz8r7GKd6EG9YYvmV9sqBfpPSFgfbQcQWIB
nZR9WSCyHnprCQcfuFGlAkANmP7/LPaQLsnpFk9pjMAz0XhxaPci5yyZY5WrSJED
WhmgV8qIkJOsvwdT43NEJVwRxC7wgVtt+7PIN9bgzsSF
-----END RSA PRIVATE KEY-----
`)

	signer, err := ssh.ParsePrivateKey(privateKeyPEM)
	if err != nil {
		return nil, fmt.Errorf("failed to parse private key: %v", err)
	}

	fingerprint := ssh.FingerprintSHA256(signer.PublicKey())
	log.Printf("[SSH] Host key fingerprint: %s", fingerprint)

	return signer, nil
}

// startServer starts the SSH server on port 22
func (h *SSHHandler) startServer() {
	const sshPort = "22"
	listener, err := net.Listen("tcp", "0.0.0.0:"+sshPort)
	if err != nil {
		log.Printf("[SSH] Failed to start SSH server: %v", err)
		log.Printf("[SSH] Note: Binding to port %s typically requires root privileges", sshPort)
		log.Printf("[SSH] Try running the program with sudo or as root")
		return
	}

	log.Printf("[SSH] Server listening on port %s", sshPort)

	for {
		nConn, err := listener.Accept()
		if err != nil {
			log.Printf("[SSH] Failed to accept connection: %v", err)
			continue
		}

		// Handle connection in a goroutine
		go h.handleSSHConnection(nConn)
	}
}

// handleSSHConnection processes an incoming SSH connection
func (h *SSHHandler) handleSSHConnection(conn net.Conn) {
	defer conn.Close()

	clientAddr := conn.RemoteAddr().String()
	log.Printf("[SSH] New connection from %s", clientAddr)

	// Perform SSH handshake
	sshConn, chans, reqs, err := ssh.NewServerConn(conn, h.config)
	if err != nil {
		log.Printf("[SSH] Failed handshake with %s: %v", clientAddr, err)
		return
	}

	log.Printf("[SSH] Successful handshake with %s (user: %s)", clientAddr, sshConn.User())

	// Store connection
	h.mutex.Lock()
	h.activeConn[clientAddr] = sshConn
	h.mutex.Unlock()

	// Handle incoming requests
	go h.handleRequests(reqs, clientAddr)

	// Handle channels
	go h.handleChannels(chans, clientAddr)

	// Wait until connection closes
	sshConn.Wait()

	// Clean up
	h.mutex.Lock()
	delete(h.activeConn, clientAddr)
	h.mutex.Unlock()

	log.Printf("[SSH] Connection from %s closed", clientAddr)
}

// handleRequests processes SSH global requests
func (h *SSHHandler) handleRequests(reqs <-chan *ssh.Request, clientAddr string) {
	for req := range reqs {
		log.Printf("[SSH] Global request from %s: %s", clientAddr, req.Type)

		// Record request
		h.recordCommand(clientAddr, fmt.Sprintf("Global request: %s (payload: %s)",
			req.Type, base64.StdEncoding.EncodeToString(req.Payload)))

		// Reply false to all global requests
		if req.WantReply {
			req.Reply(false, nil)
		}
	}
}

// handleChannels processes SSH channels
func (h *SSHHandler) handleChannels(chans <-chan ssh.NewChannel, clientAddr string) {
	for newChannel := range chans {
		channelType := newChannel.ChannelType()
		log.Printf("[SSH] Channel request from %s: %s", clientAddr, channelType)

		// Record channel type
		h.recordCommand(clientAddr, fmt.Sprintf("Channel request: %s", channelType))

		if channelType == "session" {
			// Accept session channels
			channel, requests, err := newChannel.Accept()
			if err != nil {
				log.Printf("[SSH] Failed to accept session channel: %v", err)
				continue
			}

			// Handle channel requests
			go h.handleSessionRequests(channel, requests, clientAddr)
		} else {
			// Reject other channel types
			newChannel.Reject(ssh.UnknownChannelType, "channel type not supported")
		}
	}
}

// handleSessionRequests processes requests within an SSH session
func (h *SSHHandler) handleSessionRequests(channel ssh.Channel, reqs <-chan *ssh.Request, clientAddr string) {
	defer channel.Close()

	// Fake terminal settings
	term := struct {
		Term   string
		Width  uint32
		Height uint32
	}{"xterm", 80, 24}

	for req := range reqs {
		log.Printf("[SSH] Session request from %s: %s", clientAddr, req.Type)

		switch req.Type {
		case "shell":
			// Client is requesting a shell
			if req.WantReply {
				req.Reply(true, nil)
			}

			// Send welcome banner
			welcomeMessage := strings.Join([]string{
				"\r\nWelcome to Ubuntu 22.04.1 LTS (GNU/Linux 5.15.0-58-generic x86_64)",
				"",
				" * Documentation:  https://help.ubuntu.com",
				" * Management:     https://landscape.canonical.com",
				" * Support:        https://ubuntu.com/advantage",
				"",
				fmt.Sprintf("Last login: %s from %s", time.Now().Format(time.RFC1123), strings.Split(clientAddr, ":")[0]),
				"",
			}, "\r\n")

			channel.Write([]byte(welcomeMessage))
			channel.Write([]byte("$ "))

			// Handle commands in a separate goroutine
			go h.processShell(channel, clientAddr)

		case "exec":
			// Client is requesting command execution
			if len(req.Payload) >= 4 {
				payloadLen := binary.BigEndian.Uint32(req.Payload[:4])
				command := string(req.Payload[4 : 4+payloadLen])

				log.Printf("[SSH] Exec request from %s: %s", clientAddr, command)
				h.recordCommand(clientAddr, fmt.Sprintf("exec: %s", command))

				// Send a fake response
				channel.Write([]byte("\r\nCommand received but not executed for security reasons.\r\n$ "))
				channel.CloseWrite()

				if req.WantReply {
					req.Reply(true, nil)
				}
			}

		case "pty-req":
			// Client is requesting a PTY
			if req.WantReply {
				req.Reply(true, nil)
			}

			// Parse terminal settings if needed
			if len(req.Payload) >= 4 {
				term.Term = string(req.Payload[4 : bytes.IndexByte(req.Payload[4:], 0)+4])
				w := binary.BigEndian.Uint32(req.Payload[bytes.IndexByte(req.Payload[4:], 0)+5:])
				h := binary.BigEndian.Uint32(req.Payload[bytes.IndexByte(req.Payload[4:], 0)+9:])
				term.Width, term.Height = w, h

				log.Printf("[SSH] Terminal request: %s (%dx%d)", term.Term, term.Width, term.Height)
			}

		case "window-change":
			if len(req.Payload) >= 16 {
				// Move to beginning of line and clear it
				channel.Write([]byte("\r\033[2K$ "))
			}
			if req.WantReply {
				req.Reply(true, nil)
			}
		case "env":
			// Client is setting an environment variable
			if len(req.Payload) >= 8 {
				nameLen := binary.BigEndian.Uint32(req.Payload[:4])
				name := string(req.Payload[4 : 4+nameLen])

				valueLen := binary.BigEndian.Uint32(req.Payload[4+nameLen : 8+nameLen])
				value := string(req.Payload[8+nameLen : 8+nameLen+valueLen])

				log.Printf("[SSH] Environment variable from %s: %s=%s", clientAddr, name, value)
				h.recordCommand(clientAddr, fmt.Sprintf("env: %s=%s", name, value))
			}

			if req.WantReply {
				req.Reply(true, nil)
			}

		default:
			// Unknown request type
			if req.WantReply {
				req.Reply(false, nil)
			}
		}
	}
}

// processShell handles shell input and captures commands
func (h *SSHHandler) processShell(channel ssh.Channel, clientAddr string) {
	var cmdBuffer bytes.Buffer
	buffer := make([]byte, 1024)

	for {
		n, err := channel.Read(buffer)
		if err != nil {
			break
		}

		for i := 0; i < n; i++ {
			c := buffer[i]

			switch c {
			case '\n', '\r':
				// Command completed
				cmd := cmdBuffer.String()
				if cmd != "" {
					log.Printf("[SSH] Command from %s: %s", clientAddr, cmd)

					if cmd == "exit" {
						channel.Write([]byte("logout\n"))
						channel.Close()
						return
					} else {
						h.recordCommand(clientAddr, cmd)
					}

					channel.Write([]byte("\r\n$ "))
				}
				cmdBuffer.Reset()

			case 0x7F, 0x08: // Backspace
				if cmdBuffer.Len() > 0 {
					cmdBuffer.Truncate(cmdBuffer.Len() - 1)
					channel.Write([]byte("\b \b"))
				}

			case '\x03': // Ctrl+C
				channel.Write([]byte("^C\n$ "))
				cmdBuffer.Reset()

			case '\x04': // Ctrl+D (EOF)
				channel.Write([]byte("logout\n"))
				channel.Close()
				return

			default:
				// Echo the character back to the client
				channel.Write([]byte{c})
				cmdBuffer.WriteByte(c)
			}
		}
	}
}

// recordCommand logs commands and stores the last one
func (h *SSHHandler) recordCommand(clientAddr string, command string) {
	h.lastCommandMutex.Lock()
	h.lastCommand = command
	h.lastCommandRecorded = true
	h.lastCommandMutex.Unlock()

	// Save to database if queue is available
	if h.dbQueue != nil {
		host, portStr, err := net.SplitHostPort(clientAddr)
		if err != nil {
			log.Printf("Error parsing client address %s: %v", clientAddr, err)
			return
		}

		port, err := strconv.ParseUint(portStr, 10, 16)
		if err != nil {
			log.Printf("Error parsing port number %s: %v", portStr, err)
			return
		}

		// Parse the source IP
		ip := net.ParseIP(host)
		if ip == nil {
			log.Printf("Error parsing IP address %s", host)
			return
		}

		// Convert to IPv4 if possible, or use placeholder for IPv6
		var srcIP uint32
		if ipv4 := ip.To4(); ipv4 != nil {
			srcIP = utils.Ip2int(ipv4)
		} else {
			// Use a placeholder for IPv6 addresses. Not sure if this is the best way
			log.Printf("IPv6 address detected: %s, using placeholder", host)
			srcIP = utils.Ip2int(net.ParseIP("10.1.1.1").To4())
		}

		// Create TCP packet record
		tcppacket := models.TcpPacket{
			IpPacket: models.IpPacket{
				Packet: models.Packet{
					Timestamp: time.Now().UnixNano() / 1000000,
				},
				SrcIP:    srcIP,
				// I believe the telescope will use range of IP addresses and we 
				// cannot get DstIP from the packet here anymore. So, I'm hardcoding
				// this IP which will also allow us to filter out SSH commands.
				DstIP:    utils.Ip2int(net.ParseIP("192.168.97.3").To4()),
				Protocol: 6, // TCP
			},
			SrcPort: uint16(port),
			DstPort: 22, // SSH port
			Payload: command,
			PSH:     true,
			ACK:     true,
		}

		log.Printf("Saving SSH command to database: %s", command)
		h.dbQueue <- tcppacket
	}
}

// GetLastRecordedCommand retrieves the last command recorded by the handler.
// It returns the command and a boolean indicating if a command was available.
func (h *SSHHandler) GetLastRecordedCommand() (string, bool) {
	h.lastCommandMutex.Lock()
	defer h.lastCommandMutex.Unlock()

	return h.lastCommand, h.lastCommandRecorded
}

// HandlePacket implements the ProtocolHandler interface
func (h *SSHHandler) HandlePacket(packet gopacket.Packet, packetQueue chan []byte) error {
	// For SSH, most of the handling is done by the direct TCP listener.
	// This method is mainly for protocol recognition and initial packet handling.
	tcpLayer := packet.Layer(layers.LayerTypeTCP)
	if tcpLayer == nil {
		return nil // Not a TCP packet
	}

	tcp, ok := tcpLayer.(*layers.TCP)
	if !ok {
		return nil
	}

	// FIXME: Listen for SSH packets on any port
	// Check if this is traffic on port 22 (SSH)
	if tcp.DstPort == 22 || tcp.SrcPort == 22 {
		ipLayer := packet.Layer(layers.LayerTypeIPv4)
		if ipLayer == nil {
			return nil
		}

		ip, ok := ipLayer.(*layers.IPv4)
		if !ok {
			return nil
		}

		// Log the SSH packet (not handled here since we have the separate TCP listener)
		log.Printf("[SSH Packet] %s:%d -> %s:%d, flags: %s",
			ip.SrcIP, tcp.SrcPort, ip.DstIP, tcp.DstPort, tcpFlagsToString(tcp))
	}

	return nil
}

// tcpFlagsToString converts TCP flags to a readable string
func tcpFlagsToString(tcp *layers.TCP) string {
	flags := ""
	if tcp.FIN {
		flags += "FIN,"
	}
	if tcp.SYN {
		flags += "SYN,"
	}
	if tcp.RST {
		flags += "RST,"
	}
	if tcp.PSH {
		flags += "PSH,"
	}
	if tcp.ACK {
		flags += "ACK,"
	}
	if tcp.URG {
		flags += "URG,"
	}

	if len(flags) > 0 {
		return flags[:len(flags)-1]
	}
	return "none"
}
