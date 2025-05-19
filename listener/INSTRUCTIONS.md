# How to Add a New Protocol Handler

This document outlines the steps to add a new protocol handler to the synackspoofer application.

## 1. Define the Handler Struct

Create a new Go file in the `pkg/protocols` directory (e.g., `myprotocol_handler.go`).
Define a struct for your new handler. This struct will implement the `ProtocolHandler` interface.

```go
package protocols

import (
	"log"

	"github.com/google/gopacket"
	// Add any other necessary imports
)

// MyProtocolHandler implements the ProtocolHandler interface for MyProtocol packets.
type MyProtocolHandler struct{}

// NewMyProtocolHandler creates a new MyProtocolHandler.
func NewMyProtocolHandler() *MyProtocolHandler {
	return &MyProtocolHandler{}
}
```

## 2. Implement the `HandlePacket` Method

Implement the `HandlePacket` method for your struct. This method will contain the logic for processing packets of your protocol and, if necessary, crafting and sending response packets via the `packetQueue`.

```go
// HandlePacket processes an incoming MyProtocol packet and sends a response if appropriate.
func (h *MyProtocolHandler) HandlePacket(packet gopacket.Packet, packetQueue chan []byte) error {
	// Attempt to get your protocol's layer from the packet
	// Example for a custom layer type (you'll need to define MyLayerType)
	// myLayer := packet.Layer(MyLayerType)
	// if myLayer != nil {
	// 	myProto, ok := myLayer.(*MyProtocolLayerStruct) // Cast to your specific layer struct
	// 	if !ok {
	// 		log.Println("Failed to cast to MyProtocolLayerStruct")
	// 		return nil // Or an error
	// 	}

		// Your packet processing logic here
		// e.g., check for specific conditions, extract data

		// If a response is needed:
		// 1. Get necessary layers from the original packet (Ethernet, IP)
		//    ipLay := packet.Layer(layers.LayerTypeIPv4)
		//    ethernetLayer := packet.Layer(layers.LayerTypeEthernet)
		//    if ethernetLayer == nil || ipLay == nil {
		// 	   return nil // Not enough info to respond
		//    }
		//    ethernet, _ := ethernetLayer.(*layers.Ethernet)
		//    ip, _ := ipLay.(*layers.IPv4)

		// 2. Construct the layers for your response packet
		//    ethRespLayer := &layers.Ethernet{...}
		//    ipRespLayer := &layers.IPv4{...}
		//    myProtoRespLayer := &MyProtocolLayerStruct{...} // Your protocol's response layer

		// 3. Set network layer for checksum calculation if applicable (e.g., for TCP/UDP)
		//    myProtoRespLayer.SetNetworkLayerForChecksum(ipRespLayer) // If your protocol layer needs this

		// 4. Serialize the response packet
		//    buffer := gopacket.NewSerializeBuffer()
		//    options := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
		//    err := gopacket.SerializeLayers(buffer, options, ethRespLayer, ipRespLayer, myProtoRespLayer)
		//    if err != nil {
		// 	   log.Printf("Error serializing MyProtocol response packet: %v", err)
		// 	   return err
		//    }

		// 5. Send the serialized packet to the queue
		//    packetQueue <- buffer.Bytes()
	// }
	log.Println("MyProtocolHandler: HandlePacket called, implement me!")
	return nil
}
```

## 3. Update `pkg/protocols/handler.go` (If Necessary)

If your new protocol requires a new layer type to be registered with gopacket, or if you are defining a custom gopacket layer, you might need to add registration code. Often, for common protocols, this is not needed.

Ensure your `ProtocolHandler` interface in `pkg/protocols/handler.go` is suitable. It should look like this:

```go
package protocols

import (
	"github.com/google/gopacket"
)

// ProtocolHandler defines the interface for handling different network protocols.
type ProtocolHandler interface {
	HandlePacket(packet gopacket.Packet, packetQueue chan []byte) error
}
```

## 4. Integrate the New Handler in `cmd/main.go`

In your `cmd/main.go` file:

a. **Import your new handler's package** (if it's in a different sub-package of `protocols`, though typically it will be in `synackspoofer/pkg/protocols`).

b. **Instantiate your new handler**:

      ```go
      // ... other imports
      "synackspoofer/pkg/protocols"
      // ...

      func main() {
          // ...
          tcpHandler := protocols.NewTCPHandler()
          myProtocolHandler := protocols.NewMyProtocolHandler() // Add this
          // ...
      }
      ```

c. **Call your handler's `HandlePacket` method** in the packet processing loop. You'll need to decide how to determine which handler to call. This might be based on the protocol type found in the IP layer, or specific port numbers for TCP/UDP.

      ```go
      // Inside the packet processing loop in main.go
      for packet := range packetSource.Packets() {
          // Existing TCP handler call
          if tcpLayer := packet.Layer(layers.LayerTypeTCP); tcpLayer != nil {
              if err := tcpHandler.HandlePacket(packet, packetQueue); err != nil {
                  log.Printf("Error handling TCP packet by handler: %v", err)
              }
          }

          // Example: Call your new handler if it's, for instance, UDP on a specific port
          // or based on some other criteria from the packet.
          // This is a placeholder for your logic to decide when to call MyProtocolHandler.
          // if packet.NetworkLayer() != nil && packet.NetworkLayer().LayerType() == layers.LayerTypeIPv4 {
          // 	ip, _ := packet.NetworkLayer().(*layers.IPv4)
          // 	if ip.Protocol == layers.IPProtocolUDP { // Example: if it's UDP
          // 		udpLayer := packet.Layer(layers.LayerTypeUDP)
          // 		if udpLayer != nil {
          // 			udp, _ := udpLayer.(*layers.UDP)
          // 			// Example: if UDP destination port is XXXX
          // 			if udp.DstPort == layers.UDPPort(XXXX) {
          // 				if err := myProtocolHandler.HandlePacket(packet, packetQueue); err != nil {
          // 					log.Printf("Error handling MyProtocol packet: %v", err)
          // 				}
          // 			}
          // 		}
          // 	}
          // }

          // Or, if your protocol is identified by a custom gopacket LayerType:
          // if myCustomLayer := packet.Layer(MyCustomLayerType); myCustomLayer != nil {
          //    if err := myProtocolHandler.HandlePacket(packet, packetQueue); err != nil {
          //        log.Printf("Error handling MyProtocol packet: %v", err)
          //    }
          // }

          savePackets(packet, tcpQueue) // Assuming tcpQueue is for all TCP packets for DB logging
      }
      ```

## 5. Build and Test

Compile your application and test the new handler thoroughly with relevant network traffic.

```bash
go build -o synackspoofer cmd/main.go
./synackspoofer --interface <your_interface> --subnet <your_subnet>
```

Remember to adapt the examples to the specifics of the protocol you are implementing.

# Simulating Packet Sending for Testing

To effectively test your `synackspoofer` application and any new protocol handlers, you'll need to simulate various types of network packets. Here are a few ways to do this on macOS:

## Using Command-Line Tools

These tools are powerful for crafting and sending custom packets directly from your terminal.

### 1. `hping3`

`hping3` is a versatile packet crafting tool. You might need to install it first (e.g., using Homebrew: `brew install hping3`).

**Example: Sending a SYN packet to port 80**

```bash
sudo hping3 -S <target_ip> -p 80 -c 1
```

- `-S`: Send SYN packet
- `<target_ip>`: The IP address your `synackspoofer` is listening on (likely your local machine's IP on the relevant interface).
- `-p 80`: Target port 80.
- `-c 1`: Send only one packet.

**Example: Sending a UDP packet to port 53**

```bash
sudo hping3 --udp -s 12345 -p 53 <target_ip> -d 50 -E /path/to/payload.txt -c 1
```

- `--udp`: Use UDP protocol.
- `-s 12345`: Source port.
- `-p 53`: Destination port.
- `-d 50`: Data payload size of 50 bytes (hping3 will fill it).
- `-E /path/to/payload.txt`: Read data payload from a file.

### 2. `nping`

`nping` is part of the Nmap suite and also allows for packet crafting.

**Example: Sending a TCP SYN packet**

```bash
sudo nping --tcp -p 80 --flags syn <target_ip> -c 1
```

**Example: Sending an ICMP Echo request**

```bash
sudo nping --icmp --icmp-type echo <target_ip> -c 1
```

## Using Go with `gopacket`

For more complex scenarios or automated testing, you can write small Go programs using the `gopacket` library (the same one `synackspoofer` uses) to construct and send specific packets.

This gives you programmatic control over every field in the packet headers and payload.

**Conceptual Example (Go):**

```go
package main

import (
	"log"
	"net"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

func main() {
	// Replace with your target IP and interface
	targetIP := net.ParseIP("192.168.1.100") // IP of the machine running synackspoofer
	// Find a suitable interface to send on, or specify one
	handle, err := pcap.OpenLive("en0", 1600, true, pcap.BlockForever)
	if err != nil {
		log.Fatalf("Error opening interface: %v", err)
	}
	defer handle.Close()

	// Construct Ethernet layer (replace with your MACs)
	ethLayer := &layers.Ethernet{
		SrcMAC: net.HardwareAddr{0x00, 0x01, 0x02, 0x03, 0x04, 0x05}, // Your source MAC
		DstMAC: net.HardwareAddr{0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF}, // Target's MAC (or gateway's MAC)
		EthernetType: layers.EthernetTypeIPv4,
	}

	// Construct IP layer
	ipLayer := &layers.IPv4{
		SrcIP:    net.ParseIP("192.168.1.200"), // Your source IP
		DstIP:    targetIP,
		Protocol: layers.IPProtocolTCP,
		Version:  4,
		TTL:      64,
	}

	// Construct TCP layer
	tcpLayer := &layers.TCP{
		SrcPort: layers.TCPPort(12345),
		DstPort: layers.TCPPort(8080), // Port synackspoofer is listening on for TCP
		SYN:     true,
		Window:  14600,
	}
	tcpLayer.SetNetworkLayerForChecksum(ipLayer) // Important for checksum calculation

	// Serialize and send the packet
	buffer := gopacket.NewSerializeBuffer()
	options := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	err = gopacket.SerializeLayers(buffer, options, ethLayer, ipLayer, tcpLayer)
	if err != nil {
		log.Fatalf("Error serializing layers: %v", err)
	}

	packetData := buffer.Bytes()
	err = handle.WritePacketData(packetData)
	if err != nil {
		log.Fatalf("Error sending packet: %v", err)
	}

	log.Println("Test packet sent!")
}
```

Remember to adjust IP addresses, MAC addresses, ports, and interface names according to your specific testing environment and the protocol handler you are testing in `synackspoofer`.

When testing, ensure `synackspoofer` is running and listening on the correct interface and for the protocols/ports you are targeting.
