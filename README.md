# Hacking-lab-group-1-interacting

Here is some code.

### F.A.Q.
- What does the code do?

¯\\_(ツ)_/¯

# 🧪 Local Setup Guide (Windows)

Here's how to get everything up and running locally on Windows.


## 🐳 Step 1: Run ClickHouse with Docker

First, pull the image:

```bash
docker pull clickhouse/clickhouse-server
```

Then run the container:

```bash
docker run -d --name clickhouse-server -p 8123:8123 -p 9000:9000 -e CLICKHOUSE_DB=views -e CLICKHOUSE_USER=hackinglab -e CLICKHOUSE_PASSWORD=password clickhouse/clickhouse-server
```

---

## 💻 Step 2: Open the ClickHouse Client

Hop into the container like this:

```bash
docker exec -it clickhouse-server clickhouse-client --user hackinglab --password password --database views
```

---

## 🛠️ Step 3: Set Up the Database

Paste this into the ClickHouse client:

```sql
CREATE TABLE tcppackets (timestamp DateTime64(3), src_ip UInt32, dst_ip UInt32, ihl UInt8, tos UInt8, length UInt16, ip_id UInt16, flags UInt8, frag_offset UInt16, ttl UInt8, protocol UInt8, checksum UInt16, src_port UInt16, dst_port UInt16, seq UInt32, ack UInt32, data_offset UInt8, fin Boolean, syn Boolean, rst Boolean, psh Boolean, ack_flag Boolean, urg Boolean, ece Boolean, cwr Boolean, ns Boolean, window UInt16, tcp_checksum UInt16, urgent UInt16, options String, payload String) ENGINE = MergeTree() ORDER BY (timestamp, src_ip, dst_ip);
```

---

## ✅ Step 4: Test It’s Working

You can quickly test with this:

```bash
docker exec -it clickhouse-server clickhouse-client --user hackinglab --password password --database views --query "SELECT 1"
```
This should return `1` if everything works.

---

## ⚙️ .env File Setup

Make a `.env` file in your project folder:

```env
DATABASE_HOST=localhost
DATABASE_PORT=9000
DATABASE=views
DATABASE_USER=hackinglab
DATABASE_PASSWORD=password
DATABASE_CLIENT_NAME=synackspoofer
VERSION=1.0.0
```

---

## 🌐 Find Your Network Interface

If you need to find your network interface, use this Go script:

```go
package main

import (
    "fmt"
    "log"
    "github.com/google/gopacket/pcap"
)

func main() {
    devices, err := pcap.FindAllDevs()
    if err != nil {
        log.Fatal(err)
    }

    fmt.Println("Devices found:")
    for _, device := range devices {
        fmt.Println("\nName: ", device.Name)
        fmt.Println("Description: ", device.Description)
        fmt.Println("Devices addresses: ", device.Description)
        for _, address := range device.Addresses {
            fmt.Println("- IP address: ", address.IP)
            fmt.Println("- Subnet mask: ", address.Netmask)
        }
    }
}
```

---

## 🚀 Run the App

Once you find your Wi-Fi interface (something like `\Device\NPF_{GUID}`), run:

```bash
go run cmd\main.go --interface "\Device\NPF_{GUID}" --subnet "192.168.1.0/24"
```

Replace the interface and subnet with your actual values.
