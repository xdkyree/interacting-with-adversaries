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
CREATE TABLE tcppackets (timestamp DateTime64(3), SrcIP UInt32, DstIP UInt32, IHL UInt8, TOS UInt8, Length UInt16, IpId UInt16, Flags UInt8, FragOffset UInt16, TTL UInt8, Protocol UInt8, SrcPort UInt16, DstPort UInt16, Seq UInt32, Ack UInt32, DataOffset UInt8, FIN Boolean, SYN Boolean, RST Boolean, PSH Boolean, ACK Boolean, URG Boolean, ECE Boolean, CWR Boolean, NS Boolean, Window UInt16, Urgent UInt16, Options String, Payload String) ENGINE = MergeTree() ORDER BY (timestamp, SrcIP, DstIP);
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

