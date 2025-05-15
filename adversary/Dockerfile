FROM golang:1.23

WORKDIR /app

# Copy source code
COPY . .

# Install libpcap development headers
RUN apt update && apt install -y libpcap-dev

# Set up Go module
RUN go mod init adversary && \
    go mod tidy && \
    go get github.com/google/gopacket && \
    go get github.com/joho/godotenv && \
    go get github.com/ClickHouse/clickhouse-go/v2@v2.0.15

# Create directories if they don't exist
RUN mkdir -p /app/packets

# Build the application
RUN go build -o attack main.go

CMD ["./attack"]