FROM golang:1.21

WORKDIR /app

COPY main.go .

# Install libpcap development headers
RUN apt update && apt install -y libpcap-dev

# Set up Go module and build
RUN go mod init adversary && \
    go get github.com/google/gopacket && \
    go get github.com/joho/godotenv && \
    go build -o attack main.go

CMD ["./attack"]