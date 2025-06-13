# Specifies a parent image
FROM golang:1.23-alpine AS builder

# Install build dependencies
RUN apk add --no-cache gcc musl-dev libpcap-dev

WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download

ENV TZ=Europe/Berlin

# Build the application
COPY . .
RUN go build -o godocker ./cmd

FROM alpine:latest

# Install runtime dependencies including iptables
RUN apk add --no-cache libpcap iptables

WORKDIR /app

# Copy the binary from builder
COPY --from=builder /app/godocker .
COPY --from=builder /app/pkg/cached_html /cached_html
COPY --from=builder /app/pkg/data /data

# Make sure the binary is executable
RUN chmod +x ./godocker

CMD ["./godocker"]
