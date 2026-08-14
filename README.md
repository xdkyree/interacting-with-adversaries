# Network Telescope / Adversary Interaction System

TU Delft team project implementing a concurrent Go system that responds to unsolicited network traffic using raw sockets and custom protocol handlers, then records the resulting interactions for analysis.

The repository combines a listener, a repeatable adversary-traffic simulator, and ClickHouse-backed storage. It is a research/lab system rather than a hardened internet-facing service.

## Architecture

```mermaid
flowchart LR
    A["Unsolicited network traffic"] --> B["Raw-socket listener"]
    C["Adversary replay container"] --> B
    B --> D["TCP / HTTP / SSH handlers"]
    D --> E["Structured interaction records"]
    E --> F["ClickHouse"]
    C --> F
```

## Components

- `listener/`: concurrent packet capture and protocol-response logic, including TCP, HTTP, and SSH handling.
- `adversary/`: replays captured packet data inside the Docker simulation network and records listener responses.
- `docker-compose.yml`: provisions the isolated simulation network, listener, adversary, and ClickHouse storage.

## Technologies

Go, raw sockets, `gopacket`/`libpcap`, custom protocol handling, ClickHouse, Docker Compose, and Linux networking tools.

## Run locally

The listener needs packet-capture and network-administration privileges. Run this only in an isolated development environment.

```bash
cp .env.example .env
docker compose up --build
```

The default `.env.example` values are local-development credentials, not production secrets. Choose different values for any shared environment. Stop the stack with:

```bash
docker compose down
```

## Debug mode

The root `.env` file controls whether the listener and adversary start automatically.

### Listener container

Set `DEBUG_LISTENER=true` before starting the stack. The listener container stays open without running `godocker`, so you can enter it with:

```bash
docker exec -it listener sh
```

Run the built binary manually with:

```bash
./godocker --interface eth0 --subnet 192.168.97.0/24 --ssh-spoof
```

### Adversary container

- `ENABLE_ADVERSARY=false` disables the adversary container.
- `DEBUG_ADVERSARY=true` keeps it open without automatically running the replay binary.

Enter the container and run the binary manually:

```bash
docker exec -it adversary bash
./attack
```
