# NimbusDNS

DNS-over-TLS server with web panel, DHCP, ad blocking, and admin auth.

## Features

- **DNS-over-TLS (DoT)** - Encrypted upstream DNS to Cloudflare, Google, Quad9, Mullvad, OpenDNS, AdGuard or any DoT server, with automatic failover
- **Ad Blocking** - StevenBlack hosts blocklist with auto-refresh, plus your own allow and deny rules
- **Web Panel** - Light and dark themes, live 24-hour activity chart, searchable query log, works on phones; no external requests
- **DHCP Server** - Built-in DHCP with lease table and device vendor lookup
- **Query Log** - Search by domain, client or status; block or allow a domain straight from the log
- **Performance** - Rust, in-memory cache, batch DB writes, EDNS0, graceful shutdown

## Screenshots

![Overview](docs/screenshots/overview.jpg)

| Query log | DHCP |
|---|---|
| ![Query log](docs/screenshots/query-log.jpg) | ![DHCP](docs/screenshots/dhcp.jpg) |
| **Upstream DNS** | **Settings** |
| ![Upstream DNS](docs/screenshots/upstreams.jpg) | ![Settings](docs/screenshots/settings-dark.jpg) |

<sub>Screenshots show demo data.</sub>

## Quick Start

### Docker

```bash
docker pull ismkdc/nimbusdns:latest

docker run -d --name nimbusdns --restart unless-stopped --network host \
  -v /etc/nimbusdns:/etc/nimbusdns \
  -v nimbusdns-data:/var/lib/nimbusdns \
  --cap-add NET_ADMIN --cap-add NET_BIND_SERVICE \
  ismkdc/nimbusdns:latest
```

### Docker Compose

```yaml
services:
  nimbusdns:
    image: ismkdc/nimbusdns:latest
    container_name: nimbusdns
    restart: unless-stopped
    network_mode: "host"
    cap_add:
      - NET_ADMIN
      - NET_BIND_SERVICE
    volumes:
      - /etc/nimbusdns:/etc/nimbusdns
      - nimbusdns-data:/var/lib/nimbusdns

volumes:
  nimbusdns-data:
```

Save as `docker-compose.yml` and run:

```bash
docker compose up -d
```

Open the web panel at http://localhost:8181 (the port in the example config
below; without a config file it is port 80).

## Configuration

The config file is `/etc/nimbusdns/nimbus.json`. Everything in it is optional,
and the panel can change most of it:

```json
{
  "dns": {
    "upstreams": [
      { "Tls": { "address": "1.1.1.1", "port": 853, "hostname": "cloudflare-dns.com" } },
      { "Tls": { "address": "8.8.8.8", "port": 853, "hostname": "dns.google" } }
    ],
    "bind": "0.0.0.0:53",
    "blocking-mode": "NULL",
    "query-log": true,
    "query-retention": 2592000
  },
  "webserver": {
    "ports": ["8181o"]
  },
  "dhcp": {
    "enabled": false,
    "pool-start": "192.168.1.100",
    "pool-end": "192.168.1.200",
    "router": "192.168.1.1",
    "lease-time": 86400
  },
  "blocking": {
    "source-url": "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
    "refresh-interval": 86400
  },
  "database": {
    "gravity-db": "/var/lib/nimbusdns/gravity.db",
    "nimbus-db": "/var/lib/nimbusdns/nimbus.db"
  }
}
```

Upgrading from a version before 0.7.1: with the directory mounted as above, an
existing `nimbus.toml` is converted to `nimbus.json` on the first start and kept
as `nimbus.toml.old`. If only the file `nimbus.toml` is mounted, it keeps
working as it is.

## Build from Source

```bash
cargo build --release --bin nimbusdns
```

## Docker Build

```bash
docker build -t nimbusdns .
```

## License

[MIT](LICENSE)
