<div align="center">

# NimbusDNS

**Private, ad-free DNS for your whole network, in one small Rust binary.**

Encrypted upstreams · ad blocking · DHCP · web panel

[![Build](https://img.shields.io/github/actions/workflow/status/ismkdc/nimbusdns/build.yml?branch=main&label=build)](https://github.com/ismkdc/nimbusdns/actions/workflows/build.yml)
[![Release](https://img.shields.io/github/v/release/ismkdc/nimbusdns)](https://github.com/ismkdc/nimbusdns/releases/latest)
[![Docker pulls](https://img.shields.io/docker/pulls/ismkdc/nimbusdns)](https://hub.docker.com/r/ismkdc/nimbusdns)
[![License](https://img.shields.io/github/license/ismkdc/nimbusdns)](https://github.com/ismkdc/nimbusdns/blob/main/LICENSE)

![Overview](https://raw.githubusercontent.com/ismkdc/nimbusdns/main/docs/screenshots/overview.jpg)

</div>

## Why NimbusDNS

- **Your ISP can't read along.** Queries leave your network over DNS-over-TLS,
  to Cloudflare, Google, Quad9, Mullvad or any other DoT server, with automatic
  failover between them.
- **Ads and trackers are blocked everywhere**, on phones, TVs and consoles too.
  Uses the StevenBlack list (or a list of your choice), plus your own allow and
  deny rules.
- **Lookups rarely wait.** Names in use are refreshed before they expire, and
  expired answers are served while a new one is fetched or when all upstreams
  fail ([RFC 8767](https://www.rfc-editor.org/rfc/rfc8767)).
- **DHCP is built in**, with a lease table that knows who made each device.
- **One process, nothing else.** No PHP, no separate resolver, no external
  requests from the panel. Images for x86-64 and ARM64.

## Quick start

1. Save [`nimbus.json`](nimbus.json) as `/etc/nimbusdns/nimbus.json` and adjust
   it if you like:

   ```bash
   sudo mkdir -p /etc/nimbusdns
   sudo curl -fsSL -o /etc/nimbusdns/nimbus.json \
     https://raw.githubusercontent.com/ismkdc/nimbusdns/main/nimbus.json
   ```

2. Start it:

   ```bash
   docker run -d --name nimbusdns --restart unless-stopped --network host \
     --cap-add NET_ADMIN --cap-add NET_BIND_SERVICE \
     -v /etc/nimbusdns:/etc/nimbusdns \
     -v nimbusdns-data:/var/lib/nimbusdns \
     ismkdc/nimbusdns:latest
   ```

3. Open `http://<server>:8181`, choose a password, and check that it answers:

   ```bash
   dig @<server> example.com
   ```

4. Make it the DNS server of your network: enter its address in your router's
   DHCP settings, or turn DHCP off there and on in NimbusDNS.

<details>
<summary>Docker Compose</summary>

```yaml
services:
  nimbusdns:
    image: ismkdc/nimbusdns:latest
    container_name: nimbusdns
    restart: unless-stopped
    network_mode: host
    cap_add:
      - NET_ADMIN
      - NET_BIND_SERVICE
    volumes:
      - /etc/nimbusdns:/etc/nimbusdns
      - nimbusdns-data:/var/lib/nimbusdns

volumes:
  nimbusdns-data:
```

</details>

<details>
<summary>Without Docker</summary>

Download the binary for Linux or macOS from the
[latest release](https://github.com/ismkdc/nimbusdns/releases/latest) and run it
as root (it needs ports 53 and, for DHCP, 67):

```bash
sudo ./nimbusdns -f -c nimbus.json
```

`-f` keeps it in the foreground; `nimbusdns --help` lists the rest.

</details>

> [!TIP]
> If port 53 is taken on Ubuntu or Debian, it is usually `systemd-resolved`: set
> `DNSStubListener=no` in `/etc/systemd/resolved.conf` and restart it.

## Panel

| Query log | DHCP |
|---|---|
| ![Query log](https://raw.githubusercontent.com/ismkdc/nimbusdns/main/docs/screenshots/query-log.jpg) | ![DHCP](https://raw.githubusercontent.com/ismkdc/nimbusdns/main/docs/screenshots/dhcp.jpg) |
| **Upstream DNS** | **Settings, dark theme** |
| ![Upstream DNS](https://raw.githubusercontent.com/ismkdc/nimbusdns/main/docs/screenshots/upstreams.jpg) | ![Settings](https://raw.githubusercontent.com/ismkdc/nimbusdns/main/docs/screenshots/settings-dark.jpg) |

<sub>Screenshots show demo data.</sub>

## Performance

Queries per second on 4 cores of an Apple silicon Mac (Linux container,
[dnsperf](https://www.dns-oarc.net/tools/dnsperf), upstream on the same machine):

| Answer | Queries per second | CPU time per query |
|---|---:|---:|
| From cache | 1,472,000 | 1.8 µs |
| Blocked (92,000 names on the list) | 1,498,000 | 1.8 µs |
| From cache, with query log | 1,349,000 | 2.2 µs |
| Fetched over DNS-over-TLS | 229,000 | 12.6 µs |

A home network asks a few queries per second, so in practice this means that
NimbusDNS leaves your router's CPU alone. Memory use stays around 40 MB.

## Configuration

Everything is optional, and the panel can change most of it.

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

The settings people change most, in `dns` unless noted:

| Setting | Default | |
|---|---|---|
| `upstreams` | Google, Cloudflare (DoT) | Tried in order. `{"Tls": {address, port, hostname}}` or `{"Plain": {address, port}}` |
| `blocking-mode` | `NULL` | What blocked names get: `NULL` (0.0.0.0), `NXDOMAIN`, `NODATA`, `REFUSED`, `IP` (see `blocking-ip`), or `DISABLED` |
| `cache-size` | `10000` | Answers kept in memory |
| `serve-stale` | `3600` | An answer that expired up to this many seconds ago is served at once while a new one is fetched. `0` waits for the new one |
| `rate-limit` | `1000` | Queries per second and client |
| `query-log` | `true` | Keep a log of queries, for the panel |
| `query-retention` | one year | Seconds to keep it for |
| `webserver.ports` | `["80o"]` | `8181o` serves the panel on port 8181 |

`kill -HUP` makes a running server read the file again.

### Upgrading from 0.7.0 or older

The config used to be `nimbus.toml`. If the directory `/etc/nimbusdns` is
mounted as above, it is converted to `nimbus.json` on the first start and kept
as `nimbus.toml.old`. If only the file `nimbus.toml` is mounted, it keeps
working as it is.

## Building from source

Needs a current stable Rust and a C compiler.

```bash
cargo build --release --bin nimbusdns   # target/release/nimbusdns
cargo test --workspace
docker build -t nimbusdns .
```

| Crate | |
|---|---|
| `nimbus-core` | DNS, DHCP, blocking, databases |
| `nimbus-api` | REST API and sessions |
| `nimbus-web` | The panel, embedded in the binary |
| `nimbus-bin` | Command line and startup |

Bug reports and pull requests are welcome.

## License

[MIT](https://github.com/ismkdc/nimbusdns/blob/main/LICENSE)
