# GoSniffer

GoSniffer is a lightweight Go CLI for packet inspection.

It captures traffic from a Linux interface or replays traffic from a pcap file, parses packet metadata, filters by ports, inspects TLS handshakes, and optionally decrypts TLS application records when a TLS key log file is provided.

## What It Does

- Captures packets from one interface (`--interface`) or a pcap file (`--pcap`)
- Parses Ethernet/IPv4/IPv6/TCP/UDP metadata into a structured event
- Filters traffic by source/destination ports (`--ports`)
- Extracts TLS metadata (handshake type, version, SNI, cipher)
- Optionally decrypts TLS records with key log secrets (`--tls-keylog`)
- Streams realtime output to stdout in `text` or `json` mode
- Emits periodic pipeline stats to stderr (`--stats-interval`)

## Requirements

- Go 1.22+ (for local build)
- Linux for live capture mode
- Packet capture privilege for live mode:
  - run as root, or
  - grant capabilities to binary (for example `CAP_NET_RAW`)

Notes:

- Live capture mode is Linux-only.
- Pcap replay mode (`--pcap`) works without live capture privileges.

## Build

```bash
make build
```

Binary path:

```bash
./bin/gosniffer
```

Version:

```bash
./bin/gosniffer --version
```

## Quick Start

### 1) Live Capture (Linux)

```bash
sudo ./bin/gosniffer --interface eth0
```

### 2) Live Capture with Port Filter

```bash
sudo ./bin/gosniffer --interface eth0 --ports 80,443
```

### 3) Pcap Replay

```bash
./bin/gosniffer --pcap ./traffic.pcap
```

### 4) JSON Output

```bash
./bin/gosniffer --pcap ./traffic.pcap --output json
```

### 5) TLS Decryption (Optional)

```bash
./bin/gosniffer --pcap ./tls-session.pcap --tls-keylog ./sslkeys.log --output json
```

### 6) Disable Periodic Stats

```bash
./bin/gosniffer --pcap ./traffic.pcap --stats-interval 0
```

## CLI Flags

Run help:

```bash
./bin/gosniffer --help
```

Current flags:

- `--interface <name>`: Linux interface for live capture mode
- `--pcap <path>`: pcap file path for offline replay mode
- `--ports <csv>`: comma-separated port list (src or dst match)
- `--output <text|json>`: output mode (default: `text`)
- `--tls-keylog <path>`: NSS-style TLS key log file
- `--stats-interval <duration>`: periodic stats interval (default: `10s`, `0` disables)
- `--snaplen <int>`: max captured bytes per packet (default: `65535`)
- `--promisc`: enable promiscuous mode for live capture
- `--read-timeout-ms <int>`: live capture read timeout ms (default: `200`)
- `--buffer-size-mb <int>`: socket receive buffer in MB (default: `4`)

Important constraints:

- Exactly one source must be set: `--interface` or `--pcap`
- `--interface` and `--pcap` are mutually exclusive

## Output

### Text Mode

One line per event:

```text
schema=v1 ts=2026-03-13T12:00:00Z iface=eth0 src=10.0.0.2:50000 dst=10.0.0.1:443 proto=tcp len=182 parse=ok tls_type=client_hello tls_ver=TLS1.2 tls_sni=example.com
```

### JSON Mode

Line-delimited JSON (NDJSON), one object per line:

```json
{"schema_version":"v1","timestamp":"2026-03-13T12:00:00Z","interface":"eth0","src_ip":"10.0.0.2","src_port":50000,"dst_ip":"10.0.0.1","dst_port":443,"transport_protocol":"tcp","packet_length":182,"parse_status":"ok","tls":{"handshake_type":"client_hello","version":"TLS1.2","sni":"example.com"}}
```

Core fields are always present:

- `schema_version`
- `timestamp`
- `interface`
- `src_ip`, `src_port`
- `dst_ip`, `dst_port`
- `transport_protocol`
- `packet_length`
- `parse_status`

## TLS Decryption Behavior

Decryption is best-effort and currently narrow in scope.

When TLS is detected, `tls.decryption.status` is explicit:

- `not_configured`: no `--tls-keylog` provided
- `no_secret`: key log is configured but no matching secret found
- `unsupported_cipher`: session cipher is not supported by current decryptor
- `not_application_data`: TLS record is not application data
- `failed`: decrypt attempted but failed
- `success`: decrypt succeeded, payload in `tls.decryption.payload_base64`

Key log format (NSS-style):

```text
<LABEL> <CLIENT_RANDOM_HEX> <SECRET_HEX>
```

See full matrix: `docs/decryption-matrix.md`.

## Stats Output

Stats are written to stderr, not stdout.

- Interval controlled by `--stats-interval`
- Periodic line prefix: `stats`
- Final line on shutdown: `stats_final`

This keeps stdout clean for piping event output.

## Exit Codes

- `0`: success (`--help` and `--version` included)
- `1`: runtime failure (capture/output/decrypt pipeline error)
- `2`: argument/config parsing error

## Limitations

- Live capture mode is Linux-only.
- TLS decryption requires matching key material.
- TLS decryption support is limited to current supported matrix.
- Under high traffic, packet drops may occur.

For details:

- `docs/limitations.md`
- `docs/system-overview.md`
- `docs/architecture.md`
- `docs/pipeline.md`
- `docs/features.md`
