# GoSniffer Features

## Packet Capture

GoSniffer captures packets from a selected Linux network interface and processes them as a continuous stream. Capture is interface-scoped and intended for host-local traffic visibility.

## Port Filtering

GoSniffer applies source/destination port filtering early in the pipeline. This stage narrows analysis to target services and reduces processing cost for unrelated traffic.

## TLS Handshake Analysis

For TLS over TCP flows, GoSniffer inspects handshake records and exposes handshake metadata. Typical extracted fields include handshake type, TLS version, SNI, and selected cipher suite when these values are available in captured handshake messages.

## Optional TLS Decryption Using Key Log Files

GoSniffer supports optional TLS decryption when a compatible TLS key log file is provided and session secrets match observed traffic. Decryption enriches output with additional TLS record visibility but is not required for baseline packet and handshake reporting.

## Realtime Stdout Output

GoSniffer emits one structured event per processed packet or TLS record unit to stdout. Events are streamed as they are produced, enabling direct integration with Unix pipelines.

## JSON Output Mode

In JSON mode, events are emitted as line-delimited JSON records. This mode is intended for machine consumption by log processors, indexing systems, or custom analysis tools.

## CLI Interface

GoSniffer is controlled through CLI flags that define:

- capture interface
- port filter list
- output mode (structured text or JSON)
- optional TLS key log file path

## Structured Event Contract

Core event fields are always present for successfully parsed packets:

- `timestamp`
- `interface`
- `src_ip`, `src_port`
- `dst_ip`, `dst_port`
- `transport_protocol`
- `packet_length`
- `parse_status`

TLS-specific fields are emitted only for TLS traffic. Decryption status is explicit for TLS events:

- `not_configured` when no key log is configured
- other decryption statuses when decryption stage is active
