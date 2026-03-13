# GoSniffer Architecture

## System Architecture

GoSniffer uses a streaming, stage-based architecture. Each packet moves through fixed stages from capture to output, with minimal buffering between stages to reduce latency and memory pressure.

Key design properties:

- single-pass processing of packet events
- early traffic reduction through port filtering
- deterministic stage order: capture -> parsing -> filtering -> decoding -> output
- optional TLS decryption as an additive stage, not a prerequisite for reporting

## Major Components

### CLI Runtime

- Parses flags and validates runtime configuration.
- Builds component configuration (interface, ports, output mode, key log path).
- Starts and coordinates the pipeline lifecycle.

### Packet Capture Engine

- Opens a Linux capture handle for one selected interface.
- Receives raw packet frames with capture timestamps.
- Publishes raw frame events to the parser stage.

### Port Filter

- Evaluates source/destination transport ports.
- Drops non-matching packets to reduce downstream work.
- Forwards matching packets to protocol decoding.

### Packet Parser

- Decodes link/network/transport headers into normalized fields.
- Produces parsed packet records (addresses, ports, protocol, length, timestamp).
- Marks parsing status when headers are truncated or unsupported.

### Protocol Decoder

- Interprets parsed payload context for supported higher-level protocols.
- Routes TLS candidate payloads to TLS inspection.
- Emits decoder metadata describing protocol identification confidence.

### TLS Inspector

- Parses TLS handshake records for supported handshake message types.
- Extracts handshake metadata (for example: protocol version, SNI, cipher suite selection when visible).
- Tracks per-flow handshake state used by optional decryption.

### TLS Decryption Module (Optional)

- Loads session secrets from a TLS key log file.
- Maps captured TLS sessions to available secrets.
- Attempts record decryption and enriches events on success.
- Emits status metadata when decryption is not possible.

### Output Formatter

- Serializes events into structured text or JSON lines.
- Preserves event ordering from upstream stages.
- Writes formatted events to stdout.

## Data Flow: Capture -> Parsing -> Decoding -> Output

1. Capture receives raw packets from the selected interface.
2. Parser converts raw frames into normalized packet metadata.
3. Filter keeps only packets matching configured ports.
4. Decoder identifies protocol context and routes TLS payloads.
5. TLS inspector extracts handshake details for TLS flows.
6. Optional decryption enriches TLS events when key material matches.
7. Formatter emits final structured records to stdout.

## Event Model Contract

Each emitted record follows one event contract with required and optional fields.

Required fields:

- `timestamp`
- `interface`
- `src_ip`, `src_port`
- `dst_ip`, `dst_port`
- `transport_protocol`
- `packet_length`
- `parse_status`

Optional fields (when applicable):

- `tls.handshake.type`
- `tls.version`
- `tls.sni`
- `tls.cipher_suite`
- `tls.decryption.status`
- `tls.decryption.payload`

## Mermaid Diagram

```mermaid
flowchart LR
    A[CLI Runtime] --> B[Packet Capture Engine]
    B --> D[Packet Parser]
    D --> C[Port Filter]
    C --> E[Protocol Decoder]
    E --> F[TLS Inspector]
    F --> G{Key Log Loaded?}
    G -- No --> H[Output Formatter]
    G -- Yes --> I[TLS Decryption Module]
    I --> H
    H --> J[Stdout]
```
