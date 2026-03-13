# GoSniffer Internal Pipeline

## Pipeline Objectives

The pipeline is designed for continuous packet processing with bounded per-packet work, low allocation pressure, and immediate stdout emission.

## 1. Packet Capture

- Read raw frames from the selected Linux interface.
- Attach capture timestamp and interface metadata.
- Forward raw frame events to filtering.

## 2. Parsing

- Decode supported link/network/transport headers.
- Normalize packet metadata into the internal event model.
- Set `parse_status` for successful, partial, or unsupported parses.

## 3. Filtering

- Apply source/destination port filters.
- Drop non-matching traffic as early as possible after transport ports are known.
- Forward only in-scope packets to TLS inspection.

## 4. TLS Inspection

- Detect TLS over TCP payloads from parsed records.
- Parse handshake records and extract TLS metadata.
- If key material is configured and matched, attempt TLS record decryption.
- Attach decryption status fields regardless of decryption success/failure.

## 5. Output Formatting

- Serialize event records into structured text or JSON lines.
- Preserve pipeline event order for downstream consumers.
- Emit records to stdout in realtime.

## Pipeline Invariants

- Processing is unidirectional: capture -> parse -> filter -> TLS inspect -> format/output.
- Non-TLS packets still produce structured output without TLS fields.
- TLS packets without key material still produce handshake/metadata output when parseable.
