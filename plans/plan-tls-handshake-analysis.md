# Feature: TLS Handshake Analysis

## 1. Purpose

This plan defines how GoSniffer identifies TLS traffic and extracts handshake metadata (version, handshake type, SNI, cipher suite) without requiring decryption.

## 2. Responsibilities

- Detect TLS records in TCP payloads.
- Parse handshake records and selected handshake fields.
- Maintain minimal per-flow state for multi-packet handshake tracking.
- Emit TLS metadata fields in structured events.

## 3. Non-Responsibilities

- Does not decrypt TLS application data.
- Does not fully reassemble arbitrary TCP streams in v1.
- Does not parse non-TLS protocols deeply.

## 4. Architecture Design

Recommended package layout:

- `internal/tlsinspect/detector.go`
- `internal/tlsinspect/parser.go`
- `internal/tlsinspect/flow_state.go`
- `internal/model/tls_fields.go`

Flow key:

- `src_ip:src_port -> dst_ip:dst_port` (normalize to 5-tuple with direction)

## 5. Core Data Structures (Go)

```go
package model

type TLSHandshakeFields struct {
    IsTLS         bool
    RecordVersion string // e.g. "TLS1.2"
    HandshakeType string // client_hello, server_hello, certificate, finished
    SNI           string
    CipherSuite   string
    TLSParseError string
}
```

```go
package tlsinspect

type FlowKey struct {
    SrcIP   string
    SrcPort uint16
    DstIP   string
    DstPort uint16
    Proto   string // tcp
}

type FlowState struct {
    LastSeenUnixNano int64
    ClientRandomHex  string
    ServerRandomHex  string
    SeenClientHello  bool
    SeenServerHello  bool
}
```

## 6. Public Interfaces

```go
package tlsinspect

func Analyze(event model.ParsedPacketEvent, table *FlowTable) model.TLSHandshakeFields
```

## 7. Internal Algorithm

Detection heuristic:

1. Packet must be TCP.
2. Payload length >= 5 bytes.
3. TLS record type byte is one of handshake/application/alert/change_cipher_spec.
4. Record version bytes map to known TLS versions.

Handshake parsing steps:

```text
if record_type != handshake:
  return {IsTLS: true}

read handshake_type
if client_hello:
  parse client random
  parse extensions and extract SNI
if server_hello:
  parse selected cipher suite
  parse server random

return extracted fields
```

Implementation note:

- In v1, support best-effort parsing for single-packet handshake records.
- Mark `TLSParseError` when record appears TLS-like but parsing fails.

## 8. Step-by-Step Implementation Plan

1. Implement record detection helper from raw payload bytes.
2. Implement lightweight TLS version and record type mappers.
3. Implement handshake parser for:
   - ClientHello
   - ServerHello
4. Add SNI extension extraction from ClientHello.
5. Add cipher suite extraction from ServerHello.
6. Add bounded flow-state table with TTL-based cleanup.
7. Enrich event model with TLS fields.
8. Update formatter to render TLS metadata when present.

## 9. Acceptance Criteria

- TLS ClientHello packets produce `IsTLS=true` and handshake type.
- SNI is extracted when present in ClientHello.
- ServerHello packets emit selected cipher suite.
- Non-TLS TCP payloads do not get false TLS fields.
- Parse failures are visible through `TLSParseError` and do not crash pipeline.

## 10. Risks and Mitigations

- Fragmented handshakes across packets:
  - Mitigation: treat v1 as best-effort and store partial state; document gaps.
- Memory growth from stale flow entries:
  - Mitigation: TTL cleanup goroutine and max table size.
- False positives in TLS detection:
  - Mitigation: validate record length boundaries before parsing.

## 11. Dependencies and Order

- Requires parser stage to provide TCP payload and 5-tuple metadata.
- Must be implemented before optional TLS decryption module.
