# Feature: JSON Output Mode

## 1. Purpose

This plan defines line-delimited JSON output for machine-readable event streaming while preserving the same semantic fields as text mode.

## 2. Responsibilities

- Serialize each event as one valid JSON object per line.
- Preserve schema consistency with structured event contract.
- Ensure optional fields are omitted or null per contract rules.
- Guarantee stable field naming.

## 3. Non-Responsibilities

- Does not alter capture or analysis behavior.
- Does not implement schema registry distribution.
- Does not compress or batch output.

## 4. Architecture Design

Recommended package layout:

- `internal/output/formatter_json.go`
- `internal/model/event.go`

Use newline-delimited JSON (NDJSON):

- one event object per line
- no outer array

## 5. Core Data Structures (Go)

```go
package model

type EnrichedPacketEvent struct {
    Timestamp         string   `json:"timestamp"`
    Interface         string   `json:"interface"`
    SrcIP             string   `json:"src_ip"`
    SrcPort           uint16   `json:"src_port"`
    DstIP             string   `json:"dst_ip"`
    DstPort           uint16   `json:"dst_port"`
    TransportProtocol string   `json:"transport_protocol"`
    PacketLength      int      `json:"packet_length"`
    ParseStatus       string   `json:"parse_status"`
    TLS               *TLSEvent `json:"tls,omitempty"`
}

type TLSEvent struct {
    HandshakeType string          `json:"handshake_type,omitempty"`
    Version       string          `json:"version,omitempty"`
    SNI           string          `json:"sni,omitempty"`
    CipherSuite   string          `json:"cipher_suite,omitempty"`
    Decryption    *TLSDecryption  `json:"decryption,omitempty"`
}
```

## 6. Public Interfaces

```go
package output

type Formatter interface {
    Format(e model.EnrichedPacketEvent) ([]byte, error)
}

func NewJSONFormatter() Formatter
```

## 7. Internal Algorithm

Pseudo-code:

```text
Format(event):
  bytes, err := json.Marshal(event)
  return bytes, err
```

Schema rule:

- Missing optional data should be omitted using `omitempty`.
- Required fields must always be populated before formatter is called.

## 8. Step-by-Step Implementation Plan

1. Finalize `EnrichedPacketEvent` field names and types.
2. Add JSON struct tags matching docs contract.
3. Implement JSON formatter with `encoding/json`.
4. Add CLI switch routing (`--output json`).
5. Verify text mode and JSON mode share same source event object.
6. Add `schema_version` field if future compatibility control is needed.

## 9. Acceptance Criteria

- Every emitted line in JSON mode is valid JSON.
- Required fields are always present.
- Optional TLS fields appear only when relevant.
- JSON mode is selectable at runtime without rebuilding.

## 10. Risks and Mitigations

- Accidental schema drift over time:
  - Mitigation: centralize event model in one package and avoid ad-hoc maps.
- Large payload fields creating huge lines:
  - Mitigation: cap/decorate decrypted payload size before serialization.

## 11. Dependencies and Order

- Depends on structured event contract plan.
- Can be delivered after realtime writer exists.
