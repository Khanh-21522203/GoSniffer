# Feature: Structured Event Contract

## 1. Purpose

This plan defines the canonical event schema shared by all pipeline stages and output modes so GoSniffer produces predictable, versionable structured output.

## 2. Responsibilities

- Define required and optional event fields.
- Provide one canonical Go struct model for all formatters.
- Define schema evolution rules to avoid breaking consumers.
- Ensure text and JSON output are derived from the same event object.

## 3. Non-Responsibilities

- Does not decide transport/capture logic.
- Does not define storage/indexing for external systems.
- Does not enforce remote schema registry.

## 4. Architecture Design

Recommended package layout:

- `internal/model/event.go`
- `internal/model/tls.go`
- `internal/model/version.go`

Schema ownership principle:

- Only `internal/model` defines event fields.
- Other packages may populate fields but must not define duplicate event types.

## 5. Core Data Structures (Go)

```go
package model

type EnrichedPacketEvent struct {
    SchemaVersion     string `json:"schema_version"`
    Timestamp         string `json:"timestamp"`
    Interface         string `json:"interface"`
    SrcIP             string `json:"src_ip"`
    SrcPort           uint16 `json:"src_port"`
    DstIP             string `json:"dst_ip"`
    DstPort           uint16 `json:"dst_port"`
    TransportProtocol string `json:"transport_protocol"`
    PacketLength      int    `json:"packet_length"`
    ParseStatus       string `json:"parse_status"`
    TLS               *TLSEvent `json:"tls,omitempty"`
}

type TLSEvent struct {
    HandshakeType string         `json:"handshake_type,omitempty"`
    Version       string         `json:"version,omitempty"`
    SNI           string         `json:"sni,omitempty"`
    CipherSuite   string         `json:"cipher_suite,omitempty"`
    Decryption    *TLSDecryption `json:"decryption,omitempty"`
}

type TLSDecryption struct {
    Attempted     bool   `json:"attempted"`
    Status        string `json:"status"`
    FailureReason string `json:"failure_reason,omitempty"`
    PayloadBase64 string `json:"payload_base64,omitempty"`
}
```

## 6. Field Rules

Required fields (always present):

- `schema_version`
- `timestamp`
- `interface`
- `src_ip`, `src_port`
- `dst_ip`, `dst_port`
- `transport_protocol`
- `packet_length`
- `parse_status`

Optional fields:

- `tls.*` only when traffic is identified as TLS.
- `tls.decryption.*` only when decryption is attempted.

## 7. Schema Evolution Policy

- Additive changes only in minor updates (new optional fields).
- Renaming/removing required fields requires schema major version change.
- `schema_version` must be populated by event builder, not formatter.

Version format recommendation:

- `v1` for initial release.
- Future: `v2` only for breaking changes.

## 8. Step-by-Step Implementation Plan

1. Create canonical structs in `internal/model`.
2. Add constructors/helpers to create base events with required defaults.
3. Replace any stage-local event structs with canonical model.
4. Ensure parser fills required fields deterministically.
5. Ensure TLS modules only enrich optional TLS subtree.
6. Update both text/JSON formatters to read same model.
7. Add schema version constant and set to `v1`.

## 9. Acceptance Criteria

- Every output event includes all required fields.
- Text and JSON formatters produce consistent semantic content.
- Optional TLS/decryption fields are absent when not applicable.
- Schema version is present and stable.

## 10. Risks and Mitigations

- Field inconsistency between modules:
  - Mitigation: prohibit duplicate event structs outside `internal/model`.
- Breaking downstream consumers:
  - Mitigation: enforce additive changes and explicit versioning policy.

## 11. Dependencies and Order

- Should be implemented early because every other feature depends on it.
- JSON mode and stdout formatter directly depend on this contract.
