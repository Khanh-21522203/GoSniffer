# Feature: Port Filtering

## 1. Purpose

This plan defines transport-port filtering so GoSniffer only processes packets relevant to configured services, reducing CPU and memory usage in downstream stages.

## 2. Responsibilities

- Parse and validate configured port list.
- Match source or destination port for TCP/UDP packets.
- Drop non-matching packets early.
- Preserve non-port metadata and forward matching events.

## 3. Non-Responsibilities

- Does not decode TLS records.
- Does not format output.
- Does not infer application protocols beyond port matching.

## 4. Architecture Design

Recommended package layout:

- `internal/filter/ports.go`
- `internal/filter/config.go`
- `internal/model/parsed_event.go`

Pipeline placement:

`capture -> parse transport headers -> port filter -> protocol decode`

Reason: source/destination ports are not available until transport headers are parsed.

## 5. Core Data Structures (Go)

```go
package filter

type PortFilterConfig struct {
    AllowedPorts []uint16
    MatchMode    string // "any" (default), future: "src", "dst"
}

type PortMatcher struct {
    allowed map[uint16]struct{}
    mode    string
}
```

```go
package model

type ParsedPacketEvent struct {
    TimestampUnixNano int64
    Interface         string
    SrcIP             string
    DstIP             string
    TransportProtocol string // "tcp", "udp", or "other"
    SrcPort           uint16
    DstPort           uint16
    PacketLength      int
    ParseStatus       string
    RawPayload        []byte
}
```

## 6. Public Interfaces

```go
package filter

func NewPortMatcher(cfg PortFilterConfig) (*PortMatcher, error)
func (m *PortMatcher) Match(e model.ParsedPacketEvent) bool
```

## 7. Internal Algorithm

Pseudo-code:

```text
Match(event):
  if allowed ports list is empty:
    return true  // no filter configured

  if event.TransportProtocol is not tcp or udp:
    return false

  if mode == "src":
    return srcPort in allowed
  if mode == "dst":
    return dstPort in allowed

  // mode == "any"
  return srcPort in allowed OR dstPort in allowed
```

## 8. Step-by-Step Implementation Plan

1. Add CLI parser helper to parse `--ports` as comma-separated values.
2. Implement port parser with strict validation:
   - range 1-65535
   - no duplicates
   - reject non-numeric values
3. Implement `PortMatcher` constructor and `Match` method.
4. Insert filter stage after parsing transport headers.
5. Add counters in memory for:
   - packets_seen
   - packets_matched
   - packets_dropped_by_port
6. Ensure dropped packets do not reach TLS or output stages.

## 9. Acceptance Criteria

- Empty port list means no filtering.
- Configured list filters both source and destination ports (default mode).
- Non-TCP/UDP packets are dropped when filter is active.
- Invalid port input fails fast at startup with clear error.

## 10. Risks and Mitigations

- Large port lists increasing lookup cost:
  - Mitigation: use `map[uint16]struct{}` for O(1) lookup.
- Ambiguity in matching semantics:
  - Mitigation: document default `any` mode and reserve explicit mode flag for future extension.

## 11. Dependencies and Order

- Requires parsed transport headers from parser stage.
- Should be completed before TLS inspection implementation.
