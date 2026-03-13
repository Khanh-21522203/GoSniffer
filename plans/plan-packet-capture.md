# Feature: Packet Capture

## 1. Purpose

This plan defines how GoSniffer captures packets from one Linux network interface and emits raw packet events into the internal pipeline with low overhead.

## 2. Responsibilities

- Select and validate a Linux network interface.
- Open a live capture handle.
- Capture packets continuously until context cancellation.
- Attach capture metadata (timestamp, interface, packet length).
- Forward raw packet bytes to downstream stages.
- Report capture errors in structured form.

## 3. Non-Responsibilities

- Does not parse packet headers.
- Does not apply port or protocol filtering.
- Does not perform TLS analysis or decryption.
- Does not format output.

## 4. Architecture Design

Recommended package layout:

- `cmd/gosniffer/main.go`
- `internal/capture/capture.go`
- `internal/capture/config.go`
- `internal/model/raw_event.go`

Data flow:

1. CLI creates `capture.Config`.
2. `capture.New(config)` returns `Capturer`.
3. `Capturer.Run(ctx, out chan<- model.RawPacketEvent)` pushes raw events.
4. On shutdown, capturer closes internal resources.

## 5. Core Data Structures (Go)

```go
package model

type RawPacketEvent struct {
    TimestampUnixNano int64
    Interface         string
    Data              []byte
    CaptureLength     int
    OriginalLength    int
    LinkType          string
    CaptureError      string // empty when capture is successful
}
```

```go
package capture

type Config struct {
    InterfaceName string
    SnapLen       int           // default 1600 for Ethernet MTU + headers
    Promiscuous   bool          // default false
    TimeoutMs     int           // pcap read timeout
    BufferSizeMB  int           // kernel capture buffer hint
}

type Capturer interface {
    Run(ctx context.Context, out chan<- model.RawPacketEvent) error
    Close() error
}
```

## 6. Public Interfaces

```go
package capture

func New(cfg Config) (Capturer, error)
func ListInterfaces() ([]string, error)
```

## 7. Internal Algorithm

Pseudo-code:

```text
Run(ctx, out):
  open pcap handle with cfg.InterfaceName
  configure snaplen/promiscuous/timeout/buffer
  packetSource := gopacket.NewPacketSource(handle, handle.LinkType())

  loop:
    select
      case <-ctx.Done(): return nil
      case packet := <-packetSource.Packets():
        if packet is nil: continue
        event := RawPacketEvent{
          TimestampUnixNano: packet.Metadata().Timestamp.UnixNano(),
          Interface: cfg.InterfaceName,
          Data: copy(packet.Data()),
          CaptureLength: packet.Metadata().CaptureLength,
          OriginalLength: packet.Metadata().Length,
          LinkType: handle.LinkType().String(),
        }
        send event to out
```

Important implementation detail:

- Always copy packet bytes before sending (`append([]byte(nil), packet.Data()...)`) to avoid data aliasing bugs.

## 8. Step-by-Step Implementation Plan

1. Create `internal/model/raw_event.go` with `RawPacketEvent`.
2. Create `internal/capture/config.go` with validated defaults.
3. Implement `ListInterfaces()` using pcap device list.
4. Implement `capture.New(cfg)` with config validation:
   - interface non-empty
   - snaplen > 0
   - timeout >= 0
5. Implement `pcapCapturer.Run` loop with context cancellation.
6. Add `Close()` idempotency guard (`sync.Once`).
7. Wire capture stage in `main.go` and stream to a temporary sink.
8. Add error propagation path via return values and `CaptureError` records for non-fatal failures.

## 9. Acceptance Criteria

- Running with a valid interface emits packet events continuously.
- Invalid interface returns a clear startup error.
- Ctrl+C (context cancel) stops capture cleanly without goroutine leaks.
- Capture loop does not mutate previously emitted event bytes.

## 10. Risks and Mitigations

- Permission errors on Linux capture handle:
  - Mitigation: return explicit error message with required capability hint.
- High traffic causing drops:
  - Mitigation: expose `BufferSizeMB` and report dropped packet stats when available.
- Backpressure from downstream stages:
  - Mitigation: use bounded channel and explicit drop accounting policy (decide globally in pipeline plan).

## 11. Dependencies and Order

- This feature is foundational.
- Implement before filtering, parsing, TLS analysis, and output formatting.
