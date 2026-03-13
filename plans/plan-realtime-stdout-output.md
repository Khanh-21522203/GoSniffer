# Feature: Realtime Stdout Output

## 1. Purpose

This plan defines how GoSniffer emits structured events to stdout in realtime with stable ordering and bounded memory behavior.

## 2. Responsibilities

- Accept enriched events from pipeline stages.
- Serialize one event at a time and flush promptly.
- Preserve event ordering from pipeline input.
- Handle backpressure and write errors predictably.

## 3. Non-Responsibilities

- Does not decide capture/filter/TLS behavior.
- Does not parse CLI flags.
- Does not define JSON schema (handled by event contract + JSON mode).

## 4. Architecture Design

Recommended package layout:

- `internal/output/writer.go`
- `internal/output/formatter_text.go`
- `internal/output/dispatcher.go`

Output flow:

`enriched events -> formatter -> stdout writer`

## 5. Core Data Structures (Go)

```go
package output

type WriterConfig struct {
    FlushEveryEvent bool // true for realtime behavior
    MaxQueueSize    int  // bounded queue to avoid unbounded RAM growth
}

type EventWriter interface {
    WriteEvent(e model.EnrichedPacketEvent) error
    Close() error
}
```

## 6. Public Interfaces

```go
package output

func NewStdoutWriter(cfg WriterConfig, formatter Formatter) (EventWriter, error)
```

## 7. Internal Algorithm

Pseudo-code:

```text
WriteEvent(e):
  line := formatter.Format(e)
  write line + "\n" to bufio.Writer(os.Stdout)
  if FlushEveryEvent:
    flush immediately
```

Ordering rule:

- Use single writer goroutine consuming from a channel to avoid interleaved writes from multiple pipeline workers.

## 8. Step-by-Step Implementation Plan

1. Define `Formatter` interface and default text formatter.
2. Implement stdout writer using `bufio.Writer`.
3. Add dedicated writer goroutine + input channel.
4. Define queue full policy (recommended: drop oldest with counter, or block; choose one and document).
5. Add graceful shutdown: drain queue and flush before exit.
6. Expose write errors to top-level runner for exit handling.

## 9. Acceptance Criteria

- Events appear on stdout as pipeline processes packets.
- Output lines are not interleaved/corrupted under concurrent upstream producers.
- Process shutdown flushes buffered output.
- Writer errors are surfaced and not silently ignored.

## 10. Risks and Mitigations

- Slow stdout consumer causing backpressure:
  - Mitigation: bounded queue and explicit drop/block policy.
- Partial writes on abrupt termination:
  - Mitigation: graceful shutdown path with final flush.

## 11. Dependencies and Order

- Requires event contract definition and at least one formatter.
- Can be implemented in parallel with JSON output mode.
