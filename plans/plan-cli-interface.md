# Feature: CLI Interface

## 1. Purpose

This plan defines the GoSniffer command-line interface, flag parsing, config validation, and runtime wiring of all feature modules.

## 2. Responsibilities

- Define clear CLI flags and defaults.
- Parse user input and validate early.
- Build runtime config structs for all modules.
- Start pipeline components in correct order.
- Handle process lifecycle and graceful shutdown.

## 3. Non-Responsibilities

- Does not implement packet parsing logic itself.
- Does not define output schema fields (delegates to model package).
- Does not perform capture privilege escalation.

## 4. Architecture Design

Recommended package layout:

- `cmd/gosniffer/main.go`
- `internal/config/config.go`
- `internal/app/run.go`

Suggested initial CLI surface:

- `--interface` (required)
- `--ports` (optional CSV list)
- `--output` (`text` or `json`, default `text`)
- `--tls-keylog` (optional path)
- `--snaplen` (optional int)
- `--promisc` (optional bool)

## 5. Core Data Structures (Go)

```go
package config

type Config struct {
    InterfaceName string
    Ports         []uint16
    OutputMode    string // text|json
    TLSKeyLogPath string
    SnapLen       int
    Promiscuous   bool
}
```

## 6. Public Interfaces

```go
package config

func ParseArgs(args []string) (Config, error)
func (c Config) Validate() error
```

```go
package app

func Run(ctx context.Context, cfg config.Config) error
```

## 7. Internal Algorithm

Startup sequence:

```text
main():
  cfg := config.ParseArgs(os.Args[1:])
  validate cfg
  ctx := signal-aware context (SIGINT, SIGTERM)
  err := app.Run(ctx, cfg)
  exit non-zero on error
```

`app.Run` sequence:

1. Initialize formatter by `cfg.OutputMode`.
2. Initialize capture module.
3. Initialize parser/filter/TLS modules.
4. Start pipeline goroutines.
5. Block until context canceled or fatal error.
6. Shutdown in reverse order and flush output.

## 8. Step-by-Step Implementation Plan

1. Implement `config.Config` and defaults.
2. Add flag parser and custom `--ports` parser.
3. Implement `Validate()`:
   - interface required
   - output in allowed enum
   - key log path exists if set
4. Create `app.Run` orchestration skeleton with channels.
5. Add signal-based cancellation and graceful shutdown.
6. Add consistent startup error messages and usage text.

## 9. Acceptance Criteria

- Missing required flags fail fast with clear usage guidance.
- Valid flags start full pipeline.
- Invalid `--output` or malformed `--ports` returns explicit error.
- SIGINT/SIGTERM stops pipeline cleanly.

## 10. Risks and Mitigations

- Config drift between modules:
  - Mitigation: single config struct and explicit mapping into module configs.
- Hard-to-debug startup failures:
  - Mitigation: return wrapped errors with module context (`fmt.Errorf("capture init: %w", err)`).

## 11. Dependencies and Order

- CLI can be built early as scaffolding.
- Final wiring depends on implementation of capture, filter, TLS, and output modules.
