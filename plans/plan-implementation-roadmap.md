 # Feature: End-to-End Implementation Roadmap

## 1. Purpose

This roadmap sequences all GoSniffer feature plans into an executable build order so a junior engineer can implement the system incrementally, verify each increment, and avoid dependency deadlocks.

## 2. Scope

This roadmap covers implementation order only for the feature plans already created in `plans/`:

- `plan-structured-event-contract.md`
- `plan-cli-interface.md`
- `plan-packet-capture.md`
- `plan-port-filtering.md`
- `plan-tls-handshake-analysis.md`
- `plan-tls-decryption-keylog.md`
- `plan-realtime-stdout-output.md`
- `plan-json-output-mode.md`

## 3. Ordering Principles

- Build shared contracts first (`internal/model`).
- Build runnable skeleton early (CLI + app wiring).
- Deliver observable value quickly (capture + realtime stdout).
- Add filtering and TLS analysis after base packet flow is stable.
- Keep TLS decryption last because it has highest complexity/risk.
- Keep every milestone releasable and testable on its own.

## 4. Dependency Graph

```text
Structured Event Contract
  -> CLI Interface (runtime wiring)
  -> Realtime Stdout Output
  -> JSON Output Mode

Packet Capture
  -> (Parser foundation in pipeline wiring)
  -> Port Filtering
  -> TLS Handshake Analysis
       -> TLS Decryption (Key Log)

Realtime Stdout Output + JSON Output Mode
  <- consume events from all upstream stages
```

## 5. Milestone Plan

## Milestone 0: Foundation Contracts and Skeleton

Goal:

- Establish canonical data model and runnable CLI shell.

Primary plans:

- `plan-structured-event-contract.md`
- `plan-cli-interface.md`

Implementation tasks:

1. Create `internal/model` structs with `schema_version=v1`.
2. Create `cmd/gosniffer/main.go` with signal-aware context lifecycle.
3. Implement config parsing/validation (`--interface`, `--ports`, `--output`, `--tls-keylog`, `--snaplen`, `--promisc`).
4. Add `internal/app/run.go` skeleton with stage placeholders and channels.

Exit criteria:

- `gosniffer --help` works.
- Invalid config exits with clear error.
- App starts and exits cleanly with no active capture.

Deliverable:

- Compilable binary with scaffolding and canonical event model.

## Milestone 1: Minimum Usable Sniffer (Capture + Realtime Text Output)

Goal:

- Produce realtime packet metadata on stdout from a selected interface.

Primary plans:

- `plan-packet-capture.md`
- `plan-realtime-stdout-output.md`

Implementation tasks:

1. Implement capture module with context-driven shutdown and safe byte copying.
2. Add parser foundation in pipeline wiring to extract minimal required event fields:
   - timestamp/interface/src/dst/protocol/length/parse_status
3. Implement text formatter and single-goroutine stdout writer.
4. Wire capture -> parse -> text formatter -> stdout path.
5. Handle write errors and graceful flush on shutdown.

Exit criteria:

- Running with a valid interface emits continuous structured text events.
- Ctrl+C flushes and exits without goroutine leaks.
- Required event fields are always present for parsed packets.

Deliverable:

- Baseline GoSniffer capturing live traffic with realtime text output.

## Milestone 2: Traffic Scope Control (Port Filtering)

Goal:

- Reduce downstream load by dropping out-of-scope traffic.

Primary plan:

- `plan-port-filtering.md`

Implementation tasks:

1. Implement robust `--ports` parser with validation (1-65535, no duplicates).
2. Implement port matcher (`any` mode: src or dst).
3. Insert filter stage after transport header parsing.
4. Add in-memory counters for seen/matched/dropped packets.
5. Ensure filtered packets never reach TLS/output stages.

Exit criteria:

- Empty port list captures all packets.
- Specified ports filter accurately on src/dst.
- Malformed `--ports` fails at startup.

Deliverable:

- Controlled packet stream for targeted services.

## Milestone 3: TLS Visibility (Handshake Analysis)

Goal:

- Enrich events with TLS handshake metadata without decryption.

Primary plan:

- `plan-tls-handshake-analysis.md`

Implementation tasks:

1. Add TLS record detection from TCP payloads.
2. Parse ClientHello/ServerHello (best-effort v1).
3. Extract and emit SNI, version, handshake type, cipher suite when available.
4. Add bounded flow-state table with TTL cleanup.
5. Emit parse error/status fields on partial or failed TLS parsing.

Exit criteria:

- TLS handshakes produce TLS metadata fields.
- Non-TLS traffic remains unaffected.
- TLS parse failures do not crash pipeline.

Deliverable:

- Actionable TLS handshake insight in live output.

## Milestone 4: Machine Readable Output (JSON Mode)

Goal:

- Add NDJSON output for downstream automation and tooling.

Primary plan:

- `plan-json-output-mode.md`

Implementation tasks:

1. Implement JSON formatter over canonical event struct.
2. Wire `--output json` mode selection.
3. Ensure optional TLS/decryption fields use `omitempty`.
4. Keep text and JSON serialization sourced from the same event object.

Exit criteria:

- Every line in JSON mode is valid JSON.
- Required fields are always present.
- Field names match the documented contract.

Deliverable:

- Production-ready machine-readable stream format.

## Milestone 5: Optional TLS Decryption (Key Log)

Goal:

- Add non-blocking, optional TLS application data decryption.

Primary plan:

- `plan-tls-decryption-keylog.md`

Implementation tasks:

1. Implement NSS key log parser and in-memory secret store.
2. Persist handshake session identifiers needed for matching.
3. Add decryption attempt path gated by `--tls-keylog`.
4. Emit decryption status for all outcomes (`not_configured`, `no_secret`, `unsupported_cipher`, `success`, `failed`).
5. Add payload-size safety cap and never log secrets.

Exit criteria:

- No key log: decryption status is explicit and non-fatal.
- Matching secrets: supported sessions produce decrypted payload field.
- Unsupported/unmatched sessions still emit baseline TLS metadata.

Deliverable:

- Optional decrypted TLS visibility without regressing baseline pipeline.

## 6. Verification Checklist by Milestone

For each milestone, execute:

1. Build check: binary compiles successfully.
2. Smoke check: milestone feature path runs on a Linux interface.
3. Regression check: previously delivered milestones still function.
4. Shutdown check: SIGINT/SIGTERM exits cleanly.
5. Output check: event contract remains valid (required fields present).

## 7. Parallel Work Guidance

Safe parallelization:

- One engineer on `structured event contract`, one on `CLI skeleton` (Milestone 0).
- One engineer on `realtime writer`, one on `capture` once event model stabilizes (Milestone 1).
- JSON formatter can be developed in parallel with TLS analysis after event model is locked.

Do not parallelize:

- TLS decryption before TLS handshake analysis is merged.
- Port filter before transport parsing exists in pipeline.

## 8. Suggested Branch/PR Strategy

- One PR per milestone.
- Keep each PR limited to files related to that milestone.
- Require milestone exit criteria evidence in PR description.
- Merge only when regression checks pass for previous milestones.

## 9. Completion Definition

Roadmap is complete when Milestones 0-5 are merged and GoSniffer can:

- capture live packets
- filter by ports
- analyze TLS handshakes
- optionally decrypt TLS with key logs
- stream realtime text output
- stream JSON output
- run via a validated CLI interface on Linux
