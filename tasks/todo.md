# Task Plan

## Current Task: Refine Architecture Docs

- [x] Align naming to `GoSniffer` across all docs.
- [x] Increase protocol/TLS scope precision and remove ambiguous wording.
- [x] Add explicit output event contract (core + optional fields).
- [x] Separate fundamental constraints from implementation limits in limitations doc.
- [x] Run consistency review across all five docs.

## Current Task: Per-Feature Implementation Plans

- [x] Create `plans/` directory.
- [x] Capture style conventions from `/home/khanh.dao/Projects/SideProjects/GoBlob/plans`.
- [x] Create one implementation plan file per feature in `docs/features.md`.
- [x] Ensure each plan is detailed enough for a junior engineer to implement independently.
- [x] Run consistency pass across all plan files (naming, interfaces, event fields).
- [x] Add completion notes in Review section.

## Current Task: Implementation Roadmap

- [x] Create `plans/plan-implementation-roadmap.md`.
- [x] Sequence all feature plans into milestone order with explicit dependencies.
- [x] Define per-milestone deliverables and exit criteria.
- [x] Validate roadmap references existing plan files.
- [x] Update Review notes.

## Current Task: M1 Implementation (Capture + Realtime Text Output)

- [x] Scaffold Go module and package layout for runtime pipeline.
- [x] Implement Linux packet capture stage with context-aware shutdown.
- [x] Implement minimal packet parser for required event fields.
- [x] Implement realtime stdout text formatter/writer with flush-on-event.
- [x] Wire `capture -> parse -> output` in app runtime and CLI entrypoint.
- [x] Add unit tests for parser and formatter.
- [x] Run build/tests and record results.

## Current Task: M2 Implementation (Port Filtering)

- [x] Add `internal/filter` port matcher stage.
- [x] Apply filtering after parser in runtime pipeline.
- [x] Enforce strict `--ports` validation behavior.
- [x] Add unit tests for filter matching and config parsing.
- [x] Run build/tests and record M2 verification output.

## Current Task: M3 Implementation (TLS Handshake Analysis)

- [x] Add `internal/tlsinspect` package for TLS detection and handshake parsing.
- [x] Extend parser output to provide transport payload for TLS analysis.
- [x] Add bounded flow-state table with TTL cleanup.
- [x] Wire TLS analysis stage after filtering and before output.
- [x] Update text output formatting to include TLS metadata fields.
- [x] Add focused unit tests for TLS parsing and flow tracking.
- [x] Run build/tests and record M3 verification output.

## Current Task: M4 Implementation (JSON Output Mode)

- [x] Add JSON formatter implementation.
- [x] Enable `--output json` in config validation.
- [x] Route output formatter by CLI mode in runtime app.
- [x] Add JSON output tests (valid line, required fields, optional TLS fields).
- [x] Run build/tests and record M4 verification output.

## Current Task: M5 Implementation (TLS Decryption with Key Log)

- [x] Add `internal/tlsdecrypt` package with key log parser and secret store.
- [x] Extend TLS flow-state to persist handshake fields needed by decryption.
- [x] Implement decryption stage with explicit status reporting.
- [x] Wire optional decryption stage in runtime behind `--tls-keylog`.
- [x] Update output formatting for decryption status fields.
- [x] Add tests for keylog parsing and decryption success/failure cases.
- [x] Run build/tests and record M5 verification output.

## Current Task: Decryption Support Matrix Documentation

- [x] Add `docs/decryption-matrix.md` with current decryption support matrix.
- [x] Document required key log labels and status mapping.
- [x] Record current implementation limitations clearly.
- [x] Update Review notes.

## Current Task: Replay Mode (`--pcap`)

- [x] Add `--pcap` CLI flag and validation.
- [x] Implement file-backed PCAP capture mode in `internal/capture`.
- [x] Keep live capture mode intact and auto-select mode by config.
- [x] Add tests for config and PCAP replay behavior.
- [x] Run build/tests and record verification output.

## Current Task: M6 Hardening + Release Scaffold

- [x] Enforce and verify `--interface` + `--pcap` mutual exclusion in config/tests.
- [x] Add periodic runtime stats summary with configurable `--stats-interval`.
- [x] Add deterministic end-to-end replay fixture tests for decryption statuses.
- [x] Add release scaffolding (`Makefile`, version metadata, CI workflow).
- [x] Run gofmt + full test/build verification and record output.

## Current Task: Docs/Plans Alignment Corrections

- [x] Align TLS decryption no-keylog behavior to explicit `status=not_configured`.
- [x] Correct docs pipeline order to `capture -> parse -> filter -> TLS -> output`.
- [x] Handle `--help` as clean exit (code 0) without error banner.
- [x] Re-run gofmt + full test/build verification.

## Current Task: README User Guide

- [x] Create root `README.md` for end-user usage.
- [x] Document prerequisites and Linux privilege requirements.
- [x] Document build/install and command examples (live capture + pcap replay + JSON + TLS key log).
- [x] Document output modes, decryption status semantics, and exit codes.
- [x] Validate examples against current CLI behavior.

## Review

- Status: Completed
- Notes:
  - All five docs now use `GoSniffer` consistently.
  - Protocol and TLS scope is explicitly defined across overview, architecture, features, and pipeline.
  - Output event contract is documented in architecture and referenced in features/pipeline.
  - Limitations are split into fundamental constraints and implementation-scope limits.
  - Generated 8 feature implementation plans in `plans/`, one for each feature section in `docs/features.md`.
  - All plans use a consistent GoBlob-style structure (purpose, responsibilities, architecture, interfaces, algorithm, implementation steps, acceptance criteria).
  - Naming and schema references are aligned to `GoSniffer`.
  - Added `plans/plan-implementation-roadmap.md` with milestones 0-5, dependency graph, verification checklist, and completion definition.
  - Implemented M1 code pipeline: Linux capture -> parser -> realtime text stdout.
  - Added canonical event model, CLI config parsing, and runtime wiring.
  - Added parser/output unit tests.
  - Verification succeeded with sandbox-safe cache settings:
    - `GOCACHE=/tmp/gocache GOMODCACHE=/tmp/gomodcache go test ./...`
    - `GOCACHE=/tmp/gocache GOMODCACHE=/tmp/gomodcache go build ./...`
  - Implemented M2 port filtering stage with `any/src/dst` mode support and runtime counters.
  - Pipeline now applies filtering after parse and before output.
  - `--ports` parsing is now strict (rejects duplicates and empty entries).
  - Added config and filter unit tests.
  - M2 verification succeeded:
    - `GOCACHE=/tmp/gocache GOMODCACHE=/tmp/gomodcache go test ./...`
    - `GOCACHE=/tmp/gocache GOMODCACHE=/tmp/gomodcache go build ./...`
  - Implemented M3 TLS handshake analysis with:
    - TLS record detection for TCP application payload.
    - ClientHello/ServerHello best-effort parsing (version, SNI, cipher suite).
    - Flow-state tracking (bounded map + TTL cleanup).
    - Pipeline integration after port filtering.
  - Parser now extracts transport application payload for downstream protocol analyzers.
  - Text formatter now emits TLS fields when available.
  - Added TLS analyzer tests plus formatter coverage for TLS output.
  - M3 verification succeeded:
    - `GOCACHE=/tmp/gocache GOMODCACHE=/tmp/gomodcache go test ./...`
    - `GOCACHE=/tmp/gocache GOMODCACHE=/tmp/gomodcache go build ./...`
  - Implemented M4 JSON output mode:
    - Added NDJSON formatter via `encoding/json`.
    - Enabled `--output json` config validation path.
    - Added runtime formatter selection (`text`/`json`) in app pipeline.
  - Added tests for JSON formatting, schema field presence, and optional TLS `omitempty`.
  - M4 verification succeeded:
    - `GOCACHE=/tmp/gocache GOMODCACHE=/tmp/gomodcache go test ./...`
    - `GOCACHE=/tmp/gocache GOMODCACHE=/tmp/gomodcache go build ./...`
  - Implemented M5 optional TLS decryption:
    - Key log file loader for NSS-style entries.
    - Flow-state enrichment with cipher suite and endpoint direction.
    - TLS1.3 AES-128-GCM decryption path using traffic secrets from key log.
    - Explicit decryption status reporting (`success`, `no_secret`, `unsupported_cipher`, `failed`, `not_application_data`).
  - Pipeline now runs optional decryption stage when `--tls-keylog` is provided.
  - Text output now includes decryption status/reason/payload fields when present.
  - Added tests for key log parsing and decryptor success/failure scenarios.
  - M5 verification succeeded:
    - `GOCACHE=/tmp/gocache GOMODCACHE=/tmp/gomodcache go test ./...`
    - `GOCACHE=/tmp/gocache GOMODCACHE=/tmp/gomodcache go build ./...`
  - Added `docs/decryption-matrix.md` with:
    - Current supported TLS decryption combinations.
    - Required key log labels and prerequisites.
    - Status mapping and output field mapping.
    - Current implementation limits and validation checklist.
  - Implemented deterministic replay mode via `--pcap <file>`.
  - Capture factory now auto-selects:
    - replay capturer when `--pcap` is set
    - live capture otherwise (Linux only).
  - Added pcap parser support for little/big-endian headers and micro/nano timestamp variants.
  - Added config validation for `--pcap` path and tests for replay behavior.
  - Replay mode verification succeeded:
    - `GOCACHE=/tmp/gocache GOMODCACHE=/tmp/gomodcache go test ./...`
    - `GOCACHE=/tmp/gocache GOMODCACHE=/tmp/gomodcache go build ./...`
  - Completed M6 hardening and release scaffold:
    - Config now enforces `--interface` and `--pcap` as mutually exclusive inputs.
    - Added periodic runtime stats reporter with final snapshot output (`--stats-interval`, `0` disables).
    - Added deterministic replay e2e tests covering decryption statuses:
      - `success`
      - `no_secret`
      - `unsupported_cipher`
    - Added release scaffolding:
      - `Makefile` (`build`, `test`, `fmt`, `ci`, `release`, `clean`)
      - linker-injected version metadata in `cmd/gosniffer/main.go`
      - `--version` and `version` command support
      - GitHub Actions workflow at `.github/workflows/ci.yml`
  - M6 verification succeeded:
    - `gofmt -w ...`
    - `GOCACHE=/tmp/gocache GOMODCACHE=/tmp/gomodcache go test ./...`
    - `GOCACHE=/tmp/gocache GOMODCACHE=/tmp/gomodcache go build ./...`
    - `GOCACHE=/tmp/gocache GOMODCACHE=/tmp/gomodcache make build VERSION=dev`
    - `./bin/gosniffer --version`
  - Alignment correction pass completed:
    - TLS events now emit `tls.decryption.status=not_configured` (attempted=false) when `--tls-keylog` is not set.
    - Added replay e2e test for `not_configured` behavior.
    - Corrected docs pipeline order to match implementation and plans (`capture -> parse -> filter -> ...`).
    - `--help` now exits with code 0 and does not print an error line.
  - Alignment verification succeeded:
    - `GOCACHE=/tmp/gocache GOMODCACHE=/tmp/gomodcache go test ./...`
    - `GOCACHE=/tmp/gocache GOMODCACHE=/tmp/gomodcache go build ./...`
    - `GOCACHE=/tmp/gocache GOMODCACHE=/tmp/gomodcache make build VERSION=dev`
    - `./bin/gosniffer --help` (exit code 0)
  - Added root `README.md` usage guide with:
    - prerequisites and capture privilege notes
    - build and quick-start commands
    - full CLI flag reference and constraints
    - text/JSON output examples and core fields
    - TLS decryption status semantics
    - stats stream behavior and exit codes
  - README command verification succeeded:
    - `./bin/gosniffer --help` (exit code 0)
    - `./bin/gosniffer --version` (exit code 0)
    - `./bin/gosniffer --interface eth0 --pcap /tmp/any.pcap` (mutual exclusivity error, exit code 2)
