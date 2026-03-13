# Feature: Optional TLS Decryption Using Key Log Files

## 1. Purpose

This plan defines optional TLS decryption for GoSniffer when a TLS key log file is provided. Decryption enriches TLS events but must never block baseline packet and handshake reporting.

## 2. Responsibilities

- Load and parse TLS key log entries.
- Match captured TLS sessions to available secrets.
- Attempt record decryption for supported TLS versions/cipher suites.
- Emit decryption status fields for success/failure.

## 3. Non-Responsibilities

- Does not require decryption for normal pipeline operation.
- Does not guarantee decryption for all TLS versions/ciphers in v1.
- Does not modify original raw packet bytes.

## 4. Architecture Design

Recommended package layout:

- `internal/tlsdecrypt/keylog_loader.go`
- `internal/tlsdecrypt/session_matcher.go`
- `internal/tlsdecrypt/decryptor.go`
- `internal/model/tls_decrypt_fields.go`

Design principle:

- Decryption stage is optional and feature-flagged by CLI `--tls-keylog`.

## 5. Core Data Structures (Go)

```go
package tlsdecrypt

type KeyLogEntry struct {
    Label string // CLIENT_RANDOM, CLIENT_HANDSHAKE_TRAFFIC_SECRET, ...
    ClientRandomHex string
    SecretHex string
}

type SecretStore struct {
    ByClientRandom map[string][]KeyLogEntry
}
```

```go
package model

type TLSDecryptionFields struct {
    Attempted        bool
    Status           string // not_configured, no_secret, unsupported_cipher, success, failed
    FailureReason    string
    DecryptedPayload []byte
}
```

## 6. Public Interfaces

```go
package tlsdecrypt

func LoadKeyLog(path string) (*SecretStore, error)
func TryDecrypt(event model.EnrichedPacketEvent, store *SecretStore) model.TLSDecryptionFields
```

## 7. Internal Algorithm

### Key log parsing

```text
for each non-empty, non-comment line:
  split by spaces into label, client_random, secret
  validate hex encoding
  add entry into store.ByClientRandom[client_random]
```

### Session matching and decryption

```text
TryDecrypt(event):
  if keylog not configured:
    return status=not_configured

  if event has no client_random:
    return status=no_secret

  secrets := store[event.client_random]
  if none:
    return status=no_secret

  if cipher suite unsupported in v1:
    return status=unsupported_cipher

  derive record keys/nonce from matched secret
  decrypt TLS application record
  if success: status=success + payload
  else: status=failed + reason
```

## 8. Implementation Scope (v1)

Keep v1 intentionally narrow so a junior can finish reliably:

- Support key log parsing for standard NSS key log format.
- Support metadata-only matching first.
- Support record decryption for a limited tested matrix (document exact suites in code comments).
- Emit status for all non-success cases; do not silently skip.

## 9. Step-by-Step Implementation Plan

1. Implement key log file loader with strict validation and clear errors.
2. Add hot-load-on-start behavior (reload-on-change can be a future feature).
3. Extend TLS inspector to persist `client_random` in flow state.
4. Implement secret matcher by `client_random`.
5. Implement decryption status pipeline path with stubbed decryptor returning `unsupported_cipher`.
6. Implement first supported decryptor path and unit-level vectors.
7. Add size limits for stored secrets and decrypted payload fields.
8. Wire output formatter to include decryption status fields.

## 10. Acceptance Criteria

- Without `--tls-keylog`, events show `status=not_configured` for decryption.
- With key log configured but no match, status is `no_secret`.
- With matched supported session, decrypted payload field is populated.
- Decryption failures do not crash or block event emission.

## 11. Risks and Mitigations

- Cryptographic implementation complexity:
  - Mitigation: start with narrow supported matrix and explicit status reporting.
- Sensitive key material handling:
  - Mitigation: never print secrets in logs/output.
- Mismatch between captured packets and secrets:
  - Mitigation: preserve explanatory failure reason for debugging.

## 12. Dependencies and Order

- Requires TLS handshake analysis (client_random extraction).
- Can be implemented after core pipeline and output are stable.
