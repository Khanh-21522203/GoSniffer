# GoSniffer TLS Decryption Support Matrix

## Purpose

This document defines the exact TLS decryption behavior currently implemented in GoSniffer. It is intentionally implementation-specific and should be updated whenever decryption support changes.

## Decryption Prerequisites

TLS decryption is attempted only when all conditions are true:

- `--tls-keylog` is provided with a readable key log file path.
- Traffic is detected as TLS over TCP.
- Packet contains a TLS application-data record.
- Flow state contains handshake metadata (client random and cipher suite).
- A matching traffic secret exists in the key log.

If `--tls-keylog` is not provided, TLS events include `status=not_configured` with `attempted=false`.

## Supported Key Log Format

GoSniffer reads NSS-style key log lines:

`<LABEL> <CLIENT_RANDOM_HEX> <SECRET_HEX>`

Currently used labels:

- `CLIENT_TRAFFIC_SECRET_0`
- `SERVER_TRAFFIC_SECRET_0`

## Decryption Capability Matrix

| TLS Version | Cipher Suite | Record Type | Direction | Key Log Label Used | Result |
|---|---|---|---|---|---|
| TLS 1.3 | `0x1301` (AES_128_GCM_SHA256) | Application Data | Client -> Server | `CLIENT_TRAFFIC_SECRET_0` | `success` (if secret matches) |
| TLS 1.3 | `0x1301` (AES_128_GCM_SHA256) | Application Data | Server -> Client | `SERVER_TRAFFIC_SECRET_0` | `success` (if secret matches) |
| TLS 1.3 | `0x1302`, `0x1303`, others | Application Data | Any | N/A | `unsupported_cipher` |
| Any detected TLS | Any | Non-application record | Any | N/A | `not_application_data` |
| Any detected TLS | Any | Application Data | Any | Missing | `no_secret` |
| Any detected TLS | Any | Application Data | Any | Present but decrypt fails | `failed` |

## Status Field Semantics

For TLS events, output uses `tls.decryption` fields:

- `attempted`: whether decryption path was entered for that event.
- `status`:
  - `not_configured`
  - `success`
  - `no_secret`
  - `unsupported_cipher`
  - `failed`
  - `not_application_data`
- `failure_reason`: implementation reason code/message for non-success outcomes.
- `payload_base64`: decrypted plaintext payload encoded in Base64 when `status=success`.

## Output Mapping

Text mode fields:

- `tls_dec_status`
- `tls_dec_reason`
- `tls_dec_payload_b64`

JSON mode fields:

- `tls.decryption.attempted`
- `tls.decryption.status`
- `tls.decryption.failure_reason`
- `tls.decryption.payload_base64`

## Current Limitations

- TLS decryption support is currently scoped to TLS 1.3 + `0x1301` only.
- Full TCP stream reassembly is not implemented; decryption is best-effort per captured record payload.
- Secret matching requires flow state with observed handshake metadata and direction resolution.
- TLS records that are truncated or malformed return `failed`.

## Validation Checklist

Use this checklist after any decryption code change:

1. Run with no `--tls-keylog` and confirm TLS events emit `status=not_configured` and `attempted=false`.
2. Run with a valid key log and matching TLS 1.3 `0x1301` traffic; confirm `status=success`.
3. Run with mismatched/missing key log secrets; confirm `status=no_secret`.
4. Run unsupported cipher suites; confirm `status=unsupported_cipher`.
5. Run malformed/truncated TLS records; confirm `status=failed`.
