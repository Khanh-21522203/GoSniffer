# GoSniffer Limitations

## Fundamental Constraints

### TLS Decryption Requires Key Material

TLS application payloads cannot be decrypted without compatible session secrets. Without matching key material, GoSniffer can still provide packet metadata and handshake-level TLS metadata, but not decrypted application content.

### Host-Local Observation Scope

GoSniffer only observes traffic visible on the selected local interface. It does not natively correlate or reconstruct traffic across multiple hosts.

### Linux Privilege Requirements

Packet capture requires sufficient Linux privileges (for example, root or required network capabilities). Without these privileges, capture cannot start.

## Implementation-Scope Limits

### Packet Loss Under High Traffic

Under sustained high packet rates, packets may be dropped due to capture buffer pressure or CPU scheduling limits. Dropped packets reduce analysis completeness.

### Supported Protocol Coverage

Deep inspection is focused on TLS over TCP. Non-TLS protocols and unsupported protocol variants are reported primarily through available packet metadata.

### Partial TLS Visibility

Even with a key log file, decryption can fail when:

- the capture starts after critical handshake messages
- session secrets do not match observed flows
- record/cipher handling is outside current implementation support

### Best-Effort Metadata Extraction

Some fields may be absent for truncated frames, malformed packets, or unsupported encapsulation formats. In those cases, GoSniffer emits parse/decode status indicating partial visibility.
