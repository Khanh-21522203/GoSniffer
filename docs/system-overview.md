# GoSniffer System Overview

## What GoSniffer Is

GoSniffer is a lightweight Linux CLI tool written in Go for live packet inspection on a selected network interface. It captures packets, extracts structured metadata, inspects TLS handshake traffic, and can optionally decrypt TLS application records when session key material is available.

## Problem It Solves

GoSniffer provides host-local traffic visibility for engineers who need protocol-level insight without deploying a full packet analysis stack. It is designed for focused, low-overhead observation of service traffic and immediate feedback through structured stdout output.

## Main Capabilities

- Capture packets in real time from one Linux interface.
- Filter traffic by configured source/destination ports before deeper processing.
- Parse packet metadata from supported network and transport headers.
- Analyze TLS handshake messages and expose handshake metadata.
- Optionally decrypt TLS application data using a TLS key log file.
- Emit structured output continuously in text or JSON format.

## Supported Analysis Scope

- Platform scope: Linux hosts only.
- Header scope: Ethernet (where applicable), IPv4/IPv6, TCP/UDP metadata extraction.
- Deep inspection scope: TLS over TCP flows, with handshake parsing and optional record decryption.
- Output scope: one structured event per processed packet/record unit.

## High-Level Workflow

1. The CLI loads runtime options (interface, ports, output mode, optional key log file).
2. The capture engine reads packet frames from the selected interface.
3. The parser normalizes packet headers into a common event model.
4. The port filter drops packets outside configured port criteria.
5. The TLS inspector enriches matching records with handshake metadata.
6. If key material is configured and matched, TLS records are decrypted.
7. The formatter serializes events and writes them to stdout in real time.
