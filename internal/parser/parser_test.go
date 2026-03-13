package parser

import (
	"encoding/binary"
	"testing"
	"time"

	"gosniffer/internal/model"
)

func TestParseIPv4TCP(t *testing.T) {
	frame := make([]byte, 14+20+20)

	// Ethernet header
	binary.BigEndian.PutUint16(frame[12:14], 0x0800)

	// IPv4 header
	ip := frame[14:]
	ip[0] = 0x45
	ip[8] = 64
	ip[9] = 6 // TCP
	copy(ip[12:16], []byte{1, 2, 3, 4})
	copy(ip[16:20], []byte{5, 6, 7, 8})

	// TCP header (src 443, dst 52000)
	tcp := frame[14+20:]
	binary.BigEndian.PutUint16(tcp[0:2], 443)
	binary.BigEndian.PutUint16(tcp[2:4], 52000)
	tcp[12] = 0x50 // data offset = 5 words = 20 bytes

	raw := model.RawPacketEvent{
		Timestamp:     time.Unix(1700000000, 123).UTC(),
		Interface:     "eth0",
		Data:          frame,
		CaptureLength: len(frame),
	}

	got := Parse(raw)

	if got.ParseStatus != "ok" {
		t.Fatalf("unexpected parse status: %s", got.ParseStatus)
	}
	if got.TransportProtocol != "tcp" {
		t.Fatalf("unexpected protocol: %s", got.TransportProtocol)
	}
	if got.SrcIP != "1.2.3.4" || got.DstIP != "5.6.7.8" {
		t.Fatalf("unexpected ips: src=%s dst=%s", got.SrcIP, got.DstIP)
	}
	if got.SrcPort != 443 || got.DstPort != 52000 {
		t.Fatalf("unexpected ports: src=%d dst=%d", got.SrcPort, got.DstPort)
	}
	if got.SchemaVersion != model.SchemaVersionV1 {
		t.Fatalf("unexpected schema version: %s", got.SchemaVersion)
	}
	if len(got.TransportPayload) != 0 {
		t.Fatalf("expected empty transport payload, got %d bytes", len(got.TransportPayload))
	}
}

func TestParseTruncatedL2(t *testing.T) {
	raw := model.RawPacketEvent{
		Timestamp:     time.Now().UTC(),
		Interface:     "eth0",
		Data:          []byte{1, 2, 3},
		CaptureLength: 3,
	}

	got := Parse(raw)
	if got.ParseStatus != "truncated_l2" {
		t.Fatalf("expected truncated_l2, got %s", got.ParseStatus)
	}
}
