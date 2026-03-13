package output

import (
	"bytes"
	"strings"
	"testing"

	"gosniffer/internal/model"
)

func TestTextFormatterAndWriter(t *testing.T) {
	buf := &bytes.Buffer{}
	w, err := NewWriter(buf, WriterConfig{FlushEveryEvent: true}, NewTextFormatter())
	if err != nil {
		t.Fatalf("new writer: %v", err)
	}

	event := model.EnrichedPacketEvent{
		SchemaVersion:     model.SchemaVersionV1,
		Timestamp:         "2026-03-13T10:00:00Z",
		Interface:         "eth0",
		SrcIP:             "10.0.0.1",
		SrcPort:           443,
		DstIP:             "10.0.0.2",
		DstPort:           53000,
		TransportProtocol: "tcp",
		PacketLength:      128,
		ParseStatus:       "ok",
	}

	if err := w.WriteEvent(event); err != nil {
		t.Fatalf("write event: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("close writer: %v", err)
	}

	out := buf.String()
	if !strings.Contains(out, "schema=v1") {
		t.Fatalf("missing schema: %q", out)
	}
	if !strings.Contains(out, "iface=eth0") {
		t.Fatalf("missing interface: %q", out)
	}
	if !strings.HasSuffix(out, "\n") {
		t.Fatalf("missing newline terminator: %q", out)
	}
}

func TestTextFormatterIncludesTLSFields(t *testing.T) {
	formatter := NewTextFormatter()
	event := model.EnrichedPacketEvent{
		SchemaVersion:     model.SchemaVersionV1,
		Timestamp:         "2026-03-13T10:00:00Z",
		Interface:         "eth0",
		SrcIP:             "10.0.0.1",
		SrcPort:           443,
		DstIP:             "10.0.0.2",
		DstPort:           53000,
		TransportProtocol: "tcp",
		PacketLength:      256,
		ParseStatus:       "ok",
		TLS: &model.TLSEvent{
			HandshakeType: "client_hello",
			Version:       "TLS1.2",
			SNI:           "example.com",
		},
	}

	line, err := formatter.Format(event)
	if err != nil {
		t.Fatalf("format: %v", err)
	}
	out := string(line)
	if !strings.Contains(out, "tls_type=client_hello") {
		t.Fatalf("missing tls_type field: %q", out)
	}
	if !strings.Contains(out, "tls_ver=TLS1.2") {
		t.Fatalf("missing tls_ver field: %q", out)
	}
	if !strings.Contains(out, "tls_sni=example.com") {
		t.Fatalf("missing tls_sni field: %q", out)
	}
}

func TestTextFormatterIncludesTLSDecryptionFields(t *testing.T) {
	formatter := NewTextFormatter()
	event := model.EnrichedPacketEvent{
		SchemaVersion:     model.SchemaVersionV1,
		Timestamp:         "2026-03-13T10:00:00Z",
		Interface:         "eth0",
		SrcIP:             "10.0.0.1",
		SrcPort:           443,
		DstIP:             "10.0.0.2",
		DstPort:           53000,
		TransportProtocol: "tcp",
		PacketLength:      256,
		ParseStatus:       "ok",
		TLS: &model.TLSEvent{
			HandshakeType: "application_data",
			Version:       "TLS1.3",
			Decryption: &model.TLSDecryption{
				Attempted:     true,
				Status:        "success",
				PayloadBase64: "aGVsbG8=",
			},
		},
	}

	line, err := formatter.Format(event)
	if err != nil {
		t.Fatalf("format: %v", err)
	}
	out := string(line)
	if !strings.Contains(out, "tls_dec_status=success") {
		t.Fatalf("missing tls_dec_status field: %q", out)
	}
	if !strings.Contains(out, "tls_dec_payload_b64=aGVsbG8=") {
		t.Fatalf("missing tls_dec_payload_b64 field: %q", out)
	}
}
