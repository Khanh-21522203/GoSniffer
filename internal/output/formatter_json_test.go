package output

import (
	"encoding/json"
	"testing"

	"gosniffer/internal/model"
)

func TestJSONFormatterProducesValidJSONWithRequiredFields(t *testing.T) {
	f := NewJSONFormatter()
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

	line, err := f.Format(event)
	if err != nil {
		t.Fatalf("format: %v", err)
	}

	var obj map[string]any
	if err := json.Unmarshal(line, &obj); err != nil {
		t.Fatalf("json unmarshal: %v", err)
	}

	required := []string{
		"schema_version", "timestamp", "interface", "src_ip", "src_port",
		"dst_ip", "dst_port", "transport_protocol", "packet_length", "parse_status",
	}
	for _, key := range required {
		if _, ok := obj[key]; !ok {
			t.Fatalf("missing required key: %s", key)
		}
	}
}

func TestJSONFormatterOmitsTLSWhenNotPresent(t *testing.T) {
	f := NewJSONFormatter()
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

	line, err := f.Format(event)
	if err != nil {
		t.Fatalf("format: %v", err)
	}

	var obj map[string]any
	if err := json.Unmarshal(line, &obj); err != nil {
		t.Fatalf("json unmarshal: %v", err)
	}

	if _, ok := obj["tls"]; ok {
		t.Fatalf("expected tls to be omitted when nil")
	}
}

func TestJSONFormatterIncludesTLSWhenPresent(t *testing.T) {
	f := NewJSONFormatter()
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
		TLS: &model.TLSEvent{
			HandshakeType: "client_hello",
			Version:       "TLS1.2",
			SNI:           "example.com",
		},
	}

	line, err := f.Format(event)
	if err != nil {
		t.Fatalf("format: %v", err)
	}

	var obj map[string]any
	if err := json.Unmarshal(line, &obj); err != nil {
		t.Fatalf("json unmarshal: %v", err)
	}

	tlsObj, ok := obj["tls"].(map[string]any)
	if !ok {
		t.Fatalf("expected tls object in json")
	}
	if tlsObj["handshake_type"] != "client_hello" {
		t.Fatalf("unexpected tls handshake type: %v", tlsObj["handshake_type"])
	}
}
