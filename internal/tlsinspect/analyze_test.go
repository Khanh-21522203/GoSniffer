package tlsinspect

import (
	"encoding/binary"
	"strings"
	"testing"
	"time"

	"gosniffer/internal/model"
)

func TestAnalyzeClientAndServerHello(t *testing.T) {
	table := NewFlowTable(time.Minute, 32)

	clientPayload := buildClientHelloRecord("example.com")
	clientEvent := model.EnrichedPacketEvent{
		TransportProtocol: "tcp",
		SrcIP:             "10.0.0.2",
		SrcPort:           50000,
		DstIP:             "10.0.0.1",
		DstPort:           443,
		TransportPayload:  clientPayload,
	}
	clientOut := Analyze(clientEvent, table)
	if clientOut.TLS == nil {
		t.Fatalf("expected TLS metadata for client hello")
	}
	if clientOut.TLS.HandshakeType != "client_hello" {
		t.Fatalf("unexpected handshake type: %q", clientOut.TLS.HandshakeType)
	}
	if clientOut.TLS.SNI != "example.com" {
		t.Fatalf("unexpected sni: %q", clientOut.TLS.SNI)
	}

	serverPayload := buildServerHelloRecord(0x1301)
	serverEvent := model.EnrichedPacketEvent{
		TransportProtocol: "tcp",
		SrcIP:             "10.0.0.1",
		SrcPort:           443,
		DstIP:             "10.0.0.2",
		DstPort:           50000,
		TransportPayload:  serverPayload,
	}
	serverOut := Analyze(serverEvent, table)
	if serverOut.TLS == nil {
		t.Fatalf("expected TLS metadata for server hello")
	}
	if serverOut.TLS.HandshakeType != "server_hello" {
		t.Fatalf("unexpected handshake type: %q", serverOut.TLS.HandshakeType)
	}
	if serverOut.TLS.CipherSuite != "0x1301" {
		t.Fatalf("unexpected cipher suite: %q", serverOut.TLS.CipherSuite)
	}

	key := NewFlowKey("10.0.0.2", 50000, "10.0.0.1", 443)
	state, ok := table.Get(key)
	if !ok {
		t.Fatalf("expected flow state")
	}
	if !state.SeenClientHello || !state.SeenServerHello {
		t.Fatalf("expected both hellos in state: %+v", state)
	}
	if len(state.ClientRandomHex) != 64 || len(state.ServerRandomHex) != 64 {
		t.Fatalf("unexpected random sizes: client=%d server=%d", len(state.ClientRandomHex), len(state.ServerRandomHex))
	}
}

func TestAnalyzeNonTLSPayload(t *testing.T) {
	event := model.EnrichedPacketEvent{
		TransportProtocol: "tcp",
		TransportPayload:  []byte("plain-http-request"),
	}
	out := Analyze(event, NewFlowTable(time.Minute, 8))
	if out.TLS != nil {
		t.Fatalf("expected no TLS metadata for non-TLS payload")
	}
}

func TestAnalyzeTruncatedTLSRecord(t *testing.T) {
	event := model.EnrichedPacketEvent{
		TransportProtocol: "tcp",
		TransportPayload:  []byte{recordTypeHandshake, 0x03, 0x03, 0x00, 0x0A, 0x01},
	}
	out := Analyze(event, nil)
	if out.TLS == nil {
		t.Fatalf("expected tls object on truncated tls record")
	}
	if !strings.Contains(out.TLS.ParseError, "truncated") {
		t.Fatalf("expected parse error to mention truncation, got %q", out.TLS.ParseError)
	}
}

func buildClientHelloRecord(host string) []byte {
	random := make([]byte, 32)
	for i := range random {
		random[i] = byte(i)
	}

	hostBytes := []byte(host)
	sniEntry := make([]byte, 3+len(hostBytes))
	sniEntry[0] = 0
	binary.BigEndian.PutUint16(sniEntry[1:3], uint16(len(hostBytes)))
	copy(sniEntry[3:], hostBytes)

	sniList := make([]byte, 2+len(sniEntry))
	binary.BigEndian.PutUint16(sniList[0:2], uint16(len(sniEntry)))
	copy(sniList[2:], sniEntry)

	sniExt := make([]byte, 4+len(sniList))
	binary.BigEndian.PutUint16(sniExt[0:2], 0)
	binary.BigEndian.PutUint16(sniExt[2:4], uint16(len(sniList)))
	copy(sniExt[4:], sniList)

	body := make([]byte, 0, 128)
	body = append(body, 0x03, 0x03)             // legacy version
	body = append(body, random...)              // random
	body = append(body, 0x00)                   // session id len
	body = append(body, 0x00, 0x02, 0x13, 0x01) // cipher suites
	body = append(body, 0x01, 0x00)             // compression methods
	body = append(body, byte(len(sniExt)>>8), byte(len(sniExt)))
	body = append(body, sniExt...)

	hs := handshakeMessage(handshakeTypeClientHello, body)
	return tlsRecordBytes(recordTypeHandshake, 0x03, 0x03, hs)
}

func buildServerHelloRecord(cipherSuite uint16) []byte {
	random := make([]byte, 32)
	for i := range random {
		random[i] = byte(32 + i)
	}

	body := make([]byte, 0, 80)
	body = append(body, 0x03, 0x03) // legacy version
	body = append(body, random...)
	body = append(body, 0x00) // session id len
	body = append(body, byte(cipherSuite>>8), byte(cipherSuite))
	body = append(body, 0x00)       // compression method
	body = append(body, 0x00, 0x00) // extensions len

	hs := handshakeMessage(handshakeTypeServerHello, body)
	return tlsRecordBytes(recordTypeHandshake, 0x03, 0x03, hs)
}

func handshakeMessage(msgType byte, body []byte) []byte {
	out := make([]byte, 4+len(body))
	out[0] = msgType
	out[1] = byte(len(body) >> 16)
	out[2] = byte(len(body) >> 8)
	out[3] = byte(len(body))
	copy(out[4:], body)
	return out
}

func tlsRecordBytes(recordType, major, minor byte, body []byte) []byte {
	out := make([]byte, 5+len(body))
	out[0] = recordType
	out[1] = major
	out[2] = minor
	binary.BigEndian.PutUint16(out[3:5], uint16(len(body)))
	copy(out[5:], body)
	return out
}
