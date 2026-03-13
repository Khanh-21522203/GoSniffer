package tlsinspect

import (
	"encoding/hex"
	"fmt"
	"time"

	"gosniffer/internal/model"
)

// Analyze inspects TCP payload for TLS handshake metadata and enriches the event.
func Analyze(event model.EnrichedPacketEvent, table *FlowTable) model.EnrichedPacketEvent {
	if event.TransportProtocol != "tcp" {
		return event
	}

	rec, isTLS, err := parseRecord(event.TransportPayload)
	if !isTLS {
		return event
	}

	tlsEvent := &model.TLSEvent{
		Version: versionString(rec.VersionMajor, rec.VersionMinor),
	}

	if err != nil {
		tlsEvent.ParseError = err.Error()
		event.TLS = tlsEvent
		return event
	}

	if rec.RecordType != recordTypeHandshake {
		event.TLS = tlsEvent
		return event
	}

	hs, err := parseHandshakeMessages(rec.Payload)
	if err != nil {
		tlsEvent.ParseError = err.Error()
		event.TLS = tlsEvent
		return event
	}

	tlsEvent.HandshakeType = hs.HandshakeType
	if hs.Version != "" {
		tlsEvent.Version = hs.Version
	}
	tlsEvent.SNI = hs.SNI
	tlsEvent.CipherSuite = hs.CipherSuite

	now := time.Now().UTC()
	if table != nil {
		if hs.ClientRandomHex != "" {
			table.UpdateClientHello(event.SrcIP, event.SrcPort, event.DstIP, event.DstPort, hs.ClientRandomHex, now)
		}
		if hs.ServerRandomHex != "" {
			table.UpdateServerHello(event.SrcIP, event.SrcPort, event.DstIP, event.DstPort, hs.ServerRandomHex, hs.CipherSuite, now)
		}
	}

	event.TLS = tlsEvent
	return event
}

type handshakeFields struct {
	HandshakeType   string
	Version         string
	SNI             string
	CipherSuite     string
	ClientRandomHex string
	ServerRandomHex string
}

func parseHandshakeMessages(payload []byte) (handshakeFields, error) {
	var out handshakeFields
	offset := 0
	for offset < len(payload) {
		if len(payload[offset:]) < 4 {
			return out, fmt.Errorf("truncated handshake header")
		}
		hType := payload[offset]
		hLen := int(payload[offset+1])<<16 | int(payload[offset+2])<<8 | int(payload[offset+3])
		offset += 4
		if len(payload[offset:]) < hLen {
			return out, fmt.Errorf("truncated handshake body")
		}
		body := payload[offset : offset+hLen]
		offset += hLen

		switch hType {
		case handshakeTypeClientHello:
			c, err := parseClientHello(body)
			if err != nil {
				return out, err
			}
			out.HandshakeType = "client_hello"
			if c.Version != "" {
				out.Version = c.Version
			}
			out.SNI = c.SNI
			out.ClientRandomHex = hex.EncodeToString(c.ClientRandom)
		case handshakeTypeServerHello:
			s, err := parseServerHello(body)
			if err != nil {
				return out, err
			}
			out.HandshakeType = "server_hello"
			if s.Version != "" {
				out.Version = s.Version
			}
			out.CipherSuite = fmt.Sprintf("0x%04x", s.CipherSuite)
			out.ServerRandomHex = hex.EncodeToString(s.ServerRandom)
		default:
			if out.HandshakeType == "" {
				out.HandshakeType = handshakeTypeString(hType)
			}
		}
	}

	return out, nil
}
