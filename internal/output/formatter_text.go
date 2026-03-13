package output

import (
	"fmt"
	"strings"

	"gosniffer/internal/model"
)

type TextFormatter struct{}

func NewTextFormatter() *TextFormatter {
	return &TextFormatter{}
}

func (f *TextFormatter) Format(e model.EnrichedPacketEvent) ([]byte, error) {
	line := fmt.Sprintf(
		"schema=%s ts=%s iface=%s src=%s:%d dst=%s:%d proto=%s len=%d parse=%s",
		e.SchemaVersion,
		e.Timestamp,
		e.Interface,
		e.SrcIP,
		e.SrcPort,
		e.DstIP,
		e.DstPort,
		e.TransportProtocol,
		e.PacketLength,
		e.ParseStatus,
	)

	if e.TLS != nil {
		parts := []string{line}
		if e.TLS.HandshakeType != "" {
			parts = append(parts, fmt.Sprintf("tls_type=%s", e.TLS.HandshakeType))
		}
		if e.TLS.Version != "" {
			parts = append(parts, fmt.Sprintf("tls_ver=%s", e.TLS.Version))
		}
		if e.TLS.SNI != "" {
			parts = append(parts, fmt.Sprintf("tls_sni=%s", e.TLS.SNI))
		}
		if e.TLS.CipherSuite != "" {
			parts = append(parts, fmt.Sprintf("tls_cipher=%s", e.TLS.CipherSuite))
		}
		if e.TLS.ParseError != "" {
			parts = append(parts, fmt.Sprintf("tls_parse_error=%q", e.TLS.ParseError))
		}
		if e.TLS.Decryption != nil {
			parts = append(parts, fmt.Sprintf("tls_dec_status=%s", e.TLS.Decryption.Status))
			if e.TLS.Decryption.FailureReason != "" {
				parts = append(parts, fmt.Sprintf("tls_dec_reason=%q", e.TLS.Decryption.FailureReason))
			}
			if e.TLS.Decryption.PayloadBase64 != "" {
				parts = append(parts, fmt.Sprintf("tls_dec_payload_b64=%s", e.TLS.Decryption.PayloadBase64))
			}
		}
		line = strings.Join(parts, " ")
	}
	return []byte(line), nil
}
