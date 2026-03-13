package model

import "time"

const SchemaVersionV1 = "v1"

// RawPacketEvent is emitted by the capture stage before protocol parsing.
type RawPacketEvent struct {
	Timestamp      time.Time
	Interface      string
	Data           []byte
	CaptureLength  int
	OriginalLength int
	LinkType       string
	CaptureError   string
}

// EnrichedPacketEvent is the canonical event contract used by output formatters.
type EnrichedPacketEvent struct {
	SchemaVersion     string    `json:"schema_version"`
	Timestamp         string    `json:"timestamp"`
	Interface         string    `json:"interface"`
	SrcIP             string    `json:"src_ip"`
	SrcPort           uint16    `json:"src_port"`
	DstIP             string    `json:"dst_ip"`
	DstPort           uint16    `json:"dst_port"`
	TransportProtocol string    `json:"transport_protocol"`
	PacketLength      int       `json:"packet_length"`
	ParseStatus       string    `json:"parse_status"`
	TLS               *TLSEvent `json:"tls,omitempty"`

	// TransportPayload is an internal field used by protocol analyzers.
	TransportPayload []byte `json:"-"`
}

// TLSEvent is reserved for later milestones.
type TLSEvent struct {
	HandshakeType string         `json:"handshake_type,omitempty"`
	Version       string         `json:"version,omitempty"`
	SNI           string         `json:"sni,omitempty"`
	CipherSuite   string         `json:"cipher_suite,omitempty"`
	ParseError    string         `json:"parse_error,omitempty"`
	Decryption    *TLSDecryption `json:"decryption,omitempty"`
}

// TLSDecryption is reserved for later milestones.
type TLSDecryption struct {
	Attempted     bool   `json:"attempted"`
	Status        string `json:"status"`
	FailureReason string `json:"failure_reason,omitempty"`
	PayloadBase64 string `json:"payload_base64,omitempty"`
}
