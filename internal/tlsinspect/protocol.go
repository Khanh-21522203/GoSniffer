package tlsinspect

import (
	"encoding/binary"
	"fmt"
)

const (
	recordTypeChangeCipherSpec = 20
	recordTypeAlert            = 21
	recordTypeHandshake        = 22
	recordTypeApplicationData  = 23

	handshakeTypeClientHello = 1
	handshakeTypeServerHello = 2
)

type tlsRecord struct {
	RecordType   byte
	VersionMajor byte
	VersionMinor byte
	Payload      []byte
}

func parseRecord(payload []byte) (tlsRecord, bool, error) {
	if len(payload) < 5 {
		return tlsRecord{}, false, nil
	}

	recordType := payload[0]
	if !isKnownRecordType(recordType) {
		return tlsRecord{}, false, nil
	}

	major := payload[1]
	minor := payload[2]
	if major != 0x03 || minor > 0x04 {
		return tlsRecord{}, false, nil
	}

	recordLen := int(binary.BigEndian.Uint16(payload[3:5]))
	if len(payload) < 5+recordLen {
		return tlsRecord{RecordType: recordType, VersionMajor: major, VersionMinor: minor}, true, fmt.Errorf("truncated tls record")
	}

	return tlsRecord{
		RecordType:   recordType,
		VersionMajor: major,
		VersionMinor: minor,
		Payload:      payload[5 : 5+recordLen],
	}, true, nil
}

func isKnownRecordType(t byte) bool {
	switch t {
	case recordTypeChangeCipherSpec, recordTypeAlert, recordTypeHandshake, recordTypeApplicationData:
		return true
	default:
		return false
	}
}

func versionString(major, minor byte) string {
	switch {
	case major == 0x03 && minor == 0x00:
		return "SSL3.0"
	case major == 0x03 && minor == 0x01:
		return "TLS1.0"
	case major == 0x03 && minor == 0x02:
		return "TLS1.1"
	case major == 0x03 && minor == 0x03:
		return "TLS1.2"
	case major == 0x03 && minor == 0x04:
		return "TLS1.3"
	default:
		return fmt.Sprintf("0x%02x%02x", major, minor)
	}
}

func handshakeTypeString(t byte) string {
	switch t {
	case handshakeTypeClientHello:
		return "client_hello"
	case handshakeTypeServerHello:
		return "server_hello"
	default:
		return fmt.Sprintf("handshake_%d", t)
	}
}
