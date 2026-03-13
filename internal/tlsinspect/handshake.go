package tlsinspect

import (
	"encoding/binary"
	"fmt"
)

type clientHello struct {
	Version      string
	ClientRandom []byte
	SNI          string
}

type serverHello struct {
	Version      string
	ServerRandom []byte
	CipherSuite  uint16
}

func parseClientHello(body []byte) (clientHello, error) {
	if len(body) < 2+32+1 {
		return clientHello{}, fmt.Errorf("truncated client hello")
	}

	offset := 0
	legacyVersion := body[offset : offset+2]
	offset += 2

	random := append([]byte(nil), body[offset:offset+32]...)
	offset += 32

	sessionIDLen := int(body[offset])
	offset++
	if len(body) < offset+sessionIDLen {
		return clientHello{}, fmt.Errorf("truncated session id")
	}
	offset += sessionIDLen

	if len(body) < offset+2 {
		return clientHello{}, fmt.Errorf("truncated cipher suites length")
	}
	cipherSuitesLen := int(binary.BigEndian.Uint16(body[offset : offset+2]))
	offset += 2
	if len(body) < offset+cipherSuitesLen {
		return clientHello{}, fmt.Errorf("truncated cipher suites")
	}
	offset += cipherSuitesLen

	if len(body) < offset+1 {
		return clientHello{}, fmt.Errorf("truncated compression methods length")
	}
	compressionLen := int(body[offset])
	offset++
	if len(body) < offset+compressionLen {
		return clientHello{}, fmt.Errorf("truncated compression methods")
	}
	offset += compressionLen

	var sni string
	if len(body) > offset {
		if len(body) < offset+2 {
			return clientHello{}, fmt.Errorf("truncated extensions length")
		}
		extLen := int(binary.BigEndian.Uint16(body[offset : offset+2]))
		offset += 2
		if len(body) < offset+extLen {
			return clientHello{}, fmt.Errorf("truncated extensions")
		}
		sni = parseSNI(body[offset : offset+extLen])
	}

	return clientHello{
		Version:      versionString(legacyVersion[0], legacyVersion[1]),
		ClientRandom: random,
		SNI:          sni,
	}, nil
}

func parseServerHello(body []byte) (serverHello, error) {
	if len(body) < 2+32+1 {
		return serverHello{}, fmt.Errorf("truncated server hello")
	}

	offset := 0
	legacyVersion := body[offset : offset+2]
	offset += 2

	random := append([]byte(nil), body[offset:offset+32]...)
	offset += 32

	sessionIDLen := int(body[offset])
	offset++
	if len(body) < offset+sessionIDLen {
		return serverHello{}, fmt.Errorf("truncated server session id")
	}
	offset += sessionIDLen

	if len(body) < offset+2 {
		return serverHello{}, fmt.Errorf("truncated server cipher suite")
	}
	cipherSuite := binary.BigEndian.Uint16(body[offset : offset+2])
	offset += 2

	if len(body) < offset+1 {
		return serverHello{}, fmt.Errorf("truncated server compression method")
	}
	offset++

	if len(body) > offset {
		if len(body) < offset+2 {
			return serverHello{}, fmt.Errorf("truncated server extensions length")
		}
		extLen := int(binary.BigEndian.Uint16(body[offset : offset+2]))
		offset += 2
		if len(body) < offset+extLen {
			return serverHello{}, fmt.Errorf("truncated server extensions")
		}
	}

	return serverHello{
		Version:      versionString(legacyVersion[0], legacyVersion[1]),
		ServerRandom: random,
		CipherSuite:  cipherSuite,
	}, nil
}

func parseSNI(extData []byte) string {
	offset := 0
	for offset+4 <= len(extData) {
		extType := binary.BigEndian.Uint16(extData[offset : offset+2])
		extLen := int(binary.BigEndian.Uint16(extData[offset+2 : offset+4]))
		offset += 4
		if len(extData) < offset+extLen {
			return ""
		}

		if extType == 0 {
			serverNameList := extData[offset : offset+extLen]
			if len(serverNameList) < 2 {
				return ""
			}
			listLen := int(binary.BigEndian.Uint16(serverNameList[0:2]))
			if len(serverNameList) < 2+listLen {
				return ""
			}

			entries := serverNameList[2 : 2+listLen]
			if len(entries) < 3 {
				return ""
			}
			nameType := entries[0]
			if nameType != 0 {
				return ""
			}
			nameLen := int(binary.BigEndian.Uint16(entries[1:3]))
			if len(entries) < 3+nameLen {
				return ""
			}
			return string(entries[3 : 3+nameLen])
		}

		offset += extLen
	}

	return ""
}
