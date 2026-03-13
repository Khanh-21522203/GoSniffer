package app

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gosniffer/internal/config"
	"gosniffer/internal/model"
)

func TestRunWithWritersReplayTLSDecryptionStatuses(t *testing.T) {
	const clientRandomHex = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
	const clientSecretHex = "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899"
	clientRandom, err := hex.DecodeString(clientRandomHex)
	if err != nil {
		t.Fatalf("decode client random: %v", err)
	}
	clientSecret, err := hex.DecodeString(clientSecretHex)
	if err != nil {
		t.Fatalf("decode client secret: %v", err)
	}

	tests := []struct {
		name            string
		cipherSuite     uint16
		includeSecret   bool
		wantStatus      string
		wantPayloadText string
	}{
		{
			name:            "success",
			cipherSuite:     0x1301,
			includeSecret:   true,
			wantStatus:      "success",
			wantPayloadText: "hello-e2e",
		},
		{
			name:          "no_secret",
			cipherSuite:   0x1301,
			includeSecret: false,
			wantStatus:    "no_secret",
		},
		{
			name:          "unsupported_cipher",
			cipherSuite:   0x1302,
			includeSecret: true,
			wantStatus:    "unsupported_cipher",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			pcapPath := filepath.Join(dir, "session.pcap")
			keylogPath := filepath.Join(dir, "keys.log")

			frames, err := buildSessionFrames(clientRandom, clientSecret, tc.cipherSuite, tc.wantStatus, tc.wantPayloadText)
			if err != nil {
				t.Fatalf("build session frames: %v", err)
			}
			if err := writeReplayPCAP(pcapPath, frames); err != nil {
				t.Fatalf("write pcap: %v", err)
			}

			if tc.includeSecret {
				line := fmt.Sprintf("CLIENT_TRAFFIC_SECRET_0 %s %s\n", clientRandomHex, clientSecretHex)
				if err := os.WriteFile(keylogPath, []byte(line), 0o644); err != nil {
					t.Fatalf("write keylog: %v", err)
				}
			} else {
				if err := os.WriteFile(keylogPath, []byte("# empty\n"), 0o644); err != nil {
					t.Fatalf("write empty keylog: %v", err)
				}
			}

			cfg := config.Config{
				PCAPPath:      pcapPath,
				OutputMode:    config.OutputJSON,
				TLSKeyLogPath: keylogPath,
				StatsInterval: 0,
				SnapLen:       65535,
				ReadTimeout:   200,
				BufferSizeMB:  4,
				Promiscuous:   false,
				InterfaceName: "",
				Ports:         nil,
			}

			var stdout bytes.Buffer
			var stderr bytes.Buffer
			if err := runWithWriters(context.Background(), cfg, &stdout, &stderr); err != nil {
				t.Fatalf("run replay pipeline: %v", err)
			}

			events := decodeJSONEvents(t, stdout.String())
			if len(events) != 3 {
				t.Fatalf("expected 3 events, got %d", len(events))
			}

			var gotStatus string
			var gotPayload string
			for _, e := range events {
				if e.TLS == nil || e.TLS.Decryption == nil {
					continue
				}
				gotStatus = e.TLS.Decryption.Status
				gotPayload = e.TLS.Decryption.PayloadBase64
			}
			if gotStatus != tc.wantStatus {
				t.Fatalf("unexpected decryption status: got=%q want=%q", gotStatus, tc.wantStatus)
			}

			if tc.wantStatus == "success" {
				decoded, err := base64.StdEncoding.DecodeString(gotPayload)
				if err != nil {
					t.Fatalf("decode payload: %v", err)
				}
				if string(decoded) != tc.wantPayloadText {
					t.Fatalf("unexpected decrypted payload: got=%q want=%q", string(decoded), tc.wantPayloadText)
				}
			}
		})
	}
}

func TestRunWithWritersReplayTLSNoKeyLogShowsNotConfigured(t *testing.T) {
	const clientRandomHex = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
	const clientSecretHex = "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899"
	clientRandom, err := hex.DecodeString(clientRandomHex)
	if err != nil {
		t.Fatalf("decode client random: %v", err)
	}
	clientSecret, err := hex.DecodeString(clientSecretHex)
	if err != nil {
		t.Fatalf("decode client secret: %v", err)
	}

	dir := t.TempDir()
	pcapPath := filepath.Join(dir, "session.pcap")
	frames, err := buildSessionFrames(clientRandom, clientSecret, 0x1301, "success", "hello-no-keylog")
	if err != nil {
		t.Fatalf("build session frames: %v", err)
	}
	if err := writeReplayPCAP(pcapPath, frames); err != nil {
		t.Fatalf("write pcap: %v", err)
	}

	cfg := config.Config{
		PCAPPath:      pcapPath,
		OutputMode:    config.OutputJSON,
		StatsInterval: 0,
		SnapLen:       65535,
		ReadTimeout:   200,
		BufferSizeMB:  4,
	}

	var stdout bytes.Buffer
	var stderr bytes.Buffer
	if err := runWithWriters(context.Background(), cfg, &stdout, &stderr); err != nil {
		t.Fatalf("run replay pipeline: %v", err)
	}

	events := decodeJSONEvents(t, stdout.String())
	if len(events) == 0 {
		t.Fatalf("expected events")
	}
	for i, e := range events {
		if e.TLS == nil {
			continue
		}
		if e.TLS.Decryption == nil {
			t.Fatalf("event %d: expected decryption block for TLS event", i)
		}
		if e.TLS.Decryption.Status != "not_configured" {
			t.Fatalf("event %d: unexpected status: %s", i, e.TLS.Decryption.Status)
		}
		if e.TLS.Decryption.Attempted {
			t.Fatalf("event %d: expected attempted=false for not_configured", i)
		}
	}
}

func decodeJSONEvents(t *testing.T, output string) []model.EnrichedPacketEvent {
	t.Helper()

	lines := strings.Split(strings.TrimSpace(output), "\n")
	events := make([]model.EnrichedPacketEvent, 0, len(lines))
	for _, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var e model.EnrichedPacketEvent
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("unmarshal event line %q: %v", line, err)
		}
		events = append(events, e)
	}
	return events
}

func buildSessionFrames(clientRandom []byte, secret []byte, cipherSuite uint16, wantStatus string, appText string) ([][]byte, error) {
	clientHello := buildClientHelloRecord(clientRandom, "example.com")
	serverHello := buildServerHelloRecord(cipherSuite)

	var appData []byte
	if wantStatus == "success" {
		record, err := buildTLS13ApplicationRecord(secret, 0, []byte(appText))
		if err != nil {
			return nil, err
		}
		appData = record
	} else {
		appData = tlsRecordBytes(23, 0x03, 0x03, []byte{1, 2, 3, 4, 5, 6, 7, 8})
	}

	frames := [][]byte{
		buildEtherIPv4TCPPacket([4]byte{10, 0, 0, 2}, [4]byte{10, 0, 0, 1}, 50000, 443, clientHello),
		buildEtherIPv4TCPPacket([4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 2}, 443, 50000, serverHello),
		buildEtherIPv4TCPPacket([4]byte{10, 0, 0, 2}, [4]byte{10, 0, 0, 1}, 50000, 443, appData),
	}
	return frames, nil
}

func writeReplayPCAP(path string, frames [][]byte) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()

	global := make([]byte, 24)
	copy(global[0:4], []byte{0xd4, 0xc3, 0xb2, 0xa1})
	binary.LittleEndian.PutUint16(global[4:6], 2)
	binary.LittleEndian.PutUint16(global[6:8], 4)
	binary.LittleEndian.PutUint32(global[16:20], 65535)
	binary.LittleEndian.PutUint32(global[20:24], 1)
	if _, err := f.Write(global); err != nil {
		return err
	}

	tsSec := uint32(1700000000)
	for i, frame := range frames {
		header := make([]byte, 16)
		binary.LittleEndian.PutUint32(header[0:4], tsSec+uint32(i))
		binary.LittleEndian.PutUint32(header[4:8], 1000+uint32(i))
		binary.LittleEndian.PutUint32(header[8:12], uint32(len(frame)))
		binary.LittleEndian.PutUint32(header[12:16], uint32(len(frame)))
		if _, err := f.Write(header); err != nil {
			return err
		}
		if _, err := f.Write(frame); err != nil {
			return err
		}
	}

	return nil
}

func buildClientHelloRecord(clientRandom []byte, host string) []byte {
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
	body = append(body, 0x03, 0x03)
	body = append(body, clientRandom...)
	body = append(body, 0x00)
	body = append(body, 0x00, 0x02, 0x13, 0x01)
	body = append(body, 0x01, 0x00)
	body = append(body, byte(len(sniExt)>>8), byte(len(sniExt)))
	body = append(body, sniExt...)

	return tlsRecordBytes(22, 0x03, 0x03, handshakeMessage(1, body))
}

func buildServerHelloRecord(cipherSuite uint16) []byte {
	random := make([]byte, 32)
	for i := range random {
		random[i] = byte(32 + i)
	}

	body := make([]byte, 0, 80)
	body = append(body, 0x03, 0x03)
	body = append(body, random...)
	body = append(body, 0x00)
	body = append(body, byte(cipherSuite>>8), byte(cipherSuite))
	body = append(body, 0x00)
	body = append(body, 0x00, 0x00)

	return tlsRecordBytes(22, 0x03, 0x03, handshakeMessage(2, body))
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

func buildEtherIPv4TCPPacket(srcIP [4]byte, dstIP [4]byte, srcPort uint16, dstPort uint16, payload []byte) []byte {
	packet := make([]byte, 14+20+20+len(payload))

	binary.BigEndian.PutUint16(packet[12:14], 0x0800)

	ip := packet[14:34]
	ip[0] = 0x45
	ip[1] = 0
	binary.BigEndian.PutUint16(ip[2:4], uint16(20+20+len(payload)))
	ip[8] = 64
	ip[9] = 6
	copy(ip[12:16], srcIP[:])
	copy(ip[16:20], dstIP[:])

	tcp := packet[34 : 34+20]
	binary.BigEndian.PutUint16(tcp[0:2], srcPort)
	binary.BigEndian.PutUint16(tcp[2:4], dstPort)
	tcp[12] = 0x50

	copy(packet[54:], payload)
	return packet
}

func buildTLS13ApplicationRecord(secret []byte, seq uint64, content []byte) ([]byte, error) {
	key, err := hkdfExpandLabel(secret, "key", nil, 16)
	if err != nil {
		return nil, err
	}
	iv, err := hkdfExpandLabel(secret, "iv", nil, 12)
	if err != nil {
		return nil, err
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	inner := append([]byte(nil), content...)
	inner = append(inner, 0x17)

	nonce := tls13Nonce(iv, seq)
	cipherText := aead.Seal(nil, nonce, inner, tlsAAD(23, 0x03, 0x03, len(inner)+16))

	out := make([]byte, 5+len(cipherText))
	out[0] = 23
	out[1] = 0x03
	out[2] = 0x03
	binary.BigEndian.PutUint16(out[3:5], uint16(len(cipherText)))
	copy(out[5:], cipherText)
	return out, nil
}

func tlsAAD(recordType byte, major byte, minor byte, length int) []byte {
	out := make([]byte, 5)
	out[0] = recordType
	out[1] = major
	out[2] = minor
	binary.BigEndian.PutUint16(out[3:5], uint16(length))
	return out
}

func tls13Nonce(staticIV []byte, seq uint64) []byte {
	nonce := append([]byte(nil), staticIV...)
	seqBytes := make([]byte, 8)
	binary.BigEndian.PutUint64(seqBytes, seq)
	for i := 0; i < 8; i++ {
		nonce[len(nonce)-8+i] ^= seqBytes[i]
	}
	return nonce
}

func hkdfExpandLabel(secret []byte, label string, context []byte, length int) ([]byte, error) {
	if length <= 0 {
		return nil, fmt.Errorf("invalid hkdf length")
	}

	fullLabel := []byte("tls13 " + label)
	if len(fullLabel) > 255 || len(context) > 255 {
		return nil, fmt.Errorf("hkdf label/context too long")
	}

	info := make([]byte, 2+1+len(fullLabel)+1+len(context))
	binary.BigEndian.PutUint16(info[0:2], uint16(length))
	info[2] = byte(len(fullLabel))
	copy(info[3:3+len(fullLabel)], fullLabel)
	info[3+len(fullLabel)] = byte(len(context))
	copy(info[4+len(fullLabel):], context)

	return hkdfExpandSHA256(secret, info, length)
}

func hkdfExpandSHA256(secret []byte, info []byte, length int) ([]byte, error) {
	hashLen := sha256.Size
	n := (length + hashLen - 1) / hashLen
	if n > 255 {
		return nil, fmt.Errorf("hkdf output too large")
	}

	out := make([]byte, 0, n*hashLen)
	var t []byte
	for i := 1; i <= n; i++ {
		h := hmac.New(sha256.New, secret)
		h.Write(t)
		h.Write(info)
		h.Write([]byte{byte(i)})
		t = h.Sum(nil)
		out = append(out, t...)
	}

	return out[:length], nil
}
