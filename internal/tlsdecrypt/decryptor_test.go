package tlsdecrypt

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"testing"
	"time"

	"gosniffer/internal/model"
	"gosniffer/internal/tlsinspect"
)

func TestTryDecryptTLS13Success(t *testing.T) {
	clientRandom := "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
	secret, _ := hex.DecodeString("aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899")

	store := newSecretStore()
	store.put(clientRandom, labelClientTraffic0, secret)
	decryptor := NewDecryptor(store)

	flowTable := tlsinspect.NewFlowTable(time.Minute, 32)
	now := time.Now().UTC()
	flowTable.UpdateClientHello("10.0.0.2", 50000, "10.0.0.1", 443, clientRandom, now)
	flowTable.UpdateServerHello("10.0.0.1", 443, "10.0.0.2", 50000, "", "0x1301", now)

	content := []byte("hello-m5")
	record := buildTLS13ApplicationRecordForTest(t, secret, 0, content)
	event := model.EnrichedPacketEvent{
		TransportProtocol: "tcp",
		SrcIP:             "10.0.0.2",
		SrcPort:           50000,
		DstIP:             "10.0.0.1",
		DstPort:           443,
		TransportPayload:  record,
		TLS:               &model.TLSEvent{Version: "TLS1.3"},
	}

	out := decryptor.TryDecrypt(event, flowTable)
	if out.TLS == nil || out.TLS.Decryption == nil {
		t.Fatalf("expected decryption metadata")
	}
	if out.TLS.Decryption.Status != "success" {
		t.Fatalf("unexpected status: %+v", out.TLS.Decryption)
	}
	decoded, err := base64.StdEncoding.DecodeString(out.TLS.Decryption.PayloadBase64)
	if err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	if string(decoded) != string(content) {
		t.Fatalf("unexpected content: got=%q want=%q", string(decoded), string(content))
	}
}

func TestTryDecryptNoSecret(t *testing.T) {
	decryptor := NewDecryptor(newSecretStore())
	flowTable := tlsinspect.NewFlowTable(time.Minute, 32)
	now := time.Now().UTC()
	flowTable.UpdateClientHello("10.0.0.2", 50000, "10.0.0.1", 443, "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff", now)
	flowTable.UpdateServerHello("10.0.0.1", 443, "10.0.0.2", 50000, "", "0x1301", now)

	event := model.EnrichedPacketEvent{
		TransportProtocol: "tcp",
		SrcIP:             "10.0.0.2",
		SrcPort:           50000,
		DstIP:             "10.0.0.1",
		DstPort:           443,
		TransportPayload:  []byte{23, 0x03, 0x03, 0x00, 0x10, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16},
		TLS:               &model.TLSEvent{Version: "TLS1.3"},
	}

	out := decryptor.TryDecrypt(event, flowTable)
	if out.TLS == nil || out.TLS.Decryption == nil {
		t.Fatalf("expected decryption metadata")
	}
	if out.TLS.Decryption.Status != "no_secret" {
		t.Fatalf("unexpected status: %+v", out.TLS.Decryption)
	}
}

func TestTryDecryptUnsupportedCipher(t *testing.T) {
	clientRandom := "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
	secret, _ := hex.DecodeString("aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899")
	store := newSecretStore()
	store.put(clientRandom, labelClientTraffic0, secret)
	decryptor := NewDecryptor(store)

	flowTable := tlsinspect.NewFlowTable(time.Minute, 32)
	now := time.Now().UTC()
	flowTable.UpdateClientHello("10.0.0.2", 50000, "10.0.0.1", 443, clientRandom, now)
	flowTable.UpdateServerHello("10.0.0.1", 443, "10.0.0.2", 50000, "", "0x1302", now)

	event := model.EnrichedPacketEvent{
		TransportProtocol: "tcp",
		SrcIP:             "10.0.0.2",
		SrcPort:           50000,
		DstIP:             "10.0.0.1",
		DstPort:           443,
		TransportPayload:  []byte{23, 0x03, 0x03, 0x00, 0x10, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16},
		TLS:               &model.TLSEvent{Version: "TLS1.3"},
	}

	out := decryptor.TryDecrypt(event, flowTable)
	if out.TLS == nil || out.TLS.Decryption == nil {
		t.Fatalf("expected decryption metadata")
	}
	if out.TLS.Decryption.Status != "unsupported_cipher" {
		t.Fatalf("unexpected status: %+v", out.TLS.Decryption)
	}
}

func buildTLS13ApplicationRecordForTest(t *testing.T, secret []byte, seq uint64, content []byte) []byte {
	t.Helper()

	key, err := hkdfExpandLabel(secret, "key", nil, 16)
	if err != nil {
		t.Fatalf("derive key: %v", err)
	}
	iv, err := hkdfExpandLabel(secret, "iv", nil, 12)
	if err != nil {
		t.Fatalf("derive iv: %v", err)
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatalf("new cipher: %v", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatalf("new gcm: %v", err)
	}

	inner := append([]byte(nil), content...)
	inner = append(inner, 0x17) // application_data content type

	nonce := tls13Nonce(iv, seq)
	cipherText := aead.Seal(nil, nonce, inner, tlsAAD(recordTypeApplicationData, 0x03, 0x03, len(inner)+16))

	out := make([]byte, 5+len(cipherText))
	out[0] = recordTypeApplicationData
	out[1] = 0x03
	out[2] = 0x03
	binary.BigEndian.PutUint16(out[3:5], uint16(len(cipherText)))
	copy(out[5:], cipherText)
	return out
}
