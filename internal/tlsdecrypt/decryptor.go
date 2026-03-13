package tlsdecrypt

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"sync"

	"gosniffer/internal/model"
	"gosniffer/internal/tlsinspect"
)

const (
	recordTypeApplicationData = 23

	labelClientTraffic0 = "CLIENT_TRAFFIC_SECRET_0"
	labelServerTraffic0 = "SERVER_TRAFFIC_SECRET_0"
)

type Decryptor struct {
	store *SecretStore

	mu       sync.Mutex
	seq      map[sequenceKey]uint64
	keyCache map[keyCacheKey]tls13Material
}

type sequenceKey struct {
	Flow tlsinspect.FlowKey
	Dir  string
}

type keyCacheKey struct {
	ClientRandom string
	Label        string
	CipherSuite  string
}

type tls13Material struct {
	Key []byte
	IV  []byte
}

func NewDecryptor(store *SecretStore) *Decryptor {
	return &Decryptor{
		store:    store,
		seq:      make(map[sequenceKey]uint64),
		keyCache: make(map[keyCacheKey]tls13Material),
	}
}

// TryDecrypt attempts TLS application-data decryption for supported flows.
func (d *Decryptor) TryDecrypt(event model.EnrichedPacketEvent, table *tlsinspect.FlowTable) model.EnrichedPacketEvent {
	if event.TLS == nil {
		return event
	}

	record, isTLS, err := parseTLSRecord(event.TransportPayload)
	if !isTLS {
		return event
	}
	if err != nil {
		setDecryption(&event, false, "failed", err.Error(), "")
		return event
	}
	if record.RecordType != recordTypeApplicationData {
		setDecryption(&event, false, "not_application_data", "", "")
		return event
	}

	if table == nil {
		setDecryption(&event, true, "failed", "missing_flow_table", "")
		return event
	}

	flowKey := tlsinspect.NewFlowKey(event.SrcIP, event.SrcPort, event.DstIP, event.DstPort)
	flowState, ok := table.Get(flowKey)
	if !ok || flowState.ClientRandomHex == "" {
		setDecryption(&event, true, "no_secret", "missing_client_random", "")
		return event
	}

	if flowState.CipherSuite != "0x1301" {
		setDecryption(&event, true, "unsupported_cipher", flowState.CipherSuite, "")
		return event
	}

	label, direction, ok := directionLabel(event, flowState)
	if !ok {
		setDecryption(&event, true, "failed", "unknown_flow_direction", "")
		return event
	}

	secret, ok := d.store.get(flowState.ClientRandomHex, label)
	if !ok {
		setDecryption(&event, true, "no_secret", label, "")
		return event
	}

	material, err := d.getTLS13Material(flowState.ClientRandomHex, label, flowState.CipherSuite, secret)
	if err != nil {
		setDecryption(&event, true, "failed", err.Error(), "")
		return event
	}

	seq := d.nextSeq(flowKey, direction)
	nonce := tls13Nonce(material.IV, seq)
	aad := tlsAAD(record.RecordType, record.VersionMajor, record.VersionMinor, len(record.Ciphertext))

	block, err := aes.NewCipher(material.Key)
	if err != nil {
		setDecryption(&event, true, "failed", "new_aes_cipher", "")
		return event
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		setDecryption(&event, true, "failed", "new_gcm", "")
		return event
	}

	plain, err := aead.Open(nil, nonce, record.Ciphertext, aad)
	if err != nil {
		setDecryption(&event, true, "failed", "decrypt_failed", "")
		return event
	}

	content, _, err := stripTLS13InnerPlaintext(plain)
	if err != nil {
		setDecryption(&event, true, "failed", err.Error(), "")
		return event
	}

	setDecryption(&event, true, "success", "", base64.StdEncoding.EncodeToString(content))
	return event
}

func setDecryption(event *model.EnrichedPacketEvent, attempted bool, status string, reason string, payloadB64 string) {
	if event.TLS == nil {
		return
	}
	event.TLS.Decryption = &model.TLSDecryption{
		Attempted:     attempted,
		Status:        status,
		FailureReason: reason,
		PayloadBase64: payloadB64,
	}
}

func directionLabel(event model.EnrichedPacketEvent, st tlsinspect.FlowState) (label string, direction string, ok bool) {
	src := fmt.Sprintf("%s:%d", event.SrcIP, event.SrcPort)
	switch src {
	case st.ClientEndpoint:
		return labelClientTraffic0, "client", true
	case st.ServerEndpoint:
		return labelServerTraffic0, "server", true
	default:
		return "", "", false
	}
}

func (d *Decryptor) nextSeq(flowKey tlsinspect.FlowKey, direction string) uint64 {
	d.mu.Lock()
	defer d.mu.Unlock()

	key := sequenceKey{Flow: flowKey, Dir: direction}
	seq := d.seq[key]
	d.seq[key] = seq + 1
	return seq
}

func (d *Decryptor) getTLS13Material(clientRandom string, label string, cipherSuite string, secret []byte) (tls13Material, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	k := keyCacheKey{ClientRandom: clientRandom, Label: label, CipherSuite: cipherSuite}
	if m, ok := d.keyCache[k]; ok {
		return m, nil
	}

	key, err := hkdfExpandLabel(secret, "key", nil, 16)
	if err != nil {
		return tls13Material{}, err
	}
	iv, err := hkdfExpandLabel(secret, "iv", nil, 12)
	if err != nil {
		return tls13Material{}, err
	}
	m := tls13Material{Key: key, IV: iv}
	d.keyCache[k] = m
	return m, nil
}

type tlsRecord struct {
	RecordType   byte
	VersionMajor byte
	VersionMinor byte
	Ciphertext   []byte
}

func parseTLSRecord(payload []byte) (tlsRecord, bool, error) {
	if len(payload) < 5 {
		return tlsRecord{}, false, nil
	}

	recordType := payload[0]
	if recordType < 20 || recordType > 23 {
		return tlsRecord{}, false, nil
	}
	major, minor := payload[1], payload[2]
	if major != 0x03 || minor > 0x04 {
		return tlsRecord{}, false, nil
	}

	recordLen := int(binary.BigEndian.Uint16(payload[3:5]))
	if len(payload) < 5+recordLen {
		return tlsRecord{}, true, fmt.Errorf("truncated tls record")
	}

	return tlsRecord{
		RecordType:   recordType,
		VersionMajor: major,
		VersionMinor: minor,
		Ciphertext:   append([]byte(nil), payload[5:5+recordLen]...),
	}, true, nil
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

func stripTLS13InnerPlaintext(plain []byte) ([]byte, byte, error) {
	if len(plain) == 0 {
		return nil, 0, fmt.Errorf("empty_tls_inner_plaintext")
	}
	i := len(plain) - 1
	for i >= 0 && plain[i] == 0 {
		i--
	}
	if i < 0 {
		return nil, 0, fmt.Errorf("missing_tls_inner_content_type")
	}
	contentType := plain[i]
	if contentType == 0 {
		return nil, 0, fmt.Errorf("invalid_tls_inner_content_type")
	}
	return append([]byte(nil), plain[:i]...), contentType, nil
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
