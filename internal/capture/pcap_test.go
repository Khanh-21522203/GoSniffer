package capture

import (
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"time"

	"gosniffer/internal/model"
)

func TestPCAPReplayCapturerRun(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sample.pcap")
	packet := buildEtherIPv4TCPPacket([]byte("abc"))
	if err := writePCAP(path, packet, 1700000000, 123456); err != nil {
		t.Fatalf("write pcap: %v", err)
	}

	capturer, err := New(Config{PCAPPath: path, SnapLen: 65535})
	if err != nil {
		t.Fatalf("new capturer: %v", err)
	}
	defer capturer.Close()

	out := make(chan model.RawPacketEvent, 4)
	if err := capturer.Run(context.Background(), out); err != nil {
		t.Fatalf("run replay: %v", err)
	}

	close(out)
	events := make([]model.RawPacketEvent, 0)
	for e := range out {
		events = append(events, e)
	}

	if len(events) != 1 {
		t.Fatalf("expected 1 event, got %d", len(events))
	}
	e := events[0]
	if e.Interface != "pcap" {
		t.Fatalf("unexpected interface: %s", e.Interface)
	}
	if e.LinkType != "ethernet" {
		t.Fatalf("unexpected link type: %s", e.LinkType)
	}
	if e.CaptureLength != len(packet) {
		t.Fatalf("unexpected capture length: %d", e.CaptureLength)
	}
	if string(e.Data) != string(packet) {
		t.Fatalf("unexpected packet data")
	}
	if e.Timestamp.Unix() != 1700000000 {
		t.Fatalf("unexpected timestamp seconds: %d", e.Timestamp.Unix())
	}
}

func TestPCAPReplaySnapLenTruncatesPacket(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sample.pcap")
	packet := buildEtherIPv4TCPPacket([]byte("abcdef"))
	if err := writePCAP(path, packet, 1700000001, 500); err != nil {
		t.Fatalf("write pcap: %v", err)
	}

	capturer, err := New(Config{PCAPPath: path, SnapLen: 40})
	if err != nil {
		t.Fatalf("new capturer: %v", err)
	}
	defer capturer.Close()

	out := make(chan model.RawPacketEvent, 2)
	if err := capturer.Run(context.Background(), out); err != nil {
		t.Fatalf("run replay: %v", err)
	}
	close(out)

	e := <-out
	if e.CaptureLength != 40 {
		t.Fatalf("expected capture length 40, got %d", e.CaptureLength)
	}
	if len(e.Data) != 40 {
		t.Fatalf("expected 40-byte payload, got %d", len(e.Data))
	}
}

func TestParsePCAPMagic(t *testing.T) {
	cases := []struct {
		magic [4]byte
		nanos bool
		ok    bool
	}{
		{magic: [4]byte{0xd4, 0xc3, 0xb2, 0xa1}, nanos: false, ok: true},
		{magic: [4]byte{0xa1, 0xb2, 0xc3, 0xd4}, nanos: false, ok: true},
		{magic: [4]byte{0x4d, 0x3c, 0xb2, 0xa1}, nanos: true, ok: true},
		{magic: [4]byte{0xa1, 0xb2, 0x3c, 0x4d}, nanos: true, ok: true},
		{magic: [4]byte{0x00, 0x00, 0x00, 0x00}, nanos: false, ok: false},
	}

	for _, tc := range cases {
		_, nanos, err := parsePCAPMagic(tc.magic)
		if tc.ok && err != nil {
			t.Fatalf("expected magic %x to parse: %v", tc.magic, err)
		}
		if !tc.ok && err == nil {
			t.Fatalf("expected magic %x to fail", tc.magic)
		}
		if tc.ok && nanos != tc.nanos {
			t.Fatalf("unexpected nanos flag for %x: got=%v want=%v", tc.magic, nanos, tc.nanos)
		}
	}
}

func writePCAP(path string, packet []byte, sec uint32, usec uint32) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()

	// pcap global header (little-endian, microseconds).
	global := make([]byte, 24)
	copy(global[0:4], []byte{0xd4, 0xc3, 0xb2, 0xa1})
	binary.LittleEndian.PutUint16(global[4:6], 2)
	binary.LittleEndian.PutUint16(global[6:8], 4)
	binary.LittleEndian.PutUint32(global[8:12], 0)
	binary.LittleEndian.PutUint32(global[12:16], 0)
	binary.LittleEndian.PutUint32(global[16:20], 65535)
	binary.LittleEndian.PutUint32(global[20:24], 1)

	header := make([]byte, 16)
	binary.LittleEndian.PutUint32(header[0:4], sec)
	binary.LittleEndian.PutUint32(header[4:8], usec)
	binary.LittleEndian.PutUint32(header[8:12], uint32(len(packet)))
	binary.LittleEndian.PutUint32(header[12:16], uint32(len(packet)))

	if _, err := f.Write(global); err != nil {
		return err
	}
	if _, err := f.Write(header); err != nil {
		return err
	}
	if _, err := f.Write(packet); err != nil {
		return err
	}
	return nil
}

func buildEtherIPv4TCPPacket(payload []byte) []byte {
	packet := make([]byte, 14+20+20+len(payload))

	// ethernet ethertype IPv4
	binary.BigEndian.PutUint16(packet[12:14], 0x0800)

	ip := packet[14:34]
	ip[0] = 0x45
	ip[1] = 0
	binary.BigEndian.PutUint16(ip[2:4], uint16(20+20+len(payload)))
	ip[8] = 64
	ip[9] = 6
	copy(ip[12:16], []byte{10, 0, 0, 2})
	copy(ip[16:20], []byte{10, 0, 0, 1})

	tcp := packet[34 : 34+20]
	binary.BigEndian.PutUint16(tcp[0:2], 50000)
	binary.BigEndian.PutUint16(tcp[2:4], 443)
	tcp[12] = 0x50 // data offset 20 bytes

	copy(packet[54:], payload)
	return packet
}

func TestPCAPReaderNanosecondTimestamp(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nano.pcap")
	packet := buildEtherIPv4TCPPacket([]byte("x"))

	f, err := os.Create(path)
	if err != nil {
		t.Fatalf("create pcap: %v", err)
	}
	global := make([]byte, 24)
	copy(global[0:4], []byte{0x4d, 0x3c, 0xb2, 0xa1}) // little-endian nanos
	binary.LittleEndian.PutUint16(global[4:6], 2)
	binary.LittleEndian.PutUint16(global[6:8], 4)
	binary.LittleEndian.PutUint32(global[16:20], 65535)
	binary.LittleEndian.PutUint32(global[20:24], 1)
	header := make([]byte, 16)
	binary.LittleEndian.PutUint32(header[0:4], 1700000002)
	binary.LittleEndian.PutUint32(header[4:8], 123)
	binary.LittleEndian.PutUint32(header[8:12], uint32(len(packet)))
	binary.LittleEndian.PutUint32(header[12:16], uint32(len(packet)))
	_, _ = f.Write(global)
	_, _ = f.Write(header)
	_, _ = f.Write(packet)
	_ = f.Close()

	capturer, err := New(Config{PCAPPath: path})
	if err != nil {
		t.Fatalf("new capturer: %v", err)
	}
	defer capturer.Close()

	out := make(chan model.RawPacketEvent, 2)
	if err := capturer.Run(context.Background(), out); err != nil {
		t.Fatalf("run replay: %v", err)
	}
	close(out)
	e := <-out
	if e.Timestamp.Unix() != 1700000002 {
		t.Fatalf("unexpected ts sec: %d", e.Timestamp.Unix())
	}
	if e.Timestamp.Nanosecond() != 123 {
		t.Fatalf("unexpected ts nanos: %d", e.Timestamp.Nanosecond())
	}
}

func TestReplayContextCancelStops(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "many.pcap")
	packet := buildEtherIPv4TCPPacket([]byte("abcd"))

	if err := writePCAP(path, packet, uint32(time.Now().Unix()), 1); err != nil {
		t.Fatalf("write pcap: %v", err)
	}

	capturer, err := New(Config{PCAPPath: path})
	if err != nil {
		t.Fatalf("new capturer: %v", err)
	}
	defer capturer.Close()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	out := make(chan model.RawPacketEvent, 1)
	if err := capturer.Run(ctx, out); err != nil {
		t.Fatalf("run with cancelled context: %v", err)
	}
}
