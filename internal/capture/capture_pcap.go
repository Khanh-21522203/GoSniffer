package capture

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	"gosniffer/internal/model"
)

const maxReplayPacketLength = 16 << 20 // 16 MiB sanity limit for malformed files.

type pcapReplayCapturer struct {
	cfg    Config
	file   *os.File
	reader *pcapReader
	once   sync.Once
}

type pcapReader struct {
	r        *bufio.Reader
	bo       binary.ByteOrder
	nanos    bool
	linkType uint32
}

type pcapPacket struct {
	Timestamp time.Time
	Data      []byte
	OrigLen   uint32
}

func newPCAPReplayCapturer(cfg Config) (Capturer, error) {
	if cfg.PCAPPath == "" {
		return nil, errors.New("pcap path is required")
	}

	f, err := os.Open(cfg.PCAPPath)
	if err != nil {
		return nil, fmt.Errorf("open pcap file: %w", err)
	}

	pr, err := newPCAPReader(f)
	if err != nil {
		_ = f.Close()
		return nil, err
	}

	return &pcapReplayCapturer{
		cfg:    cfg,
		file:   f,
		reader: pr,
	}, nil
}

func (c *pcapReplayCapturer) Run(ctx context.Context, out chan<- model.RawPacketEvent) error {
	for {
		select {
		case <-ctx.Done():
			return nil
		default:
		}

		pkt, err := c.reader.nextPacket()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}

		data := pkt.Data
		if c.cfg.SnapLen > 0 && len(data) > c.cfg.SnapLen {
			data = data[:c.cfg.SnapLen]
		}

		event := model.RawPacketEvent{
			Timestamp:      pkt.Timestamp.UTC(),
			Interface:      replayInterfaceName(c.cfg),
			Data:           append([]byte(nil), data...),
			CaptureLength:  len(data),
			OriginalLength: int(pkt.OrigLen),
			LinkType:       c.reader.linkTypeString(),
		}

		select {
		case <-ctx.Done():
			return nil
		case out <- event:
		}
	}
}

func (c *pcapReplayCapturer) Close() error {
	if c.file == nil {
		return nil
	}
	var err error
	c.once.Do(func() {
		err = c.file.Close()
	})
	return err
}

func replayInterfaceName(cfg Config) string {
	if cfg.InterfaceName != "" {
		return cfg.InterfaceName
	}
	return "pcap"
}

func newPCAPReader(r io.Reader) (*pcapReader, error) {
	br := bufio.NewReader(r)
	global := make([]byte, 24)
	if _, err := io.ReadFull(br, global); err != nil {
		return nil, fmt.Errorf("read pcap global header: %w", err)
	}

	magic := [4]byte{global[0], global[1], global[2], global[3]}
	bo, nanos, err := parsePCAPMagic(magic)
	if err != nil {
		return nil, err
	}

	linkType := bo.Uint32(global[20:24])

	return &pcapReader{
		r:        br,
		bo:       bo,
		nanos:    nanos,
		linkType: linkType,
	}, nil
}

func parsePCAPMagic(magic [4]byte) (binary.ByteOrder, bool, error) {
	switch magic {
	case [4]byte{0xd4, 0xc3, 0xb2, 0xa1}: // little-endian, microsecond timestamps
		return binary.LittleEndian, false, nil
	case [4]byte{0xa1, 0xb2, 0xc3, 0xd4}: // big-endian, microsecond timestamps
		return binary.BigEndian, false, nil
	case [4]byte{0x4d, 0x3c, 0xb2, 0xa1}: // little-endian, nanosecond timestamps
		return binary.LittleEndian, true, nil
	case [4]byte{0xa1, 0xb2, 0x3c, 0x4d}: // big-endian, nanosecond timestamps
		return binary.BigEndian, true, nil
	default:
		return nil, false, fmt.Errorf("unsupported pcap magic: %x", magic)
	}
}

func (r *pcapReader) nextPacket() (pcapPacket, error) {
	header := make([]byte, 16)
	if _, err := io.ReadFull(r.r, header); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return pcapPacket{}, io.EOF
		}
		return pcapPacket{}, fmt.Errorf("read pcap packet header: %w", err)
	}

	sec := r.bo.Uint32(header[0:4])
	frac := r.bo.Uint32(header[4:8])
	inclLen := r.bo.Uint32(header[8:12])
	origLen := r.bo.Uint32(header[12:16])

	if inclLen > maxReplayPacketLength {
		return pcapPacket{}, fmt.Errorf("pcap packet too large: %d", inclLen)
	}

	data := make([]byte, inclLen)
	if _, err := io.ReadFull(r.r, data); err != nil {
		return pcapPacket{}, fmt.Errorf("read pcap packet data: %w", err)
	}

	nanos := int64(frac)
	if !r.nanos {
		nanos *= 1000
	}

	return pcapPacket{
		Timestamp: time.Unix(int64(sec), nanos),
		Data:      data,
		OrigLen:   origLen,
	}, nil
}

func (r *pcapReader) linkTypeString() string {
	switch r.linkType {
	case 1:
		return "ethernet"
	default:
		return fmt.Sprintf("linktype_%d", r.linkType)
	}
}
