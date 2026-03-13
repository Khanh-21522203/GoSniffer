//go:build linux

package capture

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"syscall"
	"time"

	"gosniffer/internal/model"
)

const ethPAll = 0x0003

type linuxCapturer struct {
	cfg  Config
	fd   int
	once sync.Once
}

func New(cfg Config) (Capturer, error) {
	if cfg.PCAPPath != "" {
		return newPCAPReplayCapturer(cfg)
	}
	return newLiveLinuxCapturer(cfg)
}

func newLiveLinuxCapturer(cfg Config) (Capturer, error) {
	if cfg.InterfaceName == "" {
		return nil, errors.New("capture interface is required")
	}
	if cfg.SnapLen <= 0 {
		return nil, errors.New("snaplen must be > 0")
	}
	if cfg.ReadTimeout <= 0 {
		cfg.ReadTimeout = 200 * time.Millisecond
	}
	if cfg.BufferSizeMB <= 0 {
		cfg.BufferSizeMB = 4
	}

	iface, err := net.InterfaceByName(cfg.InterfaceName)
	if err != nil {
		return nil, fmt.Errorf("resolve interface %q: %w", cfg.InterfaceName, err)
	}

	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, int(htons(ethPAll)))
	if err != nil {
		return nil, fmt.Errorf("open raw socket: %w", err)
	}

	if err := syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, cfg.BufferSizeMB*1024*1024); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("set recv buffer: %w", err)
	}

	tv := syscall.NsecToTimeval(cfg.ReadTimeout.Nanoseconds())
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("set read timeout: %w", err)
	}

	sa := &syscall.SockaddrLinklayer{
		Protocol: htons(ethPAll),
		Ifindex:  iface.Index,
	}
	if err := syscall.Bind(fd, sa); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("bind interface %q: %w", cfg.InterfaceName, err)
	}

	return &linuxCapturer{cfg: cfg, fd: fd}, nil
}

func (c *linuxCapturer) Run(ctx context.Context, out chan<- model.RawPacketEvent) error {
	buf := make([]byte, c.cfg.SnapLen)

	for {
		select {
		case <-ctx.Done():
			return nil
		default:
		}

		n, _, err := syscall.Recvfrom(c.fd, buf, 0)
		if err != nil {
			if errors.Is(err, syscall.EINTR) || errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK) {
				continue
			}
			if errors.Is(err, syscall.EBADF) {
				return nil
			}
			return fmt.Errorf("read packet: %w", err)
		}
		if n <= 0 {
			continue
		}

		event := model.RawPacketEvent{
			Timestamp:      time.Now().UTC(),
			Interface:      c.cfg.InterfaceName,
			Data:           append([]byte(nil), buf[:n]...),
			CaptureLength:  n,
			OriginalLength: n,
			LinkType:       "ethernet",
		}

		select {
		case <-ctx.Done():
			return nil
		case out <- event:
		}
	}
}

func (c *linuxCapturer) Close() error {
	var err error
	c.once.Do(func() {
		err = syscall.Close(c.fd)
	})
	return err
}

func htons(i uint16) uint16 {
	return (i<<8)&0xff00 | i>>8
}
