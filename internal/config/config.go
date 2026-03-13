package config

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	OutputText = "text"
	OutputJSON = "json"
)

// Config contains the runtime settings for the packet pipeline.
type Config struct {
	InterfaceName string
	PCAPPath      string
	Ports         []uint16
	OutputMode    string
	TLSKeyLogPath string
	StatsInterval time.Duration
	SnapLen       int
	Promiscuous   bool
	ReadTimeout   time.Duration
	BufferSizeMB  int
}

func ParseArgs(args []string) (Config, error) {
	fs := flag.NewFlagSet("gosniffer", flag.ContinueOnError)

	var cfg Config
	var portsCSV string
	var readTimeoutMs int
	var statsInterval string

	fs.StringVar(&cfg.InterfaceName, "interface", "", "network interface for live capture mode")
	fs.StringVar(&cfg.PCAPPath, "pcap", "", "path to a pcap file for offline replay mode")
	fs.StringVar(&portsCSV, "ports", "", "comma-separated list of ports to keep")
	fs.StringVar(&cfg.OutputMode, "output", OutputText, "output mode: text|json")
	fs.StringVar(&cfg.TLSKeyLogPath, "tls-keylog", "", "path to TLS key log file")
	fs.StringVar(&statsInterval, "stats-interval", "10s", "periodic stats print interval (0 to disable)")
	fs.IntVar(&cfg.SnapLen, "snaplen", 65535, "max bytes per captured packet")
	fs.BoolVar(&cfg.Promiscuous, "promisc", false, "capture in promiscuous mode")
	fs.IntVar(&readTimeoutMs, "read-timeout-ms", 200, "capture read timeout in milliseconds")
	fs.IntVar(&cfg.BufferSizeMB, "buffer-size-mb", 4, "socket receive buffer size in MB")

	if err := fs.Parse(args); err != nil {
		return Config{}, err
	}

	ports, err := parsePorts(portsCSV)
	if err != nil {
		return Config{}, err
	}
	cfg.Ports = ports
	cfg.ReadTimeout = time.Duration(readTimeoutMs) * time.Millisecond
	cfg.StatsInterval, err = time.ParseDuration(statsInterval)
	if err != nil {
		return Config{}, fmt.Errorf("invalid --stats-interval: %w", err)
	}

	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}

	return cfg, nil
}

func (c Config) Validate() error {
	hasInterface := strings.TrimSpace(c.InterfaceName) != ""
	hasPCAP := strings.TrimSpace(c.PCAPPath) != ""
	if !hasInterface && !hasPCAP {
		return errors.New("either --interface or --pcap is required")
	}
	if hasInterface && hasPCAP {
		return errors.New("--interface and --pcap are mutually exclusive")
	}
	if c.SnapLen <= 0 {
		return errors.New("--snaplen must be > 0")
	}
	if c.ReadTimeout <= 0 {
		return errors.New("--read-timeout-ms must be > 0")
	}
	if c.BufferSizeMB <= 0 {
		return errors.New("--buffer-size-mb must be > 0")
	}
	if c.OutputMode != OutputText && c.OutputMode != OutputJSON {
		return fmt.Errorf("unsupported --output value: %s", c.OutputMode)
	}
	if c.StatsInterval < 0 {
		return errors.New("--stats-interval must be >= 0")
	}
	if c.TLSKeyLogPath != "" {
		if st, err := os.Stat(c.TLSKeyLogPath); err != nil {
			return fmt.Errorf("invalid --tls-keylog path: %w", err)
		} else if st.IsDir() {
			return errors.New("--tls-keylog path must be a file")
		}
	}
	if c.PCAPPath != "" {
		if st, err := os.Stat(c.PCAPPath); err != nil {
			return fmt.Errorf("invalid --pcap path: %w", err)
		} else if st.IsDir() {
			return errors.New("--pcap path must be a file")
		}
	}

	return nil
}

func parsePorts(input string) ([]uint16, error) {
	if strings.TrimSpace(input) == "" {
		return nil, nil
	}

	seen := make(map[uint16]struct{})
	parts := strings.Split(input, ",")
	ports := make([]uint16, 0, len(parts))
	for i, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			return nil, fmt.Errorf("invalid empty port entry at position %d", i+1)
		}
		val, err := strconv.Atoi(p)
		if err != nil {
			return nil, fmt.Errorf("invalid port %q", p)
		}
		if val < 1 || val > 65535 {
			return nil, fmt.Errorf("port out of range %d", val)
		}
		port := uint16(val)
		if _, ok := seen[port]; ok {
			return nil, fmt.Errorf("duplicate port %d", port)
		}
		seen[port] = struct{}{}
		ports = append(ports, port)
	}

	return ports, nil
}
