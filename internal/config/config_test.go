package config

import (
	"errors"
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestParsePortsSuccess(t *testing.T) {
	got, err := parsePorts("80,443, 53")
	if err != nil {
		t.Fatalf("parse ports: %v", err)
	}
	want := []uint16{80, 443, 53}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("unexpected ports: got=%v want=%v", got, want)
	}
}

func TestParsePortsRejectsInvalidValues(t *testing.T) {
	tests := []string{
		"0",
		"65536",
		"abc",
		"80,,443",
		"80,",
		",443",
		"80,80",
	}

	for _, input := range tests {
		if _, err := parsePorts(input); err == nil {
			t.Fatalf("expected error for input %q", input)
		}
	}
}

func TestParseArgsIncludesPorts(t *testing.T) {
	cfg, err := ParseArgs([]string{"--interface", "eth0", "--ports", "443,8443"})
	if err != nil {
		t.Fatalf("parse args: %v", err)
	}
	want := []uint16{443, 8443}
	if !reflect.DeepEqual(cfg.Ports, want) {
		t.Fatalf("unexpected parsed ports: got=%v want=%v", cfg.Ports, want)
	}
}

func TestParseArgsRejectsMalformedPorts(t *testing.T) {
	_, err := ParseArgs([]string{"--interface", "eth0", "--ports", "443,443"})
	if err == nil {
		t.Fatalf("expected parse args to fail")
	}
	if !strings.Contains(err.Error(), "duplicate port") {
		t.Fatalf("expected duplicate port error, got %v", err)
	}
}

func TestParseArgsAllowsJSONOutput(t *testing.T) {
	cfg, err := ParseArgs([]string{"--interface", "eth0", "--output", "json"})
	if err != nil {
		t.Fatalf("parse args: %v", err)
	}
	if cfg.OutputMode != OutputJSON {
		t.Fatalf("expected output mode json, got %s", cfg.OutputMode)
	}
}

func TestParseArgsRejectsUnknownOutput(t *testing.T) {
	_, err := ParseArgs([]string{"--interface", "eth0", "--output", "xml"})
	if err == nil {
		t.Fatalf("expected output validation error")
	}
	if !strings.Contains(err.Error(), "unsupported --output value") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestParseArgsAllowsExistingTLSKeyLogPath(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "keys.log")
	if err := os.WriteFile(path, []byte("# test\n"), 0o644); err != nil {
		t.Fatalf("write keylog: %v", err)
	}

	cfg, err := ParseArgs([]string{"--interface", "eth0", "--tls-keylog", path})
	if err != nil {
		t.Fatalf("parse args: %v", err)
	}
	if cfg.TLSKeyLogPath != path {
		t.Fatalf("unexpected key log path: %s", cfg.TLSKeyLogPath)
	}
}

func TestParseArgsRejectsMissingTLSKeyLogPath(t *testing.T) {
	missingPath := filepath.Join(t.TempDir(), "missing-keys.log")
	_, err := ParseArgs([]string{"--interface", "eth0", "--tls-keylog", missingPath})
	if err == nil {
		t.Fatalf("expected missing keylog path error")
	}
	if !strings.Contains(err.Error(), "invalid --tls-keylog path") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestParseArgsAllowsPCAPWithoutInterface(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "capture.pcap")
	if err := os.WriteFile(path, []byte{0xd4, 0xc3, 0xb2, 0xa1}, 0o644); err != nil {
		t.Fatalf("write pcap: %v", err)
	}

	cfg, err := ParseArgs([]string{"--pcap", path})
	if err != nil {
		t.Fatalf("parse args: %v", err)
	}
	if cfg.PCAPPath != path {
		t.Fatalf("unexpected pcap path: %s", cfg.PCAPPath)
	}
}

func TestParseArgsRejectsMissingInterfaceAndPCAP(t *testing.T) {
	_, err := ParseArgs([]string{})
	if err == nil {
		t.Fatalf("expected required source error")
	}
	if !strings.Contains(err.Error(), "either --interface or --pcap is required") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestParseArgsRejectsMissingPCAPPath(t *testing.T) {
	missingPath := filepath.Join(t.TempDir(), "missing-capture.pcap")
	_, err := ParseArgs([]string{"--pcap", missingPath})
	if err == nil {
		t.Fatalf("expected missing pcap path error")
	}
	if !strings.Contains(err.Error(), "invalid --pcap path") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestParseArgsRejectsInterfaceAndPCAPTogether(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "capture.pcap")
	if err := os.WriteFile(path, []byte{0xd4, 0xc3, 0xb2, 0xa1}, 0o644); err != nil {
		t.Fatalf("write pcap: %v", err)
	}

	_, err := ParseArgs([]string{"--interface", "eth0", "--pcap", path})
	if err == nil {
		t.Fatalf("expected mutual exclusivity error")
	}
	if !strings.Contains(err.Error(), "mutually exclusive") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestParseArgsParsesStatsInterval(t *testing.T) {
	cfg, err := ParseArgs([]string{"--interface", "eth0", "--stats-interval", "2s"})
	if err != nil {
		t.Fatalf("parse args: %v", err)
	}
	if cfg.StatsInterval.String() != "2s" {
		t.Fatalf("unexpected stats interval: %v", cfg.StatsInterval)
	}
}

func TestParseArgsRejectsInvalidStatsInterval(t *testing.T) {
	_, err := ParseArgs([]string{"--interface", "eth0", "--stats-interval", "bad"})
	if err == nil {
		t.Fatalf("expected stats interval parse error")
	}
	if !strings.Contains(err.Error(), "invalid --stats-interval") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestParseArgsRejectsNegativeStatsInterval(t *testing.T) {
	_, err := ParseArgs([]string{"--interface", "eth0", "--stats-interval", "-1s"})
	if err == nil {
		t.Fatalf("expected negative stats interval validation error")
	}
	if !strings.Contains(err.Error(), "--stats-interval must be >= 0") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestParseArgsHelpReturnsFlagErrHelp(t *testing.T) {
	_, err := ParseArgs([]string{"--help"})
	if err == nil {
		t.Fatalf("expected help error")
	}
	if !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("expected flag.ErrHelp, got %v", err)
	}
}
