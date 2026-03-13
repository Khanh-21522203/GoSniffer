package app

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"
)

func TestFormatStatsLine(t *testing.T) {
	line := formatStatsLine(statsSnapshot{
		Captured:           10,
		ParsedOK:           9,
		ParseError:         1,
		FilteredOut:        2,
		PassedFilter:       8,
		TLSDetected:        5,
		DecryptAttempted:   4,
		DecryptSuccess:     2,
		DecryptNoSecret:    1,
		DecryptUnsupported: 1,
		DecryptFailed:      0,
		Emitted:            8,
	}, false)

	mustContain := []string{
		"stats ",
		"captured=10",
		"parsed_ok=9",
		"parse_error=1",
		"filtered_out=2",
		"passed_filter=8",
		"tls_detected=5",
		"decrypt_attempted=4",
		"decrypt_success=2",
		"decrypt_no_secret=1",
		"decrypt_unsupported=1",
		"decrypt_failed=0",
		"emitted=8",
	}
	for _, term := range mustContain {
		if !strings.Contains(line, term) {
			t.Fatalf("line missing %q: %s", term, line)
		}
	}
}

func TestUpdateDecryptionStats(t *testing.T) {
	stats := &runtimeStats{}

	updateDecryptionStats(stats, "success")
	updateDecryptionStats(stats, "no_secret")
	updateDecryptionStats(stats, "unsupported_cipher")
	updateDecryptionStats(stats, "failed")
	updateDecryptionStats(stats, "not_application_data")

	s := stats.snapshot()
	if s.DecryptAttempted != 5 {
		t.Fatalf("unexpected attempts: %d", s.DecryptAttempted)
	}
	if s.DecryptSuccess != 1 {
		t.Fatalf("unexpected success count: %d", s.DecryptSuccess)
	}
	if s.DecryptNoSecret != 1 {
		t.Fatalf("unexpected no_secret count: %d", s.DecryptNoSecret)
	}
	if s.DecryptUnsupported != 1 {
		t.Fatalf("unexpected unsupported count: %d", s.DecryptUnsupported)
	}
	if s.DecryptFailed != 2 {
		t.Fatalf("unexpected failed count: %d", s.DecryptFailed)
	}
}

func TestStartStatsReporterWritesFinalSnapshotOnStop(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	stats := &runtimeStats{}
	stats.captured.Add(3)
	stats.emitted.Add(2)

	var buf bytes.Buffer
	stop := startStatsReporter(ctx, 10*time.Millisecond, &buf, stats)
	time.Sleep(15 * time.Millisecond)
	stop()

	output := buf.String()
	if !strings.Contains(output, "stats_final") {
		t.Fatalf("expected final stats output, got: %q", output)
	}
	if !strings.Contains(output, "captured=3") {
		t.Fatalf("expected captured count in output, got: %q", output)
	}
	if !strings.Contains(output, "emitted=2") {
		t.Fatalf("expected emitted count in output, got: %q", output)
	}
}
