package app

import (
	"context"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"
)

type runtimeStats struct {
	captured           atomic.Uint64
	parsedOK           atomic.Uint64
	parseError         atomic.Uint64
	filteredOut        atomic.Uint64
	passedFilter       atomic.Uint64
	tlsDetected        atomic.Uint64
	decryptAttempted   atomic.Uint64
	decryptSuccess     atomic.Uint64
	decryptNoSecret    atomic.Uint64
	decryptUnsupported atomic.Uint64
	decryptFailed      atomic.Uint64
	emitted            atomic.Uint64
}

type statsSnapshot struct {
	Captured           uint64
	ParsedOK           uint64
	ParseError         uint64
	FilteredOut        uint64
	PassedFilter       uint64
	TLSDetected        uint64
	DecryptAttempted   uint64
	DecryptSuccess     uint64
	DecryptNoSecret    uint64
	DecryptUnsupported uint64
	DecryptFailed      uint64
	Emitted            uint64
}

func (s *runtimeStats) snapshot() statsSnapshot {
	return statsSnapshot{
		Captured:           s.captured.Load(),
		ParsedOK:           s.parsedOK.Load(),
		ParseError:         s.parseError.Load(),
		FilteredOut:        s.filteredOut.Load(),
		PassedFilter:       s.passedFilter.Load(),
		TLSDetected:        s.tlsDetected.Load(),
		DecryptAttempted:   s.decryptAttempted.Load(),
		DecryptSuccess:     s.decryptSuccess.Load(),
		DecryptNoSecret:    s.decryptNoSecret.Load(),
		DecryptUnsupported: s.decryptUnsupported.Load(),
		DecryptFailed:      s.decryptFailed.Load(),
		Emitted:            s.emitted.Load(),
	}
}

func formatStatsLine(s statsSnapshot, final bool) string {
	prefix := "stats"
	if final {
		prefix = "stats_final"
	}
	return fmt.Sprintf(
		"%s captured=%d parsed_ok=%d parse_error=%d filtered_out=%d passed_filter=%d tls_detected=%d decrypt_attempted=%d decrypt_success=%d decrypt_no_secret=%d decrypt_unsupported=%d decrypt_failed=%d emitted=%d",
		prefix,
		s.Captured,
		s.ParsedOK,
		s.ParseError,
		s.FilteredOut,
		s.PassedFilter,
		s.TLSDetected,
		s.DecryptAttempted,
		s.DecryptSuccess,
		s.DecryptNoSecret,
		s.DecryptUnsupported,
		s.DecryptFailed,
		s.Emitted,
	)
}

func startStatsReporter(ctx context.Context, interval time.Duration, w io.Writer, stats *runtimeStats) func() {
	if interval <= 0 || w == nil || stats == nil {
		return func() {}
	}

	reportCtx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Add(1)

	go func() {
		defer wg.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()

		for {
			select {
			case <-reportCtx.Done():
				_, _ = fmt.Fprintln(w, formatStatsLine(stats.snapshot(), true))
				return
			case <-ticker.C:
				_, _ = fmt.Fprintln(w, formatStatsLine(stats.snapshot(), false))
			}
		}
	}()

	return func() {
		cancel()
		wg.Wait()
	}
}

func updateDecryptionStats(stats *runtimeStats, status string) {
	if stats == nil {
		return
	}

	stats.decryptAttempted.Add(1)
	switch status {
	case "success":
		stats.decryptSuccess.Add(1)
	case "no_secret":
		stats.decryptNoSecret.Add(1)
	case "unsupported_cipher":
		stats.decryptUnsupported.Add(1)
	default:
		stats.decryptFailed.Add(1)
	}
}
