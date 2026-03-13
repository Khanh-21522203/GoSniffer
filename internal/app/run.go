package app

import (
	"context"
	"fmt"
	"io"
	"os"
	"time"

	"gosniffer/internal/capture"
	"gosniffer/internal/config"
	"gosniffer/internal/filter"
	"gosniffer/internal/model"
	"gosniffer/internal/output"
	"gosniffer/internal/parser"
	"gosniffer/internal/tlsdecrypt"
	"gosniffer/internal/tlsinspect"
)

// Run executes pipeline: capture -> parse -> port-filter -> tls-inspect -> output.
func Run(ctx context.Context, cfg config.Config) error {
	return runWithWriters(ctx, cfg, os.Stdout, os.Stderr)
}

func runWithWriters(ctx context.Context, cfg config.Config, outWriter io.Writer, statsWriter io.Writer) error {
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	stats := &runtimeStats{}
	stopStats := startStatsReporter(runCtx, cfg.StatsInterval, statsWriter, stats)
	defer stopStats()

	formatter, err := selectFormatter(cfg.OutputMode)
	if err != nil {
		return err
	}
	writer, err := output.NewWriter(outWriter, output.WriterConfig{
		FlushEveryEvent: true,
	}, formatter)
	if err != nil {
		return fmt.Errorf("create output writer: %w", err)
	}
	defer writer.Close()

	capturer, err := capture.New(capture.Config{
		InterfaceName: cfg.InterfaceName,
		PCAPPath:      cfg.PCAPPath,
		SnapLen:       cfg.SnapLen,
		Promiscuous:   cfg.Promiscuous,
		ReadTimeout:   cfg.ReadTimeout,
		BufferSizeMB:  cfg.BufferSizeMB,
	})
	if err != nil {
		return fmt.Errorf("init capturer: %w", err)
	}
	defer capturer.Close()

	portMatcher, err := filter.NewPortMatcher(filter.PortFilterConfig{
		AllowedPorts: cfg.Ports,
		MatchMode:    filter.MatchModeAny,
	})
	if err != nil {
		return fmt.Errorf("init port matcher: %w", err)
	}
	flowTable := tlsinspect.NewFlowTable(5*time.Minute, 4096)

	var decryptor *tlsdecrypt.Decryptor
	if cfg.TLSKeyLogPath != "" {
		store, err := tlsdecrypt.LoadKeyLog(cfg.TLSKeyLogPath)
		if err != nil {
			return fmt.Errorf("load tls key log: %w", err)
		}
		decryptor = tlsdecrypt.NewDecryptor(store)
	}

	rawEvents := make(chan model.RawPacketEvent, 512)
	errCh := make(chan error, 1)

	go func() {
		errCh <- capturer.Run(runCtx, rawEvents)
		close(rawEvents)
	}()

	for rawEvent := range rawEvents {
		stats.captured.Add(1)

		enriched := parser.Parse(rawEvent)
		if enriched.ParseStatus == "ok" {
			stats.parsedOK.Add(1)
		} else {
			stats.parseError.Add(1)
		}
		if !portMatcher.Match(enriched) {
			stats.filteredOut.Add(1)
			continue
		}
		stats.passedFilter.Add(1)

		enriched = tlsinspect.Analyze(enriched, flowTable)
		if enriched.TLS != nil {
			stats.tlsDetected.Add(1)
		}
		if decryptor != nil {
			enriched = decryptor.TryDecrypt(enriched, flowTable)
			if enriched.TLS != nil && enriched.TLS.Decryption != nil && enriched.TLS.Decryption.Attempted {
				updateDecryptionStats(stats, enriched.TLS.Decryption.Status)
			}
		} else if enriched.TLS != nil {
			enriched.TLS.Decryption = &model.TLSDecryption{
				Attempted: false,
				Status:    "not_configured",
			}
		}
		if err := writer.WriteEvent(enriched); err != nil {
			return fmt.Errorf("write event: %w", err)
		}
		stats.emitted.Add(1)
	}

	if err := <-errCh; err != nil {
		return fmt.Errorf("capture loop: %w", err)
	}

	return nil
}

func selectFormatter(outputMode string) (output.Formatter, error) {
	switch outputMode {
	case config.OutputText:
		return output.NewTextFormatter(), nil
	case config.OutputJSON:
		return output.NewJSONFormatter(), nil
	default:
		return nil, fmt.Errorf("unsupported output mode: %s", outputMode)
	}
}
