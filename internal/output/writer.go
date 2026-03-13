package output

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"

	"gosniffer/internal/model"
)

var errWriterClosed = errors.New("writer is closed")

// WriterConfig controls event emission behavior.
type WriterConfig struct {
	FlushEveryEvent bool
}

// EventWriter emits enriched events to a sink.
type EventWriter interface {
	WriteEvent(e model.EnrichedPacketEvent) error
	Close() error
}

type writer struct {
	mu              sync.Mutex
	buf             *bufio.Writer
	formatter       Formatter
	flushEveryEvent bool
	closed          bool
}

func NewStdoutWriter(cfg WriterConfig, formatter Formatter) (EventWriter, error) {
	return NewWriter(os.Stdout, cfg, formatter)
}

func NewWriter(w io.Writer, cfg WriterConfig, formatter Formatter) (EventWriter, error) {
	if formatter == nil {
		return nil, errors.New("formatter is required")
	}
	if w == nil {
		return nil, errors.New("writer is required")
	}

	return &writer{
		buf:             bufio.NewWriter(w),
		formatter:       formatter,
		flushEveryEvent: cfg.FlushEveryEvent,
	}, nil
}

func (w *writer) WriteEvent(e model.EnrichedPacketEvent) error {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.closed {
		return errWriterClosed
	}

	line, err := w.formatter.Format(e)
	if err != nil {
		return fmt.Errorf("format event: %w", err)
	}

	if _, err := w.buf.Write(line); err != nil {
		return fmt.Errorf("write event: %w", err)
	}
	if err := w.buf.WriteByte('\n'); err != nil {
		return fmt.Errorf("write newline: %w", err)
	}
	if w.flushEveryEvent {
		if err := w.buf.Flush(); err != nil {
			return fmt.Errorf("flush output: %w", err)
		}
	}

	return nil
}

func (w *writer) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.closed {
		return nil
	}
	w.closed = true

	if err := w.buf.Flush(); err != nil {
		return fmt.Errorf("flush output: %w", err)
	}

	return nil
}
