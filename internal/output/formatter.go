package output

import "gosniffer/internal/model"

// Formatter serializes a canonical event into one output line.
type Formatter interface {
	Format(e model.EnrichedPacketEvent) ([]byte, error)
}
