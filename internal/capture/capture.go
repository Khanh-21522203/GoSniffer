package capture

import "context"

import "gosniffer/internal/model"

// Capturer reads raw packets from the operating system capture interface.
type Capturer interface {
	Run(ctx context.Context, out chan<- model.RawPacketEvent) error
	Close() error
}
