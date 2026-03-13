package filter

import (
	"fmt"
	"sync/atomic"

	"gosniffer/internal/model"
)

const (
	MatchModeAny = "any"
	MatchModeSrc = "src"
	MatchModeDst = "dst"
)

// PortFilterConfig configures transport port filtering behavior.
type PortFilterConfig struct {
	AllowedPorts []uint16
	MatchMode    string
}

// PortFilterStats tracks filtering outcomes for runtime observability.
type PortFilterStats struct {
	PacketsSeen          uint64
	PacketsMatched       uint64
	PacketsDroppedByPort uint64
}

// PortMatcher filters parsed events by configured source/destination ports.
type PortMatcher struct {
	allowed map[uint16]struct{}
	mode    string

	packetsSeen          atomic.Uint64
	packetsMatched       atomic.Uint64
	packetsDroppedByPort atomic.Uint64
}

func NewPortMatcher(cfg PortFilterConfig) (*PortMatcher, error) {
	mode := cfg.MatchMode
	if mode == "" {
		mode = MatchModeAny
	}
	if mode != MatchModeAny && mode != MatchModeSrc && mode != MatchModeDst {
		return nil, fmt.Errorf("unsupported match mode %q", mode)
	}

	allowed := make(map[uint16]struct{}, len(cfg.AllowedPorts))
	for _, p := range cfg.AllowedPorts {
		allowed[p] = struct{}{}
	}

	return &PortMatcher{
		allowed: allowed,
		mode:    mode,
	}, nil
}

// Match returns true if an event should continue in the pipeline.
func (m *PortMatcher) Match(e model.EnrichedPacketEvent) bool {
	m.packetsSeen.Add(1)

	if len(m.allowed) == 0 {
		m.packetsMatched.Add(1)
		return true
	}

	if e.TransportProtocol != "tcp" && e.TransportProtocol != "udp" {
		m.packetsDroppedByPort.Add(1)
		return false
	}

	_, srcAllowed := m.allowed[e.SrcPort]
	_, dstAllowed := m.allowed[e.DstPort]

	var matched bool
	switch m.mode {
	case MatchModeSrc:
		matched = srcAllowed
	case MatchModeDst:
		matched = dstAllowed
	default:
		matched = srcAllowed || dstAllowed
	}

	if matched {
		m.packetsMatched.Add(1)
		return true
	}

	m.packetsDroppedByPort.Add(1)
	return false
}

func (m *PortMatcher) Stats() PortFilterStats {
	return PortFilterStats{
		PacketsSeen:          m.packetsSeen.Load(),
		PacketsMatched:       m.packetsMatched.Load(),
		PacketsDroppedByPort: m.packetsDroppedByPort.Load(),
	}
}
