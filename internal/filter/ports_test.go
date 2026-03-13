package filter

import (
	"testing"

	"gosniffer/internal/model"
)

func TestMatchWithEmptyPortsAllowsAll(t *testing.T) {
	m, err := NewPortMatcher(PortFilterConfig{})
	if err != nil {
		t.Fatalf("new matcher: %v", err)
	}

	e := model.EnrichedPacketEvent{TransportProtocol: "other"}
	if !m.Match(e) {
		t.Fatalf("expected match when no ports configured")
	}

	stats := m.Stats()
	if stats.PacketsSeen != 1 || stats.PacketsMatched != 1 || stats.PacketsDroppedByPort != 0 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
}

func TestMatchAnyModeBySourceOrDestination(t *testing.T) {
	m, err := NewPortMatcher(PortFilterConfig{AllowedPorts: []uint16{443, 53}})
	if err != nil {
		t.Fatalf("new matcher: %v", err)
	}

	if !m.Match(model.EnrichedPacketEvent{TransportProtocol: "tcp", SrcPort: 443, DstPort: 50000}) {
		t.Fatalf("expected src port to match")
	}
	if !m.Match(model.EnrichedPacketEvent{TransportProtocol: "udp", SrcPort: 53000, DstPort: 53}) {
		t.Fatalf("expected dst port to match")
	}
	if m.Match(model.EnrichedPacketEvent{TransportProtocol: "tcp", SrcPort: 80, DstPort: 81}) {
		t.Fatalf("expected packet to be dropped by port filter")
	}
}

func TestMatchDropsNonTransportWhenFilterActive(t *testing.T) {
	m, err := NewPortMatcher(PortFilterConfig{AllowedPorts: []uint16{443}})
	if err != nil {
		t.Fatalf("new matcher: %v", err)
	}

	if m.Match(model.EnrichedPacketEvent{TransportProtocol: "other"}) {
		t.Fatalf("expected non-tcp/udp packet to be dropped when filter active")
	}

	stats := m.Stats()
	if stats.PacketsDroppedByPort != 1 {
		t.Fatalf("expected dropped counter to be 1, got %d", stats.PacketsDroppedByPort)
	}
}

func TestNewPortMatcherRejectsInvalidMode(t *testing.T) {
	if _, err := NewPortMatcher(PortFilterConfig{MatchMode: "weird"}); err == nil {
		t.Fatalf("expected invalid mode error")
	}
}
