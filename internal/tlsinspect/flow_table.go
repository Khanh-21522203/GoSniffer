package tlsinspect

import (
	"fmt"
	"sync"
	"time"
)

const (
	defaultTTL        = 5 * time.Minute
	defaultMaxEntries = 4096
)

// FlowKey identifies a bidirectional TCP flow with canonical endpoint ordering.
type FlowKey struct {
	AIP   string
	APort uint16
	BIP   string
	BPort uint16
}

// FlowState keeps minimal handshake context per flow.
type FlowState struct {
	LastSeenUnixNano int64
	ClientRandomHex  string
	ServerRandomHex  string
	CipherSuite      string
	SeenClientHello  bool
	SeenServerHello  bool
	ClientEndpoint   string
	ServerEndpoint   string
}

// FlowTable stores bounded flow state and evicts stale entries.
type FlowTable struct {
	mu         sync.Mutex
	entries    map[FlowKey]*FlowState
	ttl        time.Duration
	maxEntries int
}

func NewFlowTable(ttl time.Duration, maxEntries int) *FlowTable {
	if ttl <= 0 {
		ttl = defaultTTL
	}
	if maxEntries <= 0 {
		maxEntries = defaultMaxEntries
	}
	return &FlowTable{
		entries:    make(map[FlowKey]*FlowState),
		ttl:        ttl,
		maxEntries: maxEntries,
	}
}

func NewFlowKey(srcIP string, srcPort uint16, dstIP string, dstPort uint16) FlowKey {
	a := endpoint{ip: srcIP, port: srcPort}
	b := endpoint{ip: dstIP, port: dstPort}
	if endpointLess(b, a) {
		a, b = b, a
	}
	return FlowKey{AIP: a.ip, APort: a.port, BIP: b.ip, BPort: b.port}
}

func (t *FlowTable) UpdateClientHello(srcIP string, srcPort uint16, dstIP string, dstPort uint16, clientRandomHex string, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()

	t.evictLocked(now)
	st := t.getOrCreateLocked(NewFlowKey(srcIP, srcPort, dstIP, dstPort), now)
	st.LastSeenUnixNano = now.UnixNano()
	st.SeenClientHello = true
	st.ClientRandomHex = clientRandomHex
	st.ClientEndpoint = endpointString(srcIP, srcPort)
	st.ServerEndpoint = endpointString(dstIP, dstPort)
}

func (t *FlowTable) UpdateServerHello(srcIP string, srcPort uint16, dstIP string, dstPort uint16, serverRandomHex string, cipherSuite string, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()

	t.evictLocked(now)
	st := t.getOrCreateLocked(NewFlowKey(srcIP, srcPort, dstIP, dstPort), now)
	st.LastSeenUnixNano = now.UnixNano()
	st.SeenServerHello = true
	st.ServerRandomHex = serverRandomHex
	if cipherSuite != "" {
		st.CipherSuite = cipherSuite
	}
}

func (t *FlowTable) Get(key FlowKey) (FlowState, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()

	st, ok := t.entries[key]
	if !ok {
		return FlowState{}, false
	}
	return *st, true
}

func (t *FlowTable) getOrCreateLocked(key FlowKey, now time.Time) *FlowState {
	if st, ok := t.entries[key]; ok {
		return st
	}
	if len(t.entries) >= t.maxEntries {
		t.evictOldestLocked()
	}
	st := &FlowState{LastSeenUnixNano: now.UnixNano()}
	t.entries[key] = st
	return st
}

func (t *FlowTable) evictLocked(now time.Time) {
	expireBefore := now.Add(-t.ttl).UnixNano()
	for k, st := range t.entries {
		if st.LastSeenUnixNano < expireBefore {
			delete(t.entries, k)
		}
	}
}

func (t *FlowTable) evictOldestLocked() {
	if len(t.entries) == 0 {
		return
	}
	var oldestKey FlowKey
	oldestNano := int64(^uint64(0) >> 1)
	for k, st := range t.entries {
		if st.LastSeenUnixNano < oldestNano {
			oldestNano = st.LastSeenUnixNano
			oldestKey = k
		}
	}
	delete(t.entries, oldestKey)
}

type endpoint struct {
	ip   string
	port uint16
}

func endpointLess(a endpoint, b endpoint) bool {
	if a.ip == b.ip {
		return a.port < b.port
	}
	return a.ip < b.ip
}

func endpointString(ip string, port uint16) string {
	return fmt.Sprintf("%s:%d", ip, port)
}
