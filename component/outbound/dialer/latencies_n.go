/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package dialer

import (
	"sync"
	"time"
)

type LatenciesN struct {
	N         int
	latencies []time.Duration
	// times[i] is when latencies[i] was probed (zero if unknown, e.g. restored legacy data).
	times         []time.Time
	head          int
	SumNLatencies time.Duration

	mu sync.Mutex
}

type LatenciesNSnapshot struct {
	Latencies     []time.Duration
	Times         []time.Time
	Head          int
	SumNLatencies time.Duration
}

func NewLatenciesN(n int) *LatenciesN {
	return &LatenciesN{
		N:         n,
		latencies: make([]time.Duration, 0, n),
	}
}

// AppendLatency appends a new latency to the back and keep the number in the list. Appending a fixed duration for
// failed or timeout situation is recommended.
//
// It is thread-safe.
func (ln *LatenciesN) AppendLatency(l time.Duration) {
	ln.AppendLatencyAt(l, time.Now())
}

// AppendLatencyAt is AppendLatency with an explicit probe time (used by tests / restores).
func (ln *LatenciesN) AppendLatencyAt(l time.Duration, at time.Time) {
	ln.mu.Lock()
	defer ln.mu.Unlock()

	if len(ln.latencies) >= ln.N {
		ln.SumNLatencies -= ln.latencies[ln.head]
		ln.latencies[ln.head] = l
		// Keep times index-aligned even if a legacy snapshot left them desynced.
		if len(ln.times) != len(ln.latencies) {
			aligned := make([]time.Time, len(ln.latencies))
			copy(aligned, ln.times)
			ln.times = aligned
		}
		ln.times[ln.head] = at
		ln.head = (ln.head + 1) % ln.N
	} else {
		ln.latencies = append(ln.latencies, l)
		ln.times = append(ln.times, at)
	}
	ln.SumNLatencies += l
}

func (ln *LatenciesN) LastLatency() (time.Duration, bool) {
	ln.mu.Lock()
	defer ln.mu.Unlock()
	cnt := len(ln.latencies)
	if cnt == 0 {
		return 0, false
	}
	if cnt < ln.N {
		return ln.latencies[cnt-1], true
	}
	lastIdx := (ln.head + ln.N - 1) % ln.N
	return ln.latencies[lastIdx], true
}

func (ln *LatenciesN) AvgLatency() (time.Duration, bool) {
	ln.mu.Lock()
	defer ln.mu.Unlock()
	cnt := len(ln.latencies)
	if cnt == 0 {
		return 0, false
	}
	return ln.SumNLatencies / time.Duration(cnt), true
}

func (ln *LatenciesN) Len() int {
	ln.mu.Lock()
	defer ln.mu.Unlock()
	return len(ln.latencies)
}

func (ln *LatenciesN) Snapshot() LatenciesNSnapshot {
	ln.mu.Lock()
	defer ln.mu.Unlock()
	return LatenciesNSnapshot{
		Latencies:     append([]time.Duration(nil), ln.latencies...),
		Times:         append([]time.Time(nil), ln.times...),
		Head:          ln.head,
		SumNLatencies: ln.SumNLatencies,
	}
}

func (ln *LatenciesN) Restore(snapshot LatenciesNSnapshot) {
	ln.mu.Lock()
	defer ln.mu.Unlock()
	ln.latencies = append(ln.latencies[:0], snapshot.Latencies...)
	ln.times = append(ln.times[:0], snapshot.Times...)
	// Legacy snapshots may lack per-sample times; pad so indices stay aligned.
	for len(ln.times) < len(ln.latencies) {
		ln.times = append(ln.times, time.Time{})
	}
	if len(ln.times) > len(ln.latencies) {
		ln.times = ln.times[:len(ln.latencies)]
	}
	ln.head = snapshot.Head
	ln.SumNLatencies = snapshot.SumNLatencies
}
