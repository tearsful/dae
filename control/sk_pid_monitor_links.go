/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"fmt"
	"sync"

	stderrors "errors"
)

// skPidMonitorLink is one cgroup attachment owned by the shared bpfObjects set.
type skPidMonitorLink struct {
	name string
	link cgroupAttachment
}

type skPidMonitorLinkEntry struct {
	refs  int
	links []skPidMonitorLink
}

var (
	skPidMonitorLinkMu       sync.Mutex
	skPidMonitorLinkRegistry = map[*bpfObjects]*skPidMonitorLinkEntry{}
)

// attachSkPidMonitorLinks takes a reference on the cgroup links already
// registered for bpf (reused=true), or attaches them via the callback and
// registers the result (reused=false).
//
// bpfObjects survive non-staged reload while each generation has a fresh
// controlPlaneCore with skPidMonitorReady=false. Without refcounting, the
// candidate would AttachCgroup again while the previous generation's links
// are still alive (same failure class as tcp offload EBUSY on trampolines;
// cgroup may EEXIST or silently double-attach depending on kernel path).
func attachSkPidMonitorLinks(bpf *bpfObjects, attach func() ([]skPidMonitorLink, error)) (reused bool, err error) {
	if bpf == nil {
		return false, fmt.Errorf("nil bpf objects")
	}
	skPidMonitorLinkMu.Lock()
	defer skPidMonitorLinkMu.Unlock()
	if entry, ok := skPidMonitorLinkRegistry[bpf]; ok {
		entry.refs++
		return true, nil
	}
	links, err := attach()
	if err != nil {
		return false, err
	}
	skPidMonitorLinkRegistry[bpf] = &skPidMonitorLinkEntry{refs: 1, links: links}
	return false, nil
}

// releaseSkPidMonitorLinks drops one reference taken by attachSkPidMonitorLinks.
// Links are closed once the last referencing generation goes away.
func releaseSkPidMonitorLinks(bpf *bpfObjects) error {
	skPidMonitorLinkMu.Lock()
	entry := skPidMonitorLinkRegistry[bpf]
	if entry == nil {
		skPidMonitorLinkMu.Unlock()
		return nil
	}
	if entry.refs <= 0 {
		// Defensive: a duplicate release after a failed DetachBpfHooks retry
		// must not drive refs negative or close links twice.
		skPidMonitorLinkMu.Unlock()
		return nil
	}
	entry.refs--
	keep := entry.refs > 0
	if !keep {
		delete(skPidMonitorLinkRegistry, bpf)
	}
	links := entry.links
	skPidMonitorLinkMu.Unlock()
	if keep {
		return nil
	}
	var errs []error
	for i := len(links) - 1; i >= 0; i-- {
		l := links[i]
		if l.link == nil {
			continue
		}
		if err := l.link.Close(); err != nil {
			errs = append(errs, fmt.Errorf("cgroup %s detach: %w", l.name, err))
		}
	}
	return stderrors.Join(errs...)
}
