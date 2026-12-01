/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"errors"
	"testing"
)

func TestSkPidMonitorLinksReuseAcrossGenerations(t *testing.T) {
	bpf := &bpfObjects{}
	var closes int
	attachCalls := 0
	attach := func() ([]skPidMonitorLink, error) {
		attachCalls++
		return []skPidMonitorLink{
			{name: "sock_create", link: countingCloser{&closes}},
			{name: "connect4", link: countingCloser{&closes}},
		}, nil
	}

	reused, err := attachSkPidMonitorLinks(bpf, attach)
	if err != nil {
		t.Fatalf("first attach: %v", err)
	}
	if reused {
		t.Fatal("first attach must not report reuse")
	}
	reused, err = attachSkPidMonitorLinks(bpf, attach)
	if err != nil {
		t.Fatalf("second attach: %v", err)
	}
	if !reused {
		t.Fatal("second attach for the same bpfObjects must reuse")
	}
	if attachCalls != 1 {
		t.Fatalf("attach callback ran %d times, want 1", attachCalls)
	}

	if err := releaseSkPidMonitorLinks(bpf); err != nil {
		t.Fatalf("release while still referenced: %v", err)
	}
	if closes != 0 {
		t.Fatalf("links closed while a generation still holds them: closes=%d", closes)
	}
	if err := releaseSkPidMonitorLinks(bpf); err != nil {
		t.Fatalf("final release: %v", err)
	}
	if closes != 2 {
		t.Fatalf("final release closed %d links, want 2", closes)
	}

	reused, err = attachSkPidMonitorLinks(bpf, attach)
	if err != nil {
		t.Fatalf("attach after full release: %v", err)
	}
	if reused || attachCalls != 2 {
		t.Fatalf("after full release attachCalls=%d reused=%v, want 2/false", attachCalls, reused)
	}
	_ = releaseSkPidMonitorLinks(bpf)
}

func TestSkPidMonitorLinksFailedAttachNotRegistered(t *testing.T) {
	bpf := &bpfObjects{}
	_, err := attachSkPidMonitorLinks(bpf, func() ([]skPidMonitorLink, error) {
		return nil, errors.New("attach rejected")
	})
	if err == nil {
		t.Fatal("expected error")
	}
	if err := releaseSkPidMonitorLinks(bpf); err != nil {
		t.Fatalf("release after failed attach: %v", err)
	}

	skPidMonitorLinkMu.Lock()
	_, registered := skPidMonitorLinkRegistry[bpf]
	skPidMonitorLinkMu.Unlock()
	if registered {
		t.Fatal("failed attach must not register links")
	}
}
