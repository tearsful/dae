/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"sync/atomic"
	"testing"
)

func TestRevertPublishedSharedBpfReloadCandidateNilSafe(t *testing.T) {
	t.Parallel()
	if err := (*ControlPlane)(nil).RevertPublishedSharedBpfReloadCandidate(); err != nil {
		t.Fatalf("nil plane: %v", err)
	}
	if err := (&ControlPlane{}).RevertPublishedSharedBpfReloadCandidate(); err != nil {
		t.Fatalf("empty plane: %v", err)
	}
}

func TestAbandonSharedBpfReloadCandidateNilSafe(t *testing.T) {
	t.Parallel()
	if err := (*ControlPlane)(nil).AbandonSharedBpfReloadCandidate(); err != nil {
		t.Fatalf("nil plane: %v", err)
	}
}

func TestRevertPublishedSharedBpfReloadCandidateRollsBackFlip(t *testing.T) {
	// Serial: mutates process-wide coreFlip.
	prev := atomic.LoadInt32(&coreFlip)
	defer atomic.StoreInt32(&coreFlip, prev)

	atomic.StoreInt32(&coreFlip, 1)
	core := &controlPlaneCore{
		isReload:    true,
		flip:        1,
		flipBase:    0,
		flipPending: false,
	}
	plane := &ControlPlane{core: core}
	if err := plane.RevertPublishedSharedBpfReloadCandidate(); err != nil {
		t.Fatalf("revert: %v", err)
	}
	if got := atomic.LoadInt32(&coreFlip) & 1; got != 0 {
		t.Fatalf("coreFlip=%d, want previous base 0", got)
	}
	if !core.flipPending {
		t.Fatal("expected flipPending after committed flip rollback")
	}
}
