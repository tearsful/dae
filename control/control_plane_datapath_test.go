/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	stderrors "errors"
	"slices"
	"testing"

	"github.com/sirupsen/logrus"
)

func TestResetBpfHookDetachForReattachClearsSharedHookReadyFlags(t *testing.T) {
	log := logrus.New()
	core := &controlPlaneCore{log: log, tcHooks: newTCHookSet(log)}
	core.skPidMonitorReady.Store(true)
	core.tcpSockmapOffloadReady.Store(true)
	core.bpfHooksDetached = true
	core.bpfHooksQuiesced = true
	core.bpfHookDetachFuncs = []func() error{func() error { return nil }}

	core.resetBpfHookDetachForReattach()

	if core.skPidMonitorReady.Load() {
		t.Fatal("skPidMonitorReady must clear so restore can re-attach cgroup links")
	}
	if core.tcpSockmapOffloadReady.Load() {
		t.Fatal("tcpSockmapOffloadReady must clear so restore can re-attach offload links")
	}
	if core.bpfHooksDetached || core.bpfHooksQuiesced {
		t.Fatal("detach/quiesce flags must reset for reattach")
	}
	if len(core.bpfHookDetachFuncs) != 0 {
		t.Fatal("stale detach funcs must be dropped before reattach")
	}
	if core.tcHooks == nil || core.tcHooks.isClosed() {
		t.Fatal("reattach requires an open HookSet")
	}
}

func TestCommitPreparedBpfHookFlipDetachesPartialBindings(t *testing.T) {
	core := &controlPlaneCore{log: logrus.New()}
	plane := &ControlPlane{core: core}
	wantErr := stderrors.New("injected interface attach failure")
	var detachOrder []string

	err := plane.commitPreparedBpfHookFlip(func() error {
		if !core.addBpfHookDetach(func() error {
			detachOrder = append(detachOrder, "first")
			return nil
		}) {
			t.Fatal("first candidate hook was rejected before quiesce")
		}
		if !core.addBpfHookDetach(func() error {
			detachOrder = append(detachOrder, "second")
			return nil
		}) {
			t.Fatal("second candidate hook was rejected before quiesce")
		}
		return wantErr
	})
	if !stderrors.Is(err, wantErr) {
		t.Fatalf("commit error = %v, want injected failure", err)
	}
	if want := []string{"second", "first"}; !slices.Equal(detachOrder, want) {
		t.Fatalf("detach order = %v, want %v", detachOrder, want)
	}

	core.bpfHookMu.Lock()
	quiesced := core.bpfHooksQuiesced
	detached := core.bpfHooksDetached
	remaining := len(core.bpfHookDetachFuncs)
	core.bpfHookMu.Unlock()
	if !quiesced || !detached || remaining != 0 {
		t.Fatalf("partial hook cleanup: quiesced=%t detached=%t remaining=%d", quiesced, detached, remaining)
	}
}
