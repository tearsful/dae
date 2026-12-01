/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	stderrors "errors"
	"fmt"
	"maps"
	"sort"
	"strings"
	"sync"

	"github.com/cilium/ebpf"
	ciliumLink "github.com/cilium/ebpf/link"
	"github.com/sirupsen/logrus"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

type tcHookScope string

const (
	tcHookScopeHost tcHookScope = "host"
	tcHookScopeDae  tcHookScope = "dae"
)

type tcHookDirection uint8

const (
	tcHookIngress tcHookDirection = iota
	tcHookEgress
)

type tcHookGroupKey struct {
	scope     tcHookScope
	ifindex   int
	direction tcHookDirection
}

type tcHookKey struct {
	group    tcHookGroupKey
	priority uint16
}

type tcHookSpec struct {
	Scope     tcHookScope
	Ifindex   int
	Ifname    string
	Direction tcHookDirection
	Priority  uint16
	Handle    uint32
	Name      string
	Program   *ebpf.Program
	Run       func(func() error) error
	// Optional marks a best-effort hook (the direct-traffic observer). An
	// attach/update/detach failure is reported to OnError and skipped; it must
	// not fail the transaction that carries the mandatory forwarding hooks.
	Optional bool
	OnError  func(error)
}

func (s tcHookSpec) key() tcHookKey {
	return tcHookKey{
		group: tcHookGroupKey{
			scope:     s.Scope,
			ifindex:   s.Ifindex,
			direction: s.Direction,
		},
		priority: s.Priority,
	}
}

func (s tcHookSpec) validate() error {
	if s.Scope == "" {
		return fmt.Errorf("missing TC hook scope")
	}
	if s.Ifindex <= 0 {
		return fmt.Errorf("invalid TC hook ifindex %d", s.Ifindex)
	}
	if s.Direction != tcHookIngress && s.Direction != tcHookEgress {
		return fmt.Errorf("invalid TC hook direction %d", s.Direction)
	}
	if s.Priority == 0 {
		return fmt.Errorf("invalid TC hook priority 0")
	}
	if s.Program == nil {
		return fmt.Errorf("missing TC hook program")
	}
	return nil
}

func (s tcHookSpec) parent() uint32 {
	if s.Direction == tcHookIngress {
		return netlink.HANDLE_MIN_INGRESS
	}
	return netlink.HANDLE_MIN_EGRESS
}

func (s tcHookSpec) attachType() ebpf.AttachType {
	if s.Direction == tcHookIngress {
		return ebpf.AttachTCXIngress
	}
	return ebpf.AttachTCXEgress
}

func (s tcHookSpec) filter() *netlink.BpfFilter {
	return &netlink.BpfFilter{
		FilterAttrs: netlink.FilterAttrs{
			LinkIndex: s.Ifindex,
			Parent:    s.parent(),
			Handle:    s.Handle,
			Protocol:  unix.ETH_P_ALL,
			Priority:  s.Priority,
		},
		Fd:           s.Program.FD(),
		Name:         s.Name,
		DirectAction: true,
	}
}

func (s tcHookSpec) run(operation func() error) error {
	if s.Run == nil {
		return operation()
	}
	return s.Run(operation)
}

type tcxHookAttachment interface {
	Update(*ebpf.Program) error
	Close() error
}

type realTCXHookAttachment struct {
	link ciliumLink.Link
}

func (a *realTCXHookAttachment) Update(program *ebpf.Program) error {
	return a.link.Update(program)
}

func (a *realTCXHookAttachment) Close() error {
	return a.link.Close()
}

type tcxHookPosition struct {
	head   bool
	before tcxHookAttachment
	after  tcxHookAttachment
}

type tcHookBackend struct {
	classicFiltersPresent func(tcHookSpec) (bool, error)
	attachTCX             func(tcHookSpec, tcxHookPosition) (tcxHookAttachment, error)
	replaceClassic        func(tcHookSpec) error
	deleteClassic         func(tcHookSpec) error
}

func newRealTCHookBackend() tcHookBackend {
	return tcHookBackend{
		classicFiltersPresent: func(spec tcHookSpec) (present bool, err error) {
			err = spec.run(func() error {
				filters, listErr := netlink.FilterList(
					&tcHookNetlinkLink{attrs: netlink.LinkAttrs{Index: spec.Ifindex, Name: spec.Ifname}},
					spec.parent(),
				)
				if listErr != nil {
					if stderrors.Is(listErr, unix.ENOENT) || stderrors.Is(listErr, unix.ESRCH) || stderrors.Is(listErr, unix.ENODEV) {
						return nil
					}
					return listErr
				}
				present = len(filters) != 0
				return nil
			})
			return present, err
		},
		attachTCX: func(spec tcHookSpec, position tcxHookPosition) (tcxHookAttachment, error) {
			opts := ciliumLink.TCXOptions{
				Interface: spec.Ifindex,
				Program:   spec.Program,
				Attach:    spec.attachType(),
			}
			switch {
			case position.head:
				opts.Anchor = ciliumLink.Head()
			case position.before != nil:
				anchor, ok := position.before.(*realTCXHookAttachment)
				if !ok {
					return nil, fmt.Errorf("invalid TCX before anchor %T", position.before)
				}
				opts.Anchor = ciliumLink.BeforeLink(anchor.link)
			case position.after != nil:
				anchor, ok := position.after.(*realTCXHookAttachment)
				if !ok {
					return nil, fmt.Errorf("invalid TCX after anchor %T", position.after)
				}
				opts.Anchor = ciliumLink.AfterLink(anchor.link)
			}
			var attached ciliumLink.Link
			err := spec.run(func() error {
				var err error
				attached, err = ciliumLink.AttachTCX(opts)
				if err == nil || !isTCXAttachExists(err) {
					return err
				}
				// Wing's non-staged reload leaves the previous HookSet's TCX
				// link fd alive while a candidate tries to Attach again.
				// Netkit/dae0peer often allows only one TCX program, so Head()
				// returns EEXIST. ReplaceProgramByID still creates a *new*
				// link and can also EEXIST while the old link owns the slot.
				// Prefer updating or detaching the orphan link by ID first.
				attached, err = reclaimOrphanTCXAttachment(spec, opts, err)
				return err
			})
			if err != nil {
				return nil, err
			}
			return &realTCXHookAttachment{link: attached}, nil
		},
		replaceClassic: func(spec tcHookSpec) error {
			return spec.run(func() error {
				return netlink.FilterReplace(spec.filter())
			})
		},
		deleteClassic: func(spec tcHookSpec) error {
			return spec.run(func() error {
				return deleteTCFiltersByHandle(
					&tcHookNetlinkLink{attrs: netlink.LinkAttrs{Index: spec.Ifindex, Name: spec.Ifname}},
					spec.parent(),
					spec.Handle,
				)
			})
		},
	}
}

// tcHookNetlinkLink supplies the stable attributes needed by FilterList. The
// kernel lookup is by ifindex, so retaining a netlink.Link implementation from a
// deleted interface would only preserve stale userspace metadata.
type tcHookNetlinkLink struct {
	attrs netlink.LinkAttrs
}

func (l *tcHookNetlinkLink) Attrs() *netlink.LinkAttrs { return &l.attrs }
func (l *tcHookNetlinkLink) Type() string              { return "tc-hook" }

type tcHookMode uint8

const (
	tcHookModeUnknown tcHookMode = iota
	tcHookModeTCX
	tcHookModeClassic
)

type tcHookEntry struct {
	spec tcHookSpec
	tcx  tcxHookAttachment
}

type tcHookGroup struct {
	mode    tcHookMode
	entries map[uint16]*tcHookEntry
}

type tcHookTransaction struct {
	before      map[tcHookKey]tcHookSpec
	beforeModes map[tcHookGroupKey]tcHookMode
	desired     map[tcHookKey]tcHookSpec
	committed   bool
	// partial records that commit() applied part of the desired state and
	// its internal restore attempt also failed: kernel TC state no longer
	// matches `before`, so rollback/abort must re-apply the snapshot
	// instead of discarding the transaction (and the only record of the
	// pre-transaction state) without restoring it.
	partial bool
}

// tcHookSet owns every TC attachment for one active datapath generation. Its
// transaction Interface hides TCX links, classic filters, ordering, rollback,
// and namespace switching from reload orchestration.
type tcHookSet struct {
	mu      sync.Mutex
	log     *logrus.Logger
	backend tcHookBackend
	groups  map[tcHookGroupKey]*tcHookGroup
	txn     *tcHookTransaction
	closed  bool
}

func isTCXAttachExists(err error) bool {
	if err == nil {
		return false
	}
	if stderrors.Is(err, unix.EEXIST) {
		return true
	}
	// cilium/ebpf wraps the syscall as "attach tcx link: file exists".
	return strings.Contains(strings.ToLower(err.Error()), "file exists")
}

// reclaimOrphanTCXAttachment recovers from AttachTCX EEXIST by taking over or
// clearing dae-owned orphans, then attaching again.
func reclaimOrphanTCXAttachment(spec tcHookSpec, opts ciliumLink.TCXOptions, existErr error) (ciliumLink.Link, error) {
	fullyOwned := fullyOwnedTCXInterface(spec.Ifname)
	result, err := ciliumLink.QueryPrograms(ciliumLink.QueryOptions{
		Target: spec.Ifindex,
		Attach: spec.attachType(),
	})
	if err != nil {
		return nil, fmt.Errorf("%w (query TCX orphans at ifindex=%d: %v)", existErr, spec.Ifindex, err)
	}

	var targets []tcxAttachedProgram
	if result != nil {
		targets = selectReplaceableTCXPrograms(result.Programs, spec.Name, fullyOwned)
	}

	var updateErrs []error
	// 1) Prefer bpf_link_update on an existing link fd — works even when the
	// previous HookSet still holds another fd to the same link.
	for _, target := range targets {
		linkID, ok := target.LinkID()
		if !ok || linkID == 0 {
			continue
		}
		oldLink, err := ciliumLink.NewFromID(linkID)
		if err != nil {
			updateErrs = append(updateErrs, fmt.Errorf("link %d: %w", linkID, err))
			continue
		}
		if err := oldLink.Update(spec.Program); err != nil {
			_ = oldLink.Close()
			updateErrs = append(updateErrs, fmt.Errorf("update link %d: %w", linkID, err))
			continue
		}
		return oldLink, nil
	}

	// 2) Explicitly detach dae-family orphan links (QueryPrograms LinkID path).
	var detachErrs []error
	detached := 0
	for _, target := range targets {
		linkID, ok := target.LinkID()
		if !ok || linkID == 0 {
			continue
		}
		oldLink, err := ciliumLink.NewFromID(linkID)
		if err != nil {
			detachErrs = append(detachErrs, fmt.Errorf("link %d: %w", linkID, err))
			continue
		}
		if err := oldLink.Detach(); err != nil && !stderrors.Is(err, ciliumLink.ErrNotSupported) {
			_ = oldLink.Close()
			detachErrs = append(detachErrs, fmt.Errorf("detach link %d: %w", linkID, err))
			continue
		}
		_ = oldLink.Close()
		detached++
	}

	// 2b) Kernels that omit link IDs from BPF_PROG_QUERY, or EEXIST with an
	// empty query result on fully-owned netkit slots: walk every bpf_link.
	// Always sweep for fully-owned ifaces even if Query detach already ran —
	// some orphans are invisible to BPF_PROG_QUERY.
	if fullyOwned || (detached == 0 && len(targets) > 0) {
		n, err := detachTCXLinksByIfindex(spec.Ifindex, fullyOwned)
		if err != nil {
			detachErrs = append(detachErrs, err)
		}
		detached += n
	}
	if detached > 0 {
		attached, err := ciliumLink.AttachTCX(opts)
		if err == nil {
			return attached, nil
		}
		existErr = err
	}

	// 3) ReplaceProgramByID (creates a new link over a prog id).
	for _, target := range targets {
		retry := opts
		retry.Anchor = ciliumLink.ReplaceProgramByID(target.ID)
		attached, err := ciliumLink.AttachTCX(retry)
		if err == nil {
			return attached, nil
		}
		existErr = err
	}

	// 4) Head() is what triggered EEXIST; try default attach / Tail after the
	// slot was cleared or replaced. Some netkit builds reject a second Head.
	for _, anchor := range []ciliumLink.Anchor{nil, ciliumLink.Tail()} {
		retry := opts
		retry.Anchor = anchor
		attached, err := ciliumLink.AttachTCX(retry)
		if err == nil {
			return attached, nil
		}
		existErr = err
	}

	if result == nil || len(result.Programs) == 0 {
		return nil, fmt.Errorf("%w (EEXIST but QueryPrograms returned no TCX programs at ifindex=%d want=%q update=%v detach=%v detached=%d)", existErr, spec.Ifindex, spec.Name, stderrors.Join(updateErrs...), stderrors.Join(detachErrs...), detached)
	}
	if len(targets) == 0 {
		return nil, fmt.Errorf("%w (no replaceable dae/tproxy TCX orphan at ifindex=%d attach=%v want=%q programs=%d)", existErr, spec.Ifindex, spec.attachType(), spec.Name, len(result.Programs))
	}
	return nil, fmt.Errorf("%w (reclaim exhausted at ifindex=%d want=%q update=%v detach=%v detached=%d)", existErr, spec.Ifindex, spec.Name, stderrors.Join(updateErrs...), stderrors.Join(detachErrs...), detached)
}

// fullyOwnedTCXInterface reports interfaces whose TCX slot is exclusively
// managed by dae (dae0 / dae0peer). A sole third-party program there is still
// safe to replace because nothing else should attach in daens.
func fullyOwnedTCXInterface(ifname string) bool {
	switch ifname {
	case HostVethName, NsVethName:
		return true
	default:
		return false
	}
}

// purgeFullyOwnedTCXOrphans detaches dae-family TCX links on dae0/dae0peer that
// are no longer tracked by a HookSet. Safe to call after Release closes the
// previous set; errors are aggregated and non-fatal for the caller.
func purgeFullyOwnedTCXOrphans(log *logrus.Logger) error {
	ns := GetDaeNetns()
	if ns == nil {
		return nil
	}
	var errs []error
	if dae0 := ns.Dae0(); dae0 != nil {
		if err := purgeTCXOrphansOnInterface(dae0.Attrs().Index, HostVethName); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", HostVethName, err))
		}
	}
	if peer := ns.Dae0Peer(); peer != nil {
		ifindex := peer.Attrs().Index
		err := ns.WithRequired("purge dae0peer TCX orphans", func() error {
			return purgeTCXOrphansOnInterface(ifindex, NsVethName)
		})
		if err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) > 0 && log != nil {
		log.WithError(stderrors.Join(errs...)).Warnln("Failed to purge fully-owned TCX orphans on dae0/dae0peer")
	}
	return stderrors.Join(errs...)
}

func purgeTCXOrphansOnInterface(ifindex int, ifname string) error {
	var errs []error
	for _, attach := range []ebpf.AttachType{ebpf.AttachTCXIngress, ebpf.AttachTCXEgress} {
		result, err := ciliumLink.QueryPrograms(ciliumLink.QueryOptions{
			Target: ifindex,
			Attach: attach,
		})
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if result == nil || len(result.Programs) == 0 {
			continue
		}
		targets := selectReplaceableTCXPrograms(result.Programs, "", true)
		for _, target := range targets {
			linkID, ok := target.LinkID()
			if !ok || linkID == 0 {
				continue
			}
			oldLink, err := ciliumLink.NewFromID(linkID)
			if err != nil {
				errs = append(errs, fmt.Errorf("link %d on %s: %w", linkID, ifname, err))
				continue
			}
			if err := oldLink.Detach(); err != nil && !stderrors.Is(err, ciliumLink.ErrNotSupported) {
				_ = oldLink.Close()
				errs = append(errs, fmt.Errorf("detach link %d on %s: %w", linkID, ifname, err))
				continue
			}
			_ = oldLink.Close()
		}
	}
	// Always run the iterator sweep on fully-owned interfaces: QueryPrograms
	// may omit link IDs, and netkit leftovers can sit outside the prog query.
	if _, err := detachTCXLinksByIfindex(ifindex, true); err != nil {
		errs = append(errs, err)
	}
	return stderrors.Join(errs...)
}

// detachTCXLinksByIfindex walks every bpf_link and detaches TCX/Netkit links
// whose ifindex matches. The iterator is process-global while ifindex is only
// unique inside a netns, so we never detach a named third-party program on a
// coincidental ifindex collision. fullyOwned only permits unnamed (Info failed)
// programs; named links must still look like dae/tproxy.
func detachTCXLinksByIfindex(ifindex int, fullyOwned bool) (int, error) {
	it := &ciliumLink.Iterator{}
	defer it.Close()
	detached := 0
	var errs []error
	for it.Next() {
		info, err := it.Link.Info()
		if err != nil {
			continue
		}
		match := false
		if tcx := info.TCX(); tcx != nil && int(tcx.Ifindex) == ifindex {
			match = true
		}
		if nk := info.Netkit(); nk != nil && int(nk.Ifindex) == ifindex {
			match = true
		}
		if !match {
			continue
		}
		if !shouldDetachIteratedTCX(tcxProgramName(info.Program), fullyOwned) {
			continue
		}
		link := it.Take()
		if err := link.Detach(); err != nil && !stderrors.Is(err, ciliumLink.ErrNotSupported) {
			_ = link.Close()
			errs = append(errs, fmt.Errorf("detach iterated link %d: %w", info.ID, err))
			continue
		}
		_ = link.Close()
		detached++
	}
	if err := it.Err(); err != nil {
		errs = append(errs, err)
	}
	return detached, stderrors.Join(errs...)
}

// shouldDetachIteratedTCX decides whether a system-wide link iterator hit is
// safe to remove. ifindex alone is not netns-unique, so named third-party
// programs are never removed via the iterator path.
func shouldDetachIteratedTCX(name string, fullyOwned bool) bool {
	if isDaeTCXProgramName(name) {
		return true
	}
	return name == "" && fullyOwned
}

type tcxAttachedProgram = ciliumLink.AttachedProgram

// selectReplaceableTCXPrograms picks programs we may update/detach/replace.
// wantName may be empty when the caller only wants dae-family / fully-owned
// sole-slot targets (proactive orphan purge after HookSet release).
func selectReplaceableTCXPrograms(programs []tcxAttachedProgram, wantName string, fullyOwned bool) []tcxAttachedProgram {
	var (
		matched []tcxAttachedProgram
		dae     []tcxAttachedProgram
	)
	for _, ap := range programs {
		name := tcxProgramName(ap.ID)
		if wantName != "" && tcxNameMatchesWant(name, wantName) {
			matched = append(matched, ap)
			continue
		}
		if isDaeTCXProgramName(name) {
			dae = append(dae, ap)
		}
	}
	if len(matched) > 0 {
		return matched
	}
	if len(dae) > 0 {
		return dae
	}
	if len(programs) == 1 {
		sole := programs[0]
		name := tcxProgramName(sole.ID)
		if name == "" || isDaeTCXProgramName(name) || fullyOwned {
			return []tcxAttachedProgram{sole}
		}
	}
	return nil
}

// orphanedDaeTCXProgramID picks a replace target among programs already
// attached at (ifindex, attach). Preference order:
//  1. hook-identity match with wantName (see tcxNameMatchesWant)
//  2. any dae-family program (userspace dae*/daed* or kernel tproxy_*)
//  3. the sole attached program when unnamed or dae-family
//
// If multiple non-dae programs are present, refuse so we do not replace a
// third-party hook.
func orphanedDaeTCXProgramID(ifindex int, attach ebpf.AttachType, wantName string) (ebpf.ProgramID, bool) {
	result, err := ciliumLink.QueryPrograms(ciliumLink.QueryOptions{
		Target: ifindex,
		Attach: attach,
	})
	if err != nil || len(result.Programs) == 0 {
		return 0, false
	}
	targets := selectReplaceableTCXPrograms(result.Programs, wantName, false)
	if len(targets) == 0 {
		return 0, false
	}
	return targets[0].ID, true
}

func tcxProgramName(id ebpf.ProgramID) string {
	prog, err := ebpf.NewProgramFromID(id)
	if err != nil {
		return ""
	}
	defer prog.Close()
	info, err := prog.Info()
	if err != nil {
		return ""
	}
	return info.Name
}

// tcxHookIdentity strips the userspace AppName / ELF section prefix so
// daed_dae0peer_ingress and truncated tproxy_dae0peer compare as the same hook.
func tcxHookIdentity(name string) string {
	lower := strings.ToLower(strings.TrimSpace(name))
	for _, prefix := range []string{"tproxy_", "daed_", "dae-wing_", "dae_"} {
		if strings.HasPrefix(lower, prefix) {
			return lower[len(prefix):]
		}
	}
	return lower
}

// tcxNameMatchesWant compares a kernel program name with the desired hook name.
// BPF names are often truncated (16 bytes incl. NUL), so a sufficiently long
// prefix either way still counts as the same hook. Empty names never match
// (HasPrefix(want, "") is true for every want). Very short prefixes such as
// "dae" are rejected so they cannot match every dae_* want.
//
// Userspace hook labels use consts.AppName (dae/daed/dae-wing) while the
// loaded ELF keeps the C section name (tproxy_*). Identities are compared
// after stripping those prefixes.
func tcxNameMatchesWant(name, wantName string) bool {
	if name == "" || wantName == "" {
		return false
	}
	if name == wantName {
		return true
	}
	if tcxIdentityMatches(tcxHookIdentity(name), tcxHookIdentity(wantName)) {
		return true
	}
	return tcxIdentityMatches(name, wantName)
}

func tcxIdentityMatches(name, wantName string) bool {
	if name == "" || wantName == "" {
		return false
	}
	if name == wantName {
		return true
	}
	const minPrefix = 8
	if len(name) >= minPrefix && strings.HasPrefix(wantName, name) {
		return true
	}
	if len(wantName) >= minPrefix && strings.HasPrefix(name, wantName) {
		return true
	}
	return false
}

func isDaeTCXProgramName(name string) bool {
	if name == "" {
		return false
	}
	lower := strings.ToLower(name)
	// Userspace labels: dae / daed / dae-wing. Kernel ELF names for the
	// datapath programs stay on the C section prefix tproxy_*.
	return strings.HasPrefix(lower, "dae") || strings.HasPrefix(lower, "tproxy_")
}

func newTCHookSet(log *logrus.Logger) *tcHookSet {
	return newTCHookSetWithBackend(log, newRealTCHookBackend())
}

func newTCHookSetWithBackend(log *logrus.Logger, backend tcHookBackend) *tcHookSet {
	return &tcHookSet{
		log:     log,
		backend: backend,
		groups:  make(map[tcHookGroupKey]*tcHookGroup),
	}
}

func (s *tcHookSet) beginReplace() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return fmt.Errorf("TC HookSet is closed")
	}
	if s.txn != nil {
		return fmt.Errorf("TC HookSet transaction already active")
	}
	s.txn = &tcHookTransaction{
		before:      s.currentSpecsLocked(),
		beforeModes: s.currentModesLocked(),
		desired:     make(map[tcHookKey]tcHookSpec),
	}
	return nil
}

func (s *tcHookSet) stage(spec tcHookSpec) error {
	if err := spec.validate(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.txn == nil {
		return fmt.Errorf("TC HookSet transaction is not active")
	}
	if s.txn.committed {
		return fmt.Errorf("TC HookSet transaction is already committed")
	}
	s.txn.desired[spec.key()] = spec
	return nil
}

func (s *tcHookSet) stageRemoveInterface(scope tcHookScope, ifindex int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.txn == nil {
		return fmt.Errorf("TC HookSet transaction is not active")
	}
	if s.txn.committed {
		return fmt.Errorf("TC HookSet transaction is already committed")
	}
	for key := range s.txn.desired {
		if key.group.scope == scope && key.group.ifindex == ifindex {
			delete(s.txn.desired, key)
		}
	}
	return nil
}

func (s *tcHookSet) commit() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.txn == nil {
		return fmt.Errorf("TC HookSet transaction is not active")
	}
	if s.txn.committed {
		return nil
	}
	if err := s.applyDesiredLocked(s.txn.desired); err != nil {
		rollbackErr := s.applyDesiredLocked(s.txn.before)
		if rollbackErr == nil {
			s.restoreModesLocked(s.txn.beforeModes)
			s.txn = nil
			s.pruneEmptyGroupsLocked()
		} else {
			// Keep the transaction, marked partial: the kernel no longer
			// matches `before`, and a later rollback()/abort() must still
			// restore the snapshot rather than discard it.
			s.txn.partial = true
		}
		return stderrors.Join(err, rollbackErr)
	}
	s.txn.committed = true
	return nil
}

func (s *tcHookSet) rollback() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.txn == nil {
		return nil
	}
	if !s.txn.committed {
		if s.txn.partial {
			// commit() left the kernel partially applied and its internal
			// restore failed. Discarding `before` now would strand
			// retired-generation programs on the interfaces until the next
			// successful reload, so restore the snapshot instead. On
			// failure keep the transaction for a retry.
			if err := s.applyDesiredLocked(s.txn.before); err != nil {
				return err
			}
			s.restoreModesLocked(s.txn.beforeModes)
		}
		s.txn = nil
		s.pruneEmptyGroupsLocked()
		return nil
	}
	if err := s.applyDesiredLocked(s.txn.before); err != nil {
		return err
	}
	s.restoreModesLocked(s.txn.beforeModes)
	s.txn = nil
	s.pruneEmptyGroupsLocked()
	return nil
}

func (s *tcHookSet) finalize() {
	s.mu.Lock()
	if s.txn != nil && s.txn.committed {
		s.txn = nil
	}
	s.pruneEmptyGroupsLocked()
	s.mu.Unlock()
}

func (s *tcHookSet) abort() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.txn == nil {
		return nil
	}
	if s.txn.committed {
		return fmt.Errorf("cannot abort committed TC HookSet transaction")
	}
	if s.txn.partial {
		// Same rationale as rollback(): commit() already moved kernel
		// state, so the pre-transaction snapshot must be restored, not
		// dropped. Keep the transaction on failure for a retry.
		if err := s.applyDesiredLocked(s.txn.before); err != nil {
			return err
		}
		s.restoreModesLocked(s.txn.beforeModes)
	}
	s.txn = nil
	s.pruneEmptyGroupsLocked()
	return nil
}

func (s *tcHookSet) upsert(spec tcHookSpec) error {
	if err := spec.validate(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return fmt.Errorf("TC HookSet is closed")
	}
	if s.txn != nil {
		return fmt.Errorf("TC HookSet transaction is active")
	}
	before := s.currentSpecsLocked()
	desired := cloneTCHookSpecs(before)
	desired[spec.key()] = spec
	if err := s.applyDesiredLocked(desired); err != nil {
		return stderrors.Join(err, s.applyDesiredLocked(before))
	}
	s.pruneEmptyGroupsLocked()
	return nil
}

// countHooksWithPrefix counts committed entries whose program name starts with
// prefix. It is used to distinguish "observation is on" from "a hook actually
// reached the datapath" without adding another piece of mutable state.
func (s *tcHookSet) countHooksWithPrefix(prefix string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	count := 0
	for _, group := range s.groups {
		for _, entry := range group.entries {
			if entry != nil && strings.HasPrefix(entry.spec.Name, prefix) {
				count++
			}
		}
	}
	return count
}

// removeHooksWithPrefix removes only the entries matching prefix on one
// device. Unlike removeInterface it leaves every other hook (notably tproxy)
// on that ifindex alone, so bridge-port lifecycle handling cannot unbalance the
// forwarding path.
func (s *tcHookSet) removeHooksWithPrefix(scope tcHookScope, ifindex int, prefix string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	if s.txn != nil {
		return fmt.Errorf("TC HookSet transaction is active")
	}
	before := s.currentSpecsLocked()
	desired := cloneTCHookSpecs(before)
	removed := false
	for key, spec := range desired {
		if key.group.scope == scope && key.group.ifindex == ifindex &&
			strings.HasPrefix(spec.Name, prefix) {
			delete(desired, key)
			removed = true
		}
	}
	if !removed {
		return nil
	}
	if err := s.applyDesiredLocked(desired); err != nil {
		return stderrors.Join(err, s.applyDesiredLocked(before))
	}
	s.pruneEmptyGroupsLocked()
	return nil
}

func (s *tcHookSet) removeInterface(scope tcHookScope, ifindex int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	if s.txn != nil {
		return fmt.Errorf("TC HookSet transaction is active")
	}
	before := s.currentSpecsLocked()
	desired := cloneTCHookSpecs(before)
	for key := range desired {
		if key.group.scope == scope && key.group.ifindex == ifindex {
			delete(desired, key)
		}
	}
	if err := s.applyDesiredLocked(desired); err != nil {
		return stderrors.Join(err, s.applyDesiredLocked(before))
	}
	s.pruneEmptyGroupsLocked()
	return nil
}

func (s *tcHookSet) isClosed() bool {
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	return closed
}

func (s *tcHookSet) hasTransaction() bool {
	s.mu.Lock()
	active := s.txn != nil
	s.mu.Unlock()
	return active
}

func (s *tcHookSet) empty() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, group := range s.groups {
		if len(group.entries) != 0 {
			return false
		}
	}
	return true
}

func (s *tcHookSet) close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	// Detach every entry individually. applyDesiredLocked deletes an entry from
	// the model even when detach fails, then returns — a later wipe of groups
	// would drop the remaining live link fds without Close, leaving dae0peer
	// sole-slot orphans until GC finalizers (or forever). Attempt every detach
	// first, then abandon the set so Release can install a fresh HookSet.
	var errs []error
	for _, group := range s.groups {
		for _, entry := range group.entries {
			if entry == nil {
				continue
			}
			if err := s.detachLocked(group, entry); err != nil {
				errs = append(errs, err)
			}
		}
	}
	s.txn = nil
	s.groups = make(map[tcHookGroupKey]*tcHookGroup)
	s.closed = true
	return stderrors.Join(errs...)
}

func (s *tcHookSet) currentSpecsLocked() map[tcHookKey]tcHookSpec {
	specs := make(map[tcHookKey]tcHookSpec)
	for groupKey, group := range s.groups {
		for priority, entry := range group.entries {
			specs[tcHookKey{group: groupKey, priority: priority}] = entry.spec
		}
	}
	return specs
}

func (s *tcHookSet) currentModesLocked() map[tcHookGroupKey]tcHookMode {
	modes := make(map[tcHookGroupKey]tcHookMode, len(s.groups))
	for key, group := range s.groups {
		modes[key] = group.mode
	}
	return modes
}

func (s *tcHookSet) restoreModesLocked(modes map[tcHookGroupKey]tcHookMode) {
	for key, mode := range modes {
		if group := s.groups[key]; group != nil {
			group.mode = mode
		}
	}
}

// reportOptionalError surfaces a best-effort hook failure without aborting the
// transaction. The observer caller stores it in DirectStatsStatus.last_error.
func (s *tcHookSet) reportOptionalError(spec tcHookSpec, err error) {
	if spec.OnError != nil {
		spec.OnError(err)
	}
	if s.log != nil {
		s.log.WithError(err).Warnf("optional TC hook %s on %s failed; continuing with the mandatory hooks", spec.Name, spec.Ifname)
	}
}

func (s *tcHookSet) applyDesiredLocked(desired map[tcHookKey]tcHookSpec) error {
	for _, key := range sortedTCHookKeys(desired, false) {
		spec := desired[key]
		group := s.groups[key.group]
		if group == nil {
			group = &tcHookGroup{entries: make(map[uint16]*tcHookEntry)}
			s.groups[key.group] = group
		}
		entry := group.entries[key.priority]
		if entry == nil {
			if err := s.attachLocked(group, spec); err != nil {
				if spec.Optional {
					// A classic replace records the requested state before it
					// reports an ACK/read failure. Leaving that entry behind
					// would count a hook that never reached the datapath, so
					// remove the model entry and undo the partial attach.
					if failed, ok := group.entries[key.priority]; ok {
						if detachErr := s.detachLocked(group, failed); detachErr != nil {
							err = stderrors.Join(err, detachErr)
						}
						delete(group.entries, key.priority)
					}
					s.pruneEmptyGroupsLocked()
					s.reportOptionalError(spec, err)
					continue
				}
				return fmt.Errorf("attach TC hook %s on %s: %w", spec.Name, spec.Ifname, err)
			}
			continue
		}
		if entry.spec.Program == spec.Program {
			entry.spec = spec
			continue
		}
		if err := s.updateLocked(group, entry, spec); err != nil {
			if spec.Optional {
				s.reportOptionalError(spec, err)
				continue
			}
			return fmt.Errorf("update TC hook %s on %s: %w", spec.Name, spec.Ifname, err)
		}
	}

	current := s.currentSpecsLocked()
	for _, key := range sortedTCHookKeys(current, true) {
		if _, keep := desired[key]; keep {
			continue
		}
		group := s.groups[key.group]
		entry := group.entries[key.priority]
		err := s.detachLocked(group, entry)
		// close(2) and netlink ACK failures can be reported after the kernel
		// has already detached the hook. Model the requested post-state so a
		// transaction rollback reattaches/replaces the snapshot unconditionally.
		delete(group.entries, key.priority)
		if err != nil {
			if entry.spec.Optional {
				s.reportOptionalError(entry.spec, err)
				continue
			}
			return fmt.Errorf("detach TC hook %s on %s: %w", entry.spec.Name, entry.spec.Ifname, err)
		}
	}
	return nil
}

func (s *tcHookSet) attachLocked(group *tcHookGroup, spec tcHookSpec) error {
	switch group.mode {
	case tcHookModeUnknown:
		classicPresent, err := s.backend.classicFiltersPresent(spec)
		if err != nil {
			return fmt.Errorf("inspect existing classic TC filters: %w", err)
		}
		if classicPresent {
			group.mode = tcHookModeClassic
			if s.log != nil {
				s.log.WithField("interface", spec.Ifname).Debug("classic TC filters already present; preserving classic priority ordering")
			}
			return s.attachLocked(group, spec)
		}
		attached, err := s.backend.attachTCX(spec, tcxPositionForPriority(group, spec.Priority))
		if err == nil {
			group.mode = tcHookModeTCX
			group.entries[spec.Priority] = &tcHookEntry{spec: spec, tcx: attached}
			return nil
		}
		if !stderrors.Is(err, ciliumLink.ErrNotSupported) {
			return err
		}
		group.mode = tcHookModeClassic
		if s.log != nil {
			s.log.WithField("interface", spec.Ifname).Debug("TCX unavailable; using classic TC filter replacement")
		}
		fallthrough
	case tcHookModeClassic:
		if err := s.backend.replaceClassic(spec); err != nil {
			// Netlink may apply RTM_NEWTFILTER before an ACK/read failure. Treat
			// the requested state as uncertain-but-present so rollback always
			// issues the inverse operation instead of trusting the error alone.
			group.entries[spec.Priority] = &tcHookEntry{spec: spec}
			return err
		}
		group.entries[spec.Priority] = &tcHookEntry{spec: spec}
		return nil
	case tcHookModeTCX:
		attached, err := s.backend.attachTCX(spec, tcxPositionForPriority(group, spec.Priority))
		if err != nil {
			return err
		}
		group.entries[spec.Priority] = &tcHookEntry{spec: spec, tcx: attached}
		return nil
	default:
		return fmt.Errorf("invalid TC hook mode %d", group.mode)
	}
}

func (s *tcHookSet) updateLocked(group *tcHookGroup, entry *tcHookEntry, spec tcHookSpec) error {
	switch group.mode {
	case tcHookModeTCX:
		if entry.tcx == nil {
			return fmt.Errorf("missing TCX link")
		}
		if err := entry.tcx.Update(spec.Program); err != nil {
			entry.spec = spec
			return err
		}
	case tcHookModeClassic:
		if err := s.backend.replaceClassic(spec); err != nil {
			// A netlink ACK/read error does not prove FilterReplace was not
			// applied. Record the requested state so rollback replaces it with
			// the snapshot program even when the backend returned an error.
			entry.spec = spec
			return err
		}
	default:
		return fmt.Errorf("cannot update TC hook in mode %d", group.mode)
	}
	entry.spec = spec
	return nil
}

func (s *tcHookSet) detachLocked(group *tcHookGroup, entry *tcHookEntry) error {
	switch group.mode {
	case tcHookModeTCX:
		if entry.tcx == nil {
			return nil
		}
		return entry.tcx.Close()
	case tcHookModeClassic:
		return s.backend.deleteClassic(entry.spec)
	default:
		return nil
	}
}

func (s *tcHookSet) pruneEmptyGroupsLocked() {
	for key, group := range s.groups {
		if len(group.entries) == 0 {
			delete(s.groups, key)
		}
	}
}

func tcxPositionForPriority(group *tcHookGroup, priority uint16) tcxHookPosition {
	var lowerPriority uint16
	var lower tcxHookAttachment
	var higherPriority uint16
	var higher tcxHookAttachment
	for currentPriority, entry := range group.entries {
		if entry.tcx == nil {
			continue
		}
		if currentPriority < priority && (lower == nil || currentPriority > lowerPriority) {
			lowerPriority = currentPriority
			lower = entry.tcx
		}
		if currentPriority > priority && (higher == nil || currentPriority < higherPriority) {
			higherPriority = currentPriority
			higher = entry.tcx
		}
	}
	if lower != nil {
		return tcxHookPosition{after: lower}
	}
	if higher != nil {
		return tcxHookPosition{before: higher}
	}
	return tcxHookPosition{head: true}
}

func cloneTCHookSpecs(specs map[tcHookKey]tcHookSpec) map[tcHookKey]tcHookSpec {
	cloned := make(map[tcHookKey]tcHookSpec, len(specs))
	maps.Copy(cloned, specs)
	return cloned
}

func sortedTCHookKeys(specs map[tcHookKey]tcHookSpec, reverse bool) []tcHookKey {
	keys := make([]tcHookKey, 0, len(specs))
	for key := range specs {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		left, right := keys[i], keys[j]
		switch {
		case left.group.scope != right.group.scope:
			return left.group.scope < right.group.scope
		case left.group.ifindex != right.group.ifindex:
			return left.group.ifindex < right.group.ifindex
		case left.group.direction != right.group.direction:
			return left.group.direction < right.group.direction
		default:
			return left.priority < right.priority
		}
	})
	if reverse {
		for left, right := 0, len(keys)-1; left < right; left, right = left+1, right-1 {
			keys[left], keys[right] = keys[right], keys[left]
		}
	}
	return keys
}
