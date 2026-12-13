// Per-sandbox network policy manager.
//
// NetPolicyManager is the single writer to allow_out_v3[ifindex] and
// deny_out[ifindex] inner maps. Control-plane updates go through applyUpdate()
// (one mutex, diff against mirrors, one persist).
//
// State is persisted as JSON in /dev/shm/cubevs/netpolicy/<ifindex>.json. On
// process restart load() restores the snapshot and reconcile() diffs the
// desired state against the live BPF maps.
package cubevs

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"sync"

	"github.com/cilium/ebpf"
)

const policySnapshotSchemaV1 uint32 = 1

var errNetPolicyManagerRemoved = errors.New("net policy manager was removed")

var (
	policySnapshotDirMu sync.Mutex
	policySnapshotDir   = "/dev/shm/cubevs/netpolicy"
)

// SetPolicySnapshotDir overrides the location of per-sandbox JSON snapshots.
// Intended for tests; production code should use the default.
func SetPolicySnapshotDir(dir string) {
	policySnapshotDirMu.Lock()
	defer policySnapshotDirMu.Unlock()
	policySnapshotDir = dir
}

func currentPolicySnapshotDir() string {
	policySnapshotDirMu.Lock()
	defer policySnapshotDirMu.Unlock()
	return policySnapshotDir
}

func policySnapshotPath(ifindex uint32) string {
	return filepath.Join(currentPolicySnapshotDir(), fmt.Sprintf("%d.json", ifindex))
}

// ---------------------------------------------------------------------------
// JSON schema
// ---------------------------------------------------------------------------

// L7Port is one (port, scheme) tuple in host byte order.
type L7Port struct {
	Port   uint16 `json:"port"`
	Scheme uint8  `json:"scheme"`
}

// AllowOutRule is a JSON-serialisable static allow_out_v3 rule.
type AllowOutRule struct {
	CIDR  string   `json:"cidr"`
	Flags uint8    `json:"flags,omitempty"`
	Ports []L7Port `json:"ports,omitempty"`
}

// DenyOutRule is a JSON-serialisable deny_out rule.
type DenyOutRule struct {
	CIDR string `json:"cidr"`
}

type allowMirrorEntry struct {
	IP        string `json:"ip"`
	Prefixlen uint32 `json:"prefixlen"`
	Port      uint16 `json:"port,omitempty"`
	Proto     uint8  `json:"proto,omitempty"`
	Flags     uint8  `json:"flags,omitempty"`
	Scheme    uint8  `json:"scheme,omitempty"`
}

type denyMirrorEntry struct {
	CIDR string `json:"cidr"`
}

// PolicySnapshot is the JSON-serialized per-sandbox static policy state.
type PolicySnapshot struct {
	SchemaVersion uint32 `json:"schema_version"`
	Ifindex       uint32 `json:"ifindex"`
	Generation    uint64 `json:"generation"`
	UpdatedAtNs   uint64 `json:"updated_at_ns"`

	AllowOut            []AllowOutRule     `json:"allow_out,omitempty"`
	DenyOut             []DenyOutRule      `json:"deny_out,omitempty"`
	AllowOutPorts       []AllowOutPortRule `json:"allow_out_ports,omitempty"`
	PortRulesGeneration uint64             `json:"port_rules_generation,omitempty"`

	AllowMirror []allowMirrorEntry `json:"allow_mirror,omitempty"`
	DenyMirror  []denyMirrorEntry  `json:"deny_mirror,omitempty"`

	Extra map[string]json.RawMessage `json:"-"`
}

func newEmptySnapshot(ifindex uint32) *PolicySnapshot {
	return &PolicySnapshot{
		SchemaVersion: policySnapshotSchemaV1,
		Ifindex:       ifindex,
	}
}

// ---------------------------------------------------------------------------
// Manager and registry
// ---------------------------------------------------------------------------

type NetPolicyManager struct {
	ifindex uint32
	path    string

	mu      sync.Mutex
	snap    *PolicySnapshot
	removed bool
}

var (
	managerRegistryMu sync.Mutex
	managerRegistry   = map[uint32]*NetPolicyManager{}
	managerInit       = map[uint32]chan struct{}{}
)

func GetNetPolicyManager(ifindex uint32) (*NetPolicyManager, error) {
	for {
		managerRegistryMu.Lock()
		if m, ok := managerRegistry[ifindex]; ok {
			managerRegistryMu.Unlock()
			return m, nil
		}
		if wait, loading := managerInit[ifindex]; loading {
			managerRegistryMu.Unlock()
			<-wait
			continue
		}
		wait := make(chan struct{})
		managerInit[ifindex] = wait
		managerRegistryMu.Unlock()

		m := &NetPolicyManager{
			ifindex: ifindex,
			path:    policySnapshotPath(ifindex),
		}
		if err := m.load(); err != nil {
			m.mu.Lock()
			m.snap = newEmptySnapshot(ifindex)
			m.mu.Unlock()
		}
		_ = m.reconcile()

		managerRegistryMu.Lock()
		managerRegistry[ifindex] = m
		delete(managerInit, ifindex)
		close(wait)
		managerRegistryMu.Unlock()
		return m, nil
	}
}

func beginRemoveNetPolicyManager(ifindex uint32) func() {
	for {
		managerRegistryMu.Lock()
		if wait, busy := managerInit[ifindex]; busy {
			managerRegistryMu.Unlock()
			<-wait
			continue
		}
		wait := make(chan struct{})
		managerInit[ifindex] = wait
		m := managerRegistry[ifindex]
		delete(managerRegistry, ifindex)
		managerRegistryMu.Unlock()

		if m != nil {
			m.mu.Lock()
			m.removed = true
			m.mu.Unlock()
		}
		_ = os.Remove(policySnapshotPath(ifindex))

		return func() {
			managerRegistryMu.Lock()
			delete(managerInit, ifindex)
			close(wait)
			managerRegistryMu.Unlock()
		}
	}
}

func clearNetPolicyManagersForTest() {
	managerRegistryMu.Lock()
	managerRegistry = map[uint32]*NetPolicyManager{}
	managerRegistryMu.Unlock()
}

// ---------------------------------------------------------------------------
// Snapshot JSON marshal / unmarshal (preserving unknown Extra fields)
// ---------------------------------------------------------------------------

var knownSnapshotFields = map[string]struct{}{
	"schema_version":        {},
	"ifindex":               {},
	"generation":            {},
	"updated_at_ns":         {},
	"allow_out":             {},
	"deny_out":              {},
	"allow_out_ports":       {},
	"port_rules_generation": {},
	"allow_mirror":          {},
	"deny_mirror":           {},
}

func (s *PolicySnapshot) MarshalJSON() ([]byte, error) {
	type alias PolicySnapshot
	base, err := json.Marshal((*alias)(s))
	if err != nil {
		return nil, err
	}
	if len(s.Extra) == 0 {
		return base, nil
	}
	var merged map[string]json.RawMessage
	if err := json.Unmarshal(base, &merged); err != nil {
		return nil, err
	}
	for k, v := range s.Extra {
		if _, known := knownSnapshotFields[k]; !known {
			merged[k] = v
		}
	}
	return json.Marshal(merged)
}

func (s *PolicySnapshot) UnmarshalJSON(data []byte) error {
	type alias PolicySnapshot
	var a alias
	if err := json.Unmarshal(data, &a); err != nil {
		return err
	}
	*s = PolicySnapshot(a)

	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	for k, v := range raw {
		if _, known := knownSnapshotFields[k]; !known {
			if s.Extra == nil {
				s.Extra = map[string]json.RawMessage{}
			}
			s.Extra[k] = v
		}
	}
	return nil
}

func (m *NetPolicyManager) load() error {
	data, err := os.ReadFile(m.path)
	if err != nil {
		return err
	}
	var snap PolicySnapshot
	if err := json.Unmarshal(data, &snap); err != nil {
		return err
	}
	if snap.SchemaVersion != policySnapshotSchemaV1 {
		return fmt.Errorf("unsupported policy snapshot schema version %d", snap.SchemaVersion) //nolint:err113
	}
	if snap.Ifindex != 0 && snap.Ifindex != m.ifindex {
		return fmt.Errorf("snapshot ifindex mismatch: got %d, want %d", snap.Ifindex, m.ifindex) //nolint:err113
	}
	snap.Ifindex = m.ifindex
	if snap.PortRulesGeneration != snap.Generation {
		snap.AllowOutPorts = nil
	}
	m.mu.Lock()
	m.snap = &snap
	m.mu.Unlock()
	return nil
}

func (m *NetPolicyManager) persistLocked() error {
	if m.path == "" {
		return nil
	}
	dir := filepath.Dir(m.path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	data, err := json.Marshal(m.snap)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".netpolicy-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return os.Rename(tmpName, m.path)
}

// ---------------------------------------------------------------------------
// Desired state computation & diffing
// ---------------------------------------------------------------------------

type allowOutDiff struct {
	del    []lpmKeyV3
	upsert []allowOutRow
}

type denyOutDiff struct {
	del    []lpmKey
	upsert []lpmKey
}

func computeEffectiveAllowOut(snap *PolicySnapshot) map[lpmKeyV3]netPolicyValueV3 {
	desired := map[lpmKeyV3]netPolicyValueV3{}

	for _, r := range snap.AllowOut {
		key, err := parseCIDR(r.CIDR)
		if err != nil {
			continue
		}
		entry := allowOutPolicyEntry{
			key:    key,
			flags:  r.Flags,
			ports:  portsToL7Entries(r.Ports),
			source: r.CIDR,
		}
		for _, row := range expandAllowOutEntry(entry) {
			desired[row.key] = row.val
		}
	}

	for _, pr := range snap.AllowOutPorts {
		ip := net.ParseIP(pr.IP)
		if ip == nil || ip.To4() == nil {
			continue
		}
		for _, row := range portRuleRows(ipToUint32(ip), portRulesFromJSON(pr.Rules)) {
			if prev, exists := desired[row.key]; exists && prev.Flags&netPolicyFlagL7Required != 0 {
				continue
			}
			desired[row.key] = row.val
		}
	}

	return desired
}

func computeEffectiveDenyOut(snap *PolicySnapshot) map[lpmKey]struct{} {
	desired := make(map[lpmKey]struct{}, len(snap.DenyOut)+len(alwaysDeniedSandboxEntries))
	for _, r := range snap.DenyOut {
		key, err := parseCIDR(r.CIDR)
		if err != nil {
			continue
		}
		desired[key] = struct{}{}
	}
	for _, e := range alwaysDeniedSandboxEntries {
		desired[e.key] = struct{}{}
	}
	return desired
}

func mirrorAllowOutMap(entries []allowMirrorEntry) map[lpmKeyV3]netPolicyValueV3 {
	out := make(map[lpmKeyV3]netPolicyValueV3, len(entries))
	for _, e := range entries {
		ip := net.ParseIP(e.IP)
		if ip == nil || ip.To4() == nil {
			continue
		}
		key := lpmKeyV3{
			Prefixlen: e.Prefixlen,
			IP:        ipToUint32(ip),
			Port:      htonsPort(e.Port),
			Proto:     e.Proto,
		}
		out[key] = netPolicyValueV3{
			Flags:        e.Flags,
			Scheme:       e.Scheme,
			KeyPrefixlen: uint8(e.Prefixlen),
		}
	}
	return out
}

func mirrorDenyOutMap(entries []denyMirrorEntry) map[lpmKey]struct{} {
	out := make(map[lpmKey]struct{}, len(entries))
	for _, e := range entries {
		key, err := parseCIDR(e.CIDR)
		if err != nil {
			continue
		}
		out[key] = struct{}{}
	}
	return out
}

func diffAllowOut(prev, next map[lpmKeyV3]netPolicyValueV3) allowOutDiff {
	var d allowOutDiff
	for k := range prev {
		if _, ok := next[k]; !ok {
			d.del = append(d.del, k)
		}
	}
	for k, nv := range next {
		pv, ok := prev[k]
		if !ok || pv != nv {
			d.upsert = append(d.upsert, allowOutRow{key: k, val: nv})
		}
	}
	return d
}

func diffDenyOut(prev, next map[lpmKey]struct{}) denyOutDiff {
	var d denyOutDiff
	for k := range prev {
		if _, ok := next[k]; !ok {
			d.del = append(d.del, k)
		}
	}
	for k := range next {
		if _, ok := prev[k]; !ok {
			d.upsert = append(d.upsert, k)
		}
	}
	return d
}

func allowOutMapToMirror(m map[lpmKeyV3]netPolicyValueV3) []allowMirrorEntry {
	if len(m) == 0 {
		return nil
	}
	out := make([]allowMirrorEntry, 0, len(m))
	for k, v := range m {
		out = append(out, allowMirrorEntry{
			IP:        uint32ToIP(k.IP).String(),
			Prefixlen: k.Prefixlen,
			Port:      ntohsPort(k.Port),
			Proto:     k.Proto,
			Flags:     v.Flags,
			Scheme:    v.Scheme,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IP != out[j].IP {
			return out[i].IP < out[j].IP
		}
		if out[i].Prefixlen != out[j].Prefixlen {
			return out[i].Prefixlen < out[j].Prefixlen
		}
		if out[i].Port != out[j].Port {
			return out[i].Port < out[j].Port
		}
		return out[i].Proto < out[j].Proto
	})
	return out
}

func denyOutMapToMirror(m map[lpmKey]struct{}) []denyMirrorEntry {
	if len(m) == 0 {
		return nil
	}
	out := make([]denyMirrorEntry, 0, len(m))
	for k := range m {
		out = append(out, denyMirrorEntry{
			CIDR: fmt.Sprintf("%s/%d", uint32ToIP(k.IP).String(), k.Prefixlen),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CIDR < out[j].CIDR })
	return out
}

// ---------------------------------------------------------------------------
// BPF map access & reconciliation
// ---------------------------------------------------------------------------

type netPolicyInnerMaps struct {
	allowInner *ebpf.Map
	denyInner  *ebpf.Map
}

func (m *NetPolicyManager) acquireInners() (netPolicyInnerMaps, error) {
	allowOuter, err := loadPinnedMap(MapNameAllowOutV3)
	if err != nil {
		return netPolicyInnerMaps{}, err
	}
	defer allowOuter.Close()
	allowInner, err := acquireInnerMap(allowOuter, m.ifindex, MapNameAllowOutV3, newInnerAllowOutMap)
	if err != nil {
		return netPolicyInnerMaps{}, err
	}

	denyOuter, err := loadPinnedMap(MapNameDenyOut)
	if err != nil {
		return netPolicyInnerMaps{}, err
	}
	defer denyOuter.Close()
	denyInner, err := acquireInnerMap(denyOuter, m.ifindex, MapNameDenyOut, newInnerLPMMap)
	if err != nil {
		return netPolicyInnerMaps{}, err
	}
	return netPolicyInnerMaps{allowInner: allowInner, denyInner: denyInner}, nil
}

func applyDiffsToMaps(inners netPolicyInnerMaps, a allowOutDiff, d denyOutDiff) error {
	// Write new deny entries BEFORE removing old allow entries (close doors first).
	val := uint32(netPolicyValueStatic)
	for i := range d.upsert {
		if err := inners.denyInner.Update(&d.upsert[i], &val, ebpf.UpdateAny); err != nil {
			return fmt.Errorf("deny_out update failed: %w", err)
		}
	}

	// Write /56 L7 replacements before deleting legacy /48 rows.
	replacements, restUpsert := splitL7Replacements(a)
	for i := range replacements {
		if err := inners.allowInner.Update(&replacements[i].key, &replacements[i].val, ebpf.UpdateAny); err != nil {
			return fmt.Errorf("allow_out_v3 replacement update failed: %w", err)
		}
	}

	for i := range a.del {
		if err := inners.allowInner.Delete(&a.del[i]); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return fmt.Errorf("allow_out_v3 delete failed: %w", err)
		}
	}
	for i := range restUpsert {
		if err := inners.allowInner.Update(&restUpsert[i].key, &restUpsert[i].val, ebpf.UpdateAny); err != nil {
			return fmt.Errorf("allow_out_v3 update failed: %w", err)
		}
	}
	for i := range d.del {
		if err := inners.denyInner.Delete(&d.del[i]); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return fmt.Errorf("deny_out delete failed: %w", err)
		}
	}
	return nil
}

func readLiveAllowOut(inner *ebpf.Map) (map[lpmKeyV3]netPolicyValueV3, error) {
	out := map[lpmKeyV3]netPolicyValueV3{}
	var k lpmKeyV3
	var v netPolicyValueV3
	iter := inner.Iterate()
	for iter.Next(&k, &v) {
		out[k] = v
	}
	return out, iter.Err()
}

func readLiveDenyOut(inner *ebpf.Map) (map[lpmKey]struct{}, error) {
	out := map[lpmKey]struct{}{}
	var k lpmKey
	var v uint32
	iter := inner.Iterate()
	for iter.Next(&k, &v) {
		out[k] = struct{}{}
	}
	return out, iter.Err()
}

func (m *NetPolicyManager) reconcile() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.removed {
		return errNetPolicyManagerRemoved
	}
	inners, err := m.acquireInners()
	if err != nil {
		return err
	}
	liveAllow, err := readLiveAllowOut(inners.allowInner)
	if err != nil {
		return err
	}
	liveDeny, err := readLiveDenyOut(inners.denyInner)
	if err != nil {
		return err
	}

	if m.snap == nil || (m.snap.Generation == 0 && len(m.snap.AllowOut) == 0 && len(m.snap.DenyOut) == 0 && len(m.snap.AllowOutPorts) == 0) {
		// No prior snapshot: adopt live static state into mirrors so we don't
		// blank an active sandbox before Cubelet pushes its plan.
		if m.snap == nil {
			m.snap = newEmptySnapshot(m.ifindex)
		}
		m.snap.AllowMirror = allowOutMapToMirror(liveAllow)
		m.snap.DenyMirror = denyOutMapToMirror(liveDeny)
		return nil
	}

	desiredAllow := computeEffectiveAllowOut(m.snap)
	desiredDeny := computeEffectiveDenyOut(m.snap)
	aDiff := diffAllowOut(liveAllow, desiredAllow)
	dDiff := diffDenyOut(liveDeny, desiredDeny)
	if err := applyDiffsToMaps(inners, aDiff, dDiff); err != nil {
		return err
	}
	m.snap.AllowMirror = allowOutMapToMirror(desiredAllow)
	m.snap.DenyMirror = denyOutMapToMirror(desiredDeny)
	return m.persistLocked()
}

func (m *NetPolicyManager) applyUpdate(plan *netPolicyPlan) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.removed {
		return errNetPolicyManagerRemoved
	}
	if m.snap == nil {
		m.snap = newEmptySnapshot(m.ifindex)
	}

	inners, err := m.acquireInners()
	if err != nil {
		return err
	}

	prevAllow := mirrorAllowOutMap(m.snap.AllowMirror)
	prevDeny := mirrorDenyOutMap(m.snap.DenyMirror)

	nextSnap := *m.snap
	nextSnap.Generation++
	if now, err := monotonicNowNS(); err == nil {
		nextSnap.UpdatedAtNs = now
	}
	nextSnap.AllowOut = allowOutEntriesToJSON(plan.allowOutEntries)
	nextSnap.DenyOut = denyOutEntriesToJSON(plan.denyOutEntries)
	nextSnap.AllowOutPorts = allowOutPortEntriesToJSON(plan.allowOutPortEntries)
	nextSnap.PortRulesGeneration = nextSnap.Generation

	desiredAllow := computeEffectiveAllowOut(&nextSnap)
	desiredDeny := computeEffectiveDenyOut(&nextSnap)

	aDiff := diffAllowOut(prevAllow, desiredAllow)
	dDiff := diffDenyOut(prevDeny, desiredDeny)

	if err := applyDiffsToMaps(inners, aDiff, dDiff); err != nil {
		return err
	}

	nextSnap.AllowMirror = allowOutMapToMirror(desiredAllow)
	nextSnap.DenyMirror = denyOutMapToMirror(desiredDeny)
	m.snap = &nextSnap
	return m.persistLocked()
}

// ---------------------------------------------------------------------------
// Conversion helpers
// ---------------------------------------------------------------------------

func portsToL7Entries(ports []L7Port) []l7PortEntry {
	if len(ports) == 0 {
		return nil
	}
	out := make([]l7PortEntry, len(ports))
	for i, p := range ports {
		out[i] = l7PortEntry{Port: htonsPort(p.Port), Scheme: p.Scheme}
	}
	return out
}

func l7EntriesToPorts(entries []l7PortEntry) []L7Port {
	if len(entries) == 0 {
		return nil
	}
	out := make([]L7Port, len(entries))
	for i, e := range entries {
		out[i] = L7Port{Port: ntohsPort(e.Port), Scheme: e.Scheme}
	}
	return out
}

func allowOutEntriesToJSON(entries []allowOutPolicyEntry) []AllowOutRule {
	if len(entries) == 0 {
		return nil
	}
	out := make([]AllowOutRule, 0, len(entries))
	for _, e := range entries {
		out = append(out, AllowOutRule{
			CIDR:  fmt.Sprintf("%s/%d", uint32ToIP(e.key.IP).String(), e.key.Prefixlen),
			Flags: e.flags,
			Ports: l7EntriesToPorts(e.ports),
		})
	}
	return out
}

func denyOutEntriesToJSON(entries []denyOutPolicyEntry) []DenyOutRule {
	if len(entries) == 0 {
		return nil
	}
	out := make([]DenyOutRule, 0, len(entries))
	for _, e := range entries {
		out = append(out, DenyOutRule{
			CIDR: fmt.Sprintf("%s/%d", uint32ToIP(e.key.IP).String(), e.key.Prefixlen),
		})
	}
	return out
}
