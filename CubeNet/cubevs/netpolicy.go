package cubevs

import (
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"golang.org/x/sys/unix"
)

const maxNetPolicyEntries = 8192

var alwaysDeniedSandboxCIDRs = []string{
	"10.0.0.0/8",
	"127.0.0.0/8",
	"169.254.0.0/16",
	"172.16.0.0/12",
	"192.168.0.0/16",
}

var alwaysDeniedSandboxEntries = mustBuildDenyOutPolicyEntries(alwaysDeniedSandboxCIDRs)

type allowOutPolicyEntry struct {
	key    lpmKey
	flags  uint8
	ports  []l7PortEntry
	source string
}

type denyOutPolicyEntry struct {
	key    lpmKey
	source string
}

type netPolicyPlan struct {
	allowOutEntries     []allowOutPolicyEntry
	allowOutPortEntries []allowOutPortEntry
	denyOutEntries      []denyOutPolicyEntry
	policyFlags         uint8
	l7SteerPorts        []l7PortEntry
}

// newInnerLPMMap creates a new LPM trie map with uint32 values for deny_out.
func newInnerLPMMap() (*ebpf.Map, error) {
	return newInnerLPMMapWithValueSize(uint32(unsafe.Sizeof(uint32(0))), btfTypeLPMKey, btfTypeU32)
}

func newInnerLPMMapWithValueSize(valueSize uint32, keyType, valueType btf.Type) (*ebpf.Map, error) {
	m, err := ebpf.NewMap(&ebpf.MapSpec{
		Type:       ebpf.LPMTrie,
		KeySize:    uint32(unsafe.Sizeof(lpmKey{})),
		ValueSize:  valueSize,
		MaxEntries: maxNetPolicyEntries,
		Flags:      unix.BPF_F_NO_PREALLOC,
		Key:        keyType,
		Value:      valueType,
	})
	if err != nil {
		return nil, fmt.Errorf("ebpf.NewMap(LPMTrie) failed: %w", err)
	}
	return m, nil
}

func newInnerAllowOutMap() (*ebpf.Map, error) {
	return ebpf.NewMap(&ebpf.MapSpec{
		Type:       ebpf.LPMTrie,
		KeySize:    uint32(unsafe.Sizeof(lpmKeyV3{})),
		ValueSize:  uint32(unsafe.Sizeof(netPolicyValueV3{})),
		MaxEntries: maxNetPolicyEntries,
		Flags:      unix.BPF_F_NO_PREALLOC,
		Key:        btfTypeLPMKey,
		Value:      btfTypePolicyValue,
	})
}

func ensureAllowOutV3InnerMap(outerMap *ebpf.Map, ifindex uint32) error {
	_, err := acquireInnerMap(outerMap, ifindex, MapNameAllowOutV3, newInnerAllowOutMap)
	return err
}

func ensureDenyOutInnerMap(outerMap *ebpf.Map, ifindex uint32) error {
	_, err := acquireInnerMap(outerMap, ifindex, MapNameDenyOut, newInnerLPMMap)
	return err
}

// initNetPolicy creates inner LPM trie maps for the given ifindex
// in allow_out_v3 and deny_out hash-of-maps, if not already present.
// Called during AttachFilter.
func initNetPolicy(ifindex uint32) error {
	allowOut, err := loadPinnedMap(MapNameAllowOutV3)
	if err != nil {
		return err
	}
	defer allowOut.Close()

	if err := ensureAllowOutV3InnerMap(allowOut, ifindex); err != nil {
		return err
	}

	denyOut, err := loadPinnedMap(MapNameDenyOut)
	if err != nil {
		return err
	}
	defer denyOut.Close()

	return ensureDenyOutInnerMap(denyOut, ifindex)
}

func flushInnerMap(outerMap *ebpf.Map, ifindex uint32) error {
	return flushInnerMapWithValue[lpmKey, uint32](outerMap, ifindex, MapNameDenyOut)
}

func flushAllowOutInnerMap(outerMap *ebpf.Map, ifindex uint32) error {
	return flushInnerMapWithValue[lpmKeyV3, netPolicyValueV3](outerMap, ifindex, MapNameAllowOutV3)
}

func flushInnerMapWithValue[K any, V any](outerMap *ebpf.Map, ifindex uint32, mapName string) error {
	inner, err := acquireInnerMap(outerMap, ifindex, mapName, nil)
	if err != nil {
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return nil
		}
		return err
	}
	return flushInnerEntries[K, V](inner)
}

func flushInnerEntries[K any, V any](inner *ebpf.Map) error {
	var (
		key   K
		value V
		keys  []K
	)
	iter := inner.Iterate()
	for iter.Next(&key, &value) {
		keys = append(keys, key)
	}
	if err := iter.Err(); err != nil {
		return fmt.Errorf("inner map iterate failed: %w", err)
	}
	for i := range keys {
		if err := inner.Delete(&keys[i]); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return fmt.Errorf("inner map delete failed: %w", err)
		}
	}
	return nil
}

// lookupInnerMap returns a cached inner map FD. Callers must not Close it.
func lookupInnerMap(outerMap *ebpf.Map, ifindex uint32, mapName string) (*ebpf.Map, error) {
	return acquireInnerMap(outerMap, ifindex, mapName, nil)
}

func cleanupNetPolicy(ifindex uint32) error {
	allowOut, err := loadPinnedMap(MapNameAllowOutV3)
	if err != nil {
		return err
	}
	defer allowOut.Close()

	if err := flushAllowOutInnerMap(allowOut, ifindex); err != nil {
		return fmt.Errorf("flush %s failed: %w", MapNameAllowOutV3, err)
	}

	denyOut, err := loadPinnedMap(MapNameDenyOut)
	if err != nil {
		return err
	}
	defer denyOut.Close()

	return flushInnerMap(denyOut, ifindex)
}

// CleanupTAPDevicePolicy removes sandbox-specific CubeVS policy residue for one
// TAP ifindex (flushes allow_out_v3 & deny_out and clears static L7 steering
// fields in mvm_meta). Ready-pool reuse keeps the outer map keys and reinstalls
// default deny afterwards via InstallTAPDefaultDenyPolicy.
func CleanupTAPDevicePolicy(ifindex uint32) error {
	finish := beginRemoveNetPolicyManager(ifindex)
	defer finish()

	if err := cleanupNetPolicy(ifindex); err != nil {
		return err
	}
	return clearMVMPolicyState(ifindex)
}

var netPolicyOuterMaps = []string{
	MapNameAllowOutV3,
	MapNameDenyOut,
}

// DeleteTAPDevicePolicyMaps removes HashOfMaps outer entries for a destroyed TAP.
// Call this only after the host netdev is gone; Ready-pool cleanup must not use it.
func DeleteTAPDevicePolicyMaps(ifindex uint32) error {
	finish := beginRemoveNetPolicyManager(ifindex)
	defer finish()

	var errs []error
	for _, name := range netPolicyOuterMaps {
		outer, err := loadPinnedMap(name)
		if err != nil {
			releaseCachedInner(name, ifindex)
			errs = append(errs, err)
			continue
		}
		if err := deleteCachedInnerAndOuter(outer, name, ifindex); err != nil {
			errs = append(errs, fmt.Errorf("delete %s[%d]: %w", name, ifindex, err))
		}
		_ = outer.Close()
	}
	return errors.Join(errs...)
}

// GCStaleNetPolicyMaps deletes HashOfMaps outer keys whose ifindex is not in
// keep.
func GCStaleNetPolicyMaps(keep map[uint32]struct{}, stillPresent func(uint32) bool, onConflict func(uint32)) (int, error) {
	if keep == nil {
		keep = map[uint32]struct{}{}
	}
	deleted := 0
	conflicted := make(map[uint32]struct{})
	var errs []error
	for _, name := range netPolicyOuterMaps {
		n, err := gcStaleOuterKeys(name, keep, stillPresent, conflicted)
		deleted += n
		if err != nil {
			errs = append(errs, err)
		}
	}
	if onConflict != nil {
		for ifindex := range conflicted {
			onConflict(ifindex)
		}
	}
	return deleted, errors.Join(errs...)
}

func gcStaleOuterKeys(mapName string, keep map[uint32]struct{}, stillPresent func(uint32) bool, conflicted map[uint32]struct{}) (int, error) {
	outer, err := loadPinnedMap(mapName)
	if err != nil {
		return 0, err
	}
	defer outer.Close()

	var (
		ifindex uint32
		value   uint32
		stale   []uint32
	)
	iter := outer.Iterate()
	for iter.Next(&ifindex, &value) {
		if _, ok := keep[ifindex]; !ok {
			stale = append(stale, ifindex)
		}
	}
	if err := iter.Err(); err != nil {
		return 0, fmt.Errorf("iterate %s failed: %w", mapName, err)
	}

	deleted := 0
	var errs []error
	for _, ifindex := range stale {
		if stillPresent != nil && stillPresent(ifindex) {
			continue
		}
		if err := deleteStaleOuterKey(outer, mapName, ifindex); err != nil {
			errs = append(errs, fmt.Errorf("delete stale %s[%d]: %w", mapName, ifindex, err))
			continue
		}
		deleted++
		if stillPresent != nil && stillPresent(ifindex) {
			conflicted[ifindex] = struct{}{}
		}
	}
	return deleted, errors.Join(errs...)
}

func deleteStaleOuterKey(outer *ebpf.Map, mapName string, ifindex uint32) error {
	finish := beginRemoveNetPolicyManager(ifindex)
	defer finish()
	return deleteCachedInnerAndOuter(outer, mapName, ifindex)
}

func setMVMPolicyState(ifindex uint32, flags uint8, l7Ports []l7PortEntry) error {
	m, err := loadPinnedMap(MapNameIfindexToMVMMetadata)
	if err != nil {
		return err
	}
	defer m.Close()

	var meta mvmMetadata
	if err := m.Lookup(&ifindex, &meta); err != nil {
		return fmt.Errorf("map.Lookup failed: %w, name: %s", err, MapNameIfindexToMVMMetadata)
	}

	var nextPorts [maxL7SteerPorts]l7PortEntry
	count := len(l7Ports)
	if count > maxL7SteerPorts {
		count = maxL7SteerPorts
	}
	for i := 0; i < count; i++ {
		nextPorts[i] = l7Ports[i]
	}

	if meta.PolicyFlags == flags && meta.L7PortCount == uint8(count) && meta.L7Ports == nextPorts {
		return nil
	}
	meta.PolicyFlags = flags
	meta.L7PortCount = uint8(count)
	meta.L7Ports = nextPorts
	if err := m.Update(&ifindex, &meta, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("map.Update failed: %w, name: %s", err, MapNameIfindexToMVMMetadata)
	}
	return nil
}

func clearMVMPolicyState(ifindex uint32) error {
	m, err := loadPinnedMap(MapNameIfindexToMVMMetadata)
	if err != nil {
		return err
	}
	defer m.Close()

	var meta mvmMetadata
	if err := m.Lookup(&ifindex, &meta); err != nil {
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return nil
		}
		return fmt.Errorf("map.Lookup failed: %w, name: %s", err, MapNameIfindexToMVMMetadata)
	}
	var zeroPorts [maxL7SteerPorts]l7PortEntry
	if meta.PolicyFlags == 0 && meta.L7PortCount == 0 && meta.L7Ports == zeroPorts {
		return nil
	}
	meta.PolicyFlags = 0
	meta.L7PortCount = 0
	meta.L7Ports = zeroPorts
	if err := m.Update(&ifindex, &meta, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("map.Update failed: %w, name: %s", err, MapNameIfindexToMVMMetadata)
	}
	return nil
}

// InstallTAPDefaultDenyPolicy installs the invariant default deny entries
// without clearing policy maps.
func InstallTAPDefaultDenyPolicy(ifindex uint32) error {
	denyOut, err := loadPinnedMap(MapNameDenyOut)
	if err != nil {
		return err
	}
	defer denyOut.Close()

	inner, err := acquireInnerMap(denyOut, ifindex, MapNameDenyOut, newInnerLPMMap)
	if err != nil {
		return err
	}
	if err := populateDenyOutInner(inner, alwaysDeniedSandboxEntries); err != nil {
		return fmt.Errorf("populate default %s failed: %w", MapNameDenyOut, err)
	}
	return nil
}

func parseCIDR(s string) (lpmKey, error) {
	_, ipNet, err := net.ParseCIDR(s)
	if err != nil {
		ip := net.ParseIP(s)
		if ip == nil {
			return lpmKey{}, fmt.Errorf("invalid CIDR or IP: %s", s) //nolint:err113
		}
		return lpmKey{Prefixlen: 32, IP: ipToUint32(ip)}, nil
	}
	ones, _ := ipNet.Mask.Size()
	return lpmKey{Prefixlen: uint32(ones), IP: ipToUint32(ipNet.IP)}, nil
}

func mustBuildDenyOutPolicyEntries(cidrs []string) []denyOutPolicyEntry {
	entries, err := buildDenyOutPolicyEntries(cidrs)
	if err != nil {
		panic(err)
	}
	return entries
}

func buildAllowOutPolicyEntries(allowOutCIDRs []string) ([]allowOutPolicyEntry, error) {
	entries := make([]allowOutPolicyEntry, 0, len(allowOutCIDRs))
	indexByKey := make(map[lpmKey]int, len(allowOutCIDRs))

	for _, cidr := range allowOutCIDRs {
		key, err := parseCIDR(cidr)
		if err != nil {
			return nil, err
		}
		if _, ok := indexByKey[key]; ok {
			continue
		}
		indexByKey[key] = len(entries)
		entries = append(entries, allowOutPolicyEntry{
			key:    key,
			source: cidr,
		})
	}
	return entries, nil
}

func ntohsPort(p uint16) uint16 {
	return (p>>8)&0xff | (p<<8)&0xff00
}

func htonsPort(p uint16) uint16 {
	return (p>>8)&0xff | (p<<8)&0xff00
}

func isValidL7Scheme(scheme uint8) bool {
	return scheme == L7SchemeHTTP || scheme == L7SchemeHTTPS || scheme == L7SchemeTLS
}

func expandDefaultPortSet() []l7PortEntry {
	return []l7PortEntry{
		{Port: htonsPort(80), Scheme: L7SchemeHTTP},
		{Port: htonsPort(443), Scheme: L7SchemeHTTPS},
	}
}

type l7TargetKind int

const (
	l7KindCIDR l7TargetKind = iota
	l7KindDomain
)

func classifyL7Target(host string) (l7TargetKind, error) {
	if isIPv4Target(host) {
		key, err := parseCIDR(host)
		if err != nil {
			return 0, err
		}
		if key.Prefixlen < 32 {
			return 0, fmt.Errorf("invalid l7_allow_out host %s: subnet CIDR not supported for L7 rules, use a single host IP or a domain name", host) //nolint:err113
		}
		return l7KindCIDR, nil
	}
	if strings.Contains(host, "/") {
		return 0, fmt.Errorf("invalid l7_allow_out CIDR target: %s", host) //nolint:err113
	}
	if net.ParseIP(host) != nil || isDottedDecimalLikeTarget(host) {
		return 0, fmt.Errorf("unsupported l7_allow_out IP target: %s", host) //nolint:err113
	}
	if !isDNSAllowTarget(host) {
		return 0, fmt.Errorf("invalid l7_allow_out domain target: %s", host) //nolint:err113
	}
	return l7KindDomain, nil
}

func l7GroupKey(host string) (string, error) {
	kind, err := classifyL7Target(host)
	if err != nil {
		return "", err
	}
	if kind == l7KindCIDR {
		key, err := parseCIDR(host)
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("cidr:%d:%08x", key.Prefixlen, key.IP), nil
	}
	return "dns:" + normalizeDomainName(host), nil
}

// buildL7Plan validates and splits L7Target entries into:
//   - static IPv4 /32 allow_out_v3 entries (`l7CIDRs`)
//   - static port steering tuples (`domainPorts`, host-order L7Port) projected
//     from any domain-based L7Target entries.
func buildL7Plan(targets []L7Target) (l7CIDRs []allowOutPolicyEntry, domainPorts []L7Port, err error) {
	type hostState struct {
		raw         string
		kind        l7TargetKind
		portScheme  map[uint16]uint8 // NBO port -> scheme
		portOrder   []uint16
		anyExplicit bool
	}
	byHost := make(map[string]*hostState, len(targets))
	hostOrder := make([]string, 0, len(targets))

	for _, tgt := range targets {
		host := strings.TrimSpace(tgt.Host)
		kind, cerr := classifyL7Target(host)
		if cerr != nil {
			return nil, nil, cerr
		}
		gkey, gerr := l7GroupKey(host)
		if gerr != nil {
			return nil, nil, gerr
		}
		st, ok := byHost[gkey]
		if !ok {
			st = &hostState{raw: host, kind: kind, portScheme: make(map[uint16]uint8)}
			byHost[gkey] = st
			hostOrder = append(hostOrder, gkey)
		}
		if tgt.Port == 0 && tgt.Scheme == L7SchemeNone {
			for _, def := range expandDefaultPortSet() {
				if existing, ok := st.portScheme[def.Port]; ok {
					if existing != def.Scheme {
						return nil, nil, fmt.Errorf(
							"l7 rule conflict for %s port %d: scheme %d vs %d (via default set)", //nolint:err113
							host, ntohsPort(def.Port), existing, def.Scheme)
					}
				} else {
					st.portOrder = append(st.portOrder, def.Port)
				}
				st.portScheme[def.Port] = def.Scheme
			}
			continue
		}
		if tgt.Port == 0 || !isValidL7Scheme(tgt.Scheme) {
			return nil, nil, fmt.Errorf(
				"invalid l7 target %s: port and scheme must both be set (port=%d scheme=%d)", //nolint:err113
				host, tgt.Port, tgt.Scheme)
		}
		port := htonsPort(tgt.Port)
		if existing, ok := st.portScheme[port]; ok {
			if existing != tgt.Scheme {
				return nil, nil, fmt.Errorf(
					"l7 rule conflict for %s port %d: scheme %d vs %d", //nolint:err113
					host, tgt.Port, existing, tgt.Scheme)
			}
		} else {
			st.portOrder = append(st.portOrder, port)
		}
		st.portScheme[port] = tgt.Scheme
		st.anyExplicit = true
	}

	for _, gkey := range hostOrder {
		st := byHost[gkey]
		host := st.raw
		var ports []l7PortEntry
		if st.anyExplicit || len(st.portScheme) != len(expandDefaultPortSet()) {
			ports = make([]l7PortEntry, 0, len(st.portOrder))
			for _, p := range st.portOrder {
				ports = append(ports, l7PortEntry{Port: p, Scheme: st.portScheme[p]})
			}
			if len(ports) > maxL7PortsPerHost {
				return nil, nil, fmt.Errorf(
					"l7 rule exceeds %d port tuples for %s", //nolint:err113
					maxL7PortsPerHost, host)
			}
		}
		switch st.kind {
		case l7KindCIDR:
			key, perr := parseCIDR(host)
			if perr != nil {
				return nil, nil, perr
			}
			l7CIDRs = append(l7CIDRs, allowOutPolicyEntry{
				key:    key,
				flags:  uint8(netPolicyFlagL7Required),
				ports:  ports,
				source: host,
			})
		case l7KindDomain:
			effective := ports
			if len(effective) == 0 {
				effective = expandDefaultPortSet()
			}
			for _, p := range effective {
				domainPorts = append(domainPorts, L7Port{Port: ntohsPort(p.Port), Scheme: p.Scheme})
			}
		}
	}
	return l7CIDRs, domainPorts, nil
}

// buildL7SteerPorts merges all per-sandbox L7 steering ports (from explicit
// MVMOptions.L7SteerPorts, domain targets in AllowOut, and domain targets in
// L7AllowOut), enforcing:
//   - port != 0 and scheme in {HTTP, HTTPS, TLS}
//   - single scheme per port across the entire sandbox
//   - at most maxL7SteerPorts (8) distinct ports per sandbox.
func buildL7SteerPorts(sources ...[]L7Port) ([]l7PortEntry, error) {
	byPort := make(map[uint16]uint8)
	for _, src := range sources {
		for _, p := range src {
			if p.Port == 0 || !isValidL7Scheme(p.Scheme) {
				return nil, fmt.Errorf("invalid l7 steer port: port=%d scheme=%d", p.Port, p.Scheme) //nolint:err113
			}
			if existing, ok := byPort[p.Port]; ok {
				if existing != p.Scheme {
					return nil, fmt.Errorf("conflicting L7 schemes on port %d: %s vs %s", p.Port, l7SchemeToString(existing), l7SchemeToString(p.Scheme)) //nolint:err113
				}
				continue
			}
			byPort[p.Port] = p.Scheme
		}
	}
	if len(byPort) == 0 {
		return nil, nil
	}
	if len(byPort) > maxL7SteerPorts {
		return nil, fmt.Errorf("sandbox L7 steered ports exceed maximum %d: got %d", maxL7SteerPorts, len(byPort)) //nolint:err113
	}
	hostPorts := make([]uint16, 0, len(byPort))
	for port := range byPort {
		hostPorts = append(hostPorts, port)
	}
	sort.Slice(hostPorts, func(i, j int) bool { return hostPorts[i] < hostPorts[j] })
	out := make([]l7PortEntry, 0, len(hostPorts))
	for _, port := range hostPorts {
		out = append(out, l7PortEntry{
			Port:   htonsPort(port),
			Scheme: byPort[port],
		})
	}
	return out, nil
}

func buildDenyOutPolicyEntries(cidrs []string) ([]denyOutPolicyEntry, error) {
	entries := make([]denyOutPolicyEntry, 0, len(cidrs))
	seen := make(map[lpmKey]struct{}, len(cidrs))
	for _, cidr := range cidrs {
		key, err := parseCIDR(cidr)
		if err != nil {
			return nil, err
		}
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		entries = append(entries, denyOutPolicyEntry{
			key:    key,
			source: cidr,
		})
	}
	return entries, nil
}

func buildNetPolicyPlan(opts MVMOptions) (*netPolicyPlan, error) {
	var allowOut []string
	if opts.AllowOut != nil {
		allowOut = *opts.AllowOut
	}
	allowOutCIDRs, domainTargets, portTargets, err := splitAllowOutTargets(allowOut)
	if err != nil {
		return nil, err
	}
	portEntries, err := buildPortRulePlan(portTargets)
	if err != nil {
		return nil, err
	}

	var l7Targets []L7Target
	if opts.L7AllowOut != nil {
		l7Targets = *opts.L7AllowOut
	}
	l7CIDRs, l7DomainPorts, err := buildL7Plan(l7Targets)
	if err != nil {
		return nil, err
	}

	baseAllowOutEntries, err := buildAllowOutPolicyEntries(allowOutCIDRs)
	if err != nil {
		return nil, err
	}
	allowOutEntries := mergeAllowOutWithL7(baseAllowOutEntries, l7CIDRs)

	if err := checkPortRuleL7Conflicts(portEntries, allowOutEntries); err != nil {
		return nil, err
	}

	// Collect per-sandbox static L7 steering ports from:
	//   1) opts.L7SteerPorts (explicit steering table from Cubelet)
	//   2) domain targets in opts.AllowOut (bare -> {80/http, 443/https}, scoped -> (port, scheme))
	//   3) domain targets in opts.L7AllowOut
	var allowDomainPorts []L7Port
	for _, dt := range domainTargets {
		if dt.port == 0 {
			allowDomainPorts = append(allowDomainPorts,
				L7Port{Port: 80, Scheme: L7SchemeHTTP},
				L7Port{Port: 443, Scheme: L7SchemeHTTPS},
			)
		} else {
			allowDomainPorts = append(allowDomainPorts, L7Port{Port: dt.port, Scheme: dt.scheme})
		}
	}
	var explicitSteer []L7Port
	if opts.L7SteerPorts != nil {
		explicitSteer = *opts.L7SteerPorts
	}
	l7SteerPorts, err := buildL7SteerPorts(explicitSteer, allowDomainPorts, l7DomainPorts)
	if err != nil {
		return nil, err
	}

	var denyOutEntries []denyOutPolicyEntry
	if opts.AllowInternetAccess != nil && !*opts.AllowInternetAccess {
		denyOutEntries, err = buildDenyOutPolicyEntries([]string{"0.0.0.0/0"})
	} else if opts.DenyOut != nil {
		denyOutEntries, err = buildDenyOutPolicyEntries(*opts.DenyOut)
	}
	if err != nil {
		return nil, err
	}

	var policyFlags uint8
	if len(l7SteerPorts) > 0 {
		policyFlags |= policyFlagL7SteerEnabled
	}

	plan := &netPolicyPlan{
		allowOutEntries:     allowOutEntries,
		allowOutPortEntries: portEntries,
		denyOutEntries:      denyOutEntries,
		policyFlags:         policyFlags,
		l7SteerPorts:        l7SteerPorts,
	}
	if err := validateNetPolicyPlan(plan); err != nil {
		return nil, err
	}
	return plan, nil
}

func mergeAllowOutWithL7(base, l7 []allowOutPolicyEntry) []allowOutPolicyEntry {
	if len(l7) == 0 {
		return base
	}
	byKey := make(map[lpmKey]int, len(base)+len(l7))
	out := make([]allowOutPolicyEntry, 0, len(base)+len(l7))
	for _, e := range base {
		byKey[e.key] = len(out)
		out = append(out, e)
	}
	for _, e := range l7 {
		if idx, ok := byKey[e.key]; ok {
			out[idx].flags |= e.flags | netPolicyFlagL3Allowed
			out[idx].ports = e.ports
			continue
		}
		byKey[e.key] = len(out)
		out = append(out, e)
	}
	return out
}

func appendDenyOutPolicyEntries(dst, src []denyOutPolicyEntry) []denyOutPolicyEntry {
	if len(src) == 0 {
		return dst
	}
	seen := make(map[lpmKey]struct{}, len(dst)+len(src))
	for _, entry := range dst {
		seen[entry.key] = struct{}{}
	}
	for _, entry := range src {
		if _, ok := seen[entry.key]; ok {
			continue
		}
		seen[entry.key] = struct{}{}
		dst = append(dst, entry)
	}
	return dst
}

func effectiveDenyOutEntriesForReplace(plan *netPolicyPlan) []denyOutPolicyEntry {
	if plan == nil {
		return nil
	}
	entries := make([]denyOutPolicyEntry, len(plan.denyOutEntries), len(plan.denyOutEntries)+len(alwaysDeniedSandboxEntries))
	copy(entries, plan.denyOutEntries)
	return appendDenyOutPolicyEntries(entries, alwaysDeniedSandboxEntries)
}

func expandedAllowOutEntryCount(entries []allowOutPolicyEntry) int {
	defaultPorts := len(expandDefaultPortSet())
	total := 0
	for _, e := range entries {
		if e.flags&netPolicyFlagL7Required != 0 {
			n := len(e.ports)
			if n == 0 {
				n = defaultPorts
			}
			if e.flags&netPolicyFlagL3Allowed != 0 {
				n++
			}
			total += n
			continue
		}
		total++
	}
	return total
}

func validateNetPolicyPlan(plan *netPolicyPlan) error {
	allowRows := expandedAllowOutEntryCount(plan.allowOutEntries) + portRuleRowCount(plan.allowOutPortEntries)
	if err := validateNetPolicyEntryCount("network.allow_out_v3", allowRows, maxNetPolicyEntries); err != nil {
		return err
	}
	return validateNetPolicyEntryCount("network.deny_out", len(effectiveDenyOutEntriesForReplace(plan)), maxNetPolicyEntries)
}

func validateNetPolicyEntryCount(field string, count int, maxEntries int) error {
	if count <= maxEntries {
		return nil
	}
	return fmt.Errorf("%s exceeds maximum entries: got %d, max %d", field, count, maxEntries) //nolint:err113
}

// splitAllowOutTargets separates user-facing allow_out targets into:
//   - IPv4/CIDR entries for allow_out_v3
//   - Domain entries (bare or "<domain>:<port>:http|https|tls") for L7 port steering
//   - IP port-scoped entries ("<ip>:<port>:tcp|udp", "<ip>:icmp") for allow_out_v3
func splitAllowOutTargets(targets []string) ([]string, []domainPortTarget, []portTarget, error) {
	cidrs := make([]string, 0, len(targets))
	var domains []domainPortTarget
	var ports []portTarget
	for _, rawTarget := range targets {
		target := strings.TrimSpace(rawTarget)
		if target == "" {
			return nil, nil, nil, fmt.Errorf("invalid allow_out target: empty") //nolint:err113
		}
		if isPortScopedTarget(target) {
			pt, dt, err := parseScopedAllowOutTarget(target)
			if err != nil {
				return nil, nil, nil, err
			}
			if dt != nil {
				domains = append(domains, *dt)
			} else if pt != nil {
				ports = append(ports, *pt)
			}
			continue
		}
		if isIPv4Target(target) {
			cidrs = append(cidrs, target)
			continue
		}
		if strings.Contains(target, "/") {
			return nil, nil, nil, fmt.Errorf("invalid allow_out CIDR target: %s", target) //nolint:err113
		}
		if net.ParseIP(target) != nil || isDottedDecimalLikeTarget(target) {
			return nil, nil, nil, fmt.Errorf("unsupported allow_out IP target: %s", target) //nolint:err113
		}
		if !isDNSAllowTarget(target) {
			return nil, nil, nil, fmt.Errorf("invalid allow_out domain target: %s", target) //nolint:err113
		}
		domains = append(domains, domainPortTarget{
			raw:    target,
			domain: normalizeDomainName(target),
		})
	}
	return cidrs, domains, ports, nil
}

func isIPv4Target(target string) bool {
	if strings.Contains(target, "/") {
		ip, _, err := net.ParseCIDR(target)
		return err == nil && ip.To4() != nil
	}
	ip := net.ParseIP(target)
	return ip != nil && ip.To4() != nil
}

func isDottedDecimalLikeTarget(target string) bool {
	parts := strings.Split(strings.TrimSuffix(target, "."), ".")
	if len(parts) != net.IPv4len {
		return false
	}
	for _, part := range parts {
		if part == "" {
			return false
		}
		for _, ch := range part {
			if ch < '0' || ch > '9' {
				return false
			}
		}
	}
	return true
}

// IsAllowOutDomainTarget reports whether an allow_out target is a domain
// target (bare domain or "<domain>:<port>:http|https|tls") rather than an
// IPv4, CIDR, or IP port-scoped target.
func IsAllowOutDomainTarget(target string) bool {
	_, _, _, isDomain, err := ParseAllowOutDomainTarget(target)
	return err == nil && isDomain
}

func isDNSAllowTarget(target string) bool {
	domain := strings.ToLower(strings.TrimSuffix(target, "."))
	if strings.HasPrefix(domain, "*.") {
		domain = domain[2:]
	} else if strings.Contains(domain, "*") {
		return false
	}
	if domain == "" || len(domain) >= maxDNSNameLen-1 {
		return false
	}
	return isValidDNSDomainName(domain)
}

func isValidDNSDomainName(domain string) bool {
	labels := strings.Split(domain, ".")
	for _, label := range labels {
		if label == "" || len(label) > 63 {
			return false
		}
		for i, ch := range label {
			isAlphaNum := (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9')
			if !isAlphaNum && ch != '-' {
				return false
			}
			if ch == '-' && (i == 0 || i == len(label)-1) {
				return false
			}
		}
	}
	return true
}

func populateDenyOutInner(inner *ebpf.Map, entries []denyOutPolicyEntry) error {
	val := uint32(netPolicyValueStatic)
	for _, entry := range entries {
		if err := inner.Update(&entry.key, &val, ebpf.UpdateAny); err != nil {
			return fmt.Errorf("inner map update failed: %w, cidr: %s", err, entry.source)
		}
	}
	return nil
}

type allowOutRow struct {
	key lpmKeyV3
	val netPolicyValueV3
}

func expandAllowOutEntry(entry allowOutPolicyEntry) []allowOutRow {
	plainRow := func(flags uint8) allowOutRow {
		return allowOutRow{
			key: lpmKeyV3{Prefixlen: entry.key.Prefixlen, IP: entry.key.IP},
			val: netPolicyValueV3{Flags: flags, KeyPrefixlen: uint8(entry.key.Prefixlen)},
		}
	}
	if entry.flags&netPolicyFlagL7Required == 0 {
		return []allowOutRow{plainRow(entry.flags)}
	}

	ports := entry.ports
	if len(ports) == 0 {
		ports = expandDefaultPortSet()
	}
	rows := make([]allowOutRow, 0, len(ports)+1)
	for _, p := range ports {
		rows = append(rows, l7Row(entry.key.IP, entry.flags, p))
	}
	if entry.flags&netPolicyFlagL3Allowed != 0 {
		rows = append(rows, plainRow(entry.flags&^(netPolicyFlagL7Required|netPolicyFlagL3Allowed)))
	}
	return rows
}

// UpdateTAPDevicePolicy converges an already-registered TAP's egress policy on
// opts, then bumps the sandbox's policy generation so the datapath re-evaluates
// established flows.
func UpdateTAPDevicePolicy(ifindex uint32, opts MVMOptions) error {
	if err := applyPolicyPlan(ifindex, opts); err != nil {
		return err
	}
	return bumpPolicyVersion(ifindex)
}

func applyPolicyPlan(ifindex uint32, opts MVMOptions) error {
	plan, err := buildNetPolicyPlan(opts)
	if err != nil {
		return err
	}
	mgr, err := GetNetPolicyManager(ifindex)
	if err != nil {
		return err
	}
	if err := mgr.applyUpdate(plan); err != nil {
		return fmt.Errorf("apply net policy failed: %w", err)
	}
	return setMVMPolicyState(ifindex, plan.policyFlags, plan.l7SteerPorts)
}

func bumpPolicyVersion(ifindex uint32) error {
	m, err := loadPinnedMap(MapNameIfindexToMVMMetadata)
	if err != nil {
		return err
	}
	defer m.Close()

	var meta mvmMetadata
	if err := m.Lookup(&ifindex, &meta); err != nil {
		return fmt.Errorf("map.Lookup failed: %w, name: %s", err, MapNameIfindexToMVMMetadata)
	}
	meta.PolicyVersion++
	if err := m.Update(&ifindex, &meta, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("map.Update failed: %w, name: %s", err, MapNameIfindexToMVMMetadata)
	}
	return nil
}

func applyNetPolicy(ifindex uint32, opts MVMOptions) error {
	return applyPolicyPlan(ifindex, opts)
}

func replaceNetPolicy(ifindex uint32, opts MVMOptions) error {
	return applyPolicyPlan(ifindex, opts)
}
