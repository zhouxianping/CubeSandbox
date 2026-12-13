package cubevs

import (
	"net"
	"testing"
	"unsafe"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

func boolPtr(b bool) *bool { return &b }

func TestBuildNetPolicyPlanStaticL7SteerPorts(t *testing.T) {
	allow := []string{
		"8.8.8.8:53:udp",
		"1.2.3.4",
		"example.com",
		"api.example.com:8443:https",
		"grpc.example.com:9443:tls",
	}
	l7 := []L7Target{
		{Host: "2.3.4.5", Port: 8080, Scheme: L7SchemeHTTP},
		{Host: "other.example.com", Port: 8080, Scheme: L7SchemeHTTP},
	}
	plan, err := buildNetPolicyPlan(MVMOptions{
		AllowInternetAccess: boolPtr(false),
		AllowOut:            &allow,
		L7AllowOut:          &l7,
	})
	if err != nil {
		t.Fatalf("buildNetPolicyPlan: %v", err)
	}
	if plan.policyFlags&policyFlagL7SteerEnabled == 0 {
		t.Fatalf("policyFlags=%#x, want L7 steer enabled", plan.policyFlags)
	}
	// Expected steered ports (sorted ascending): 80/http, 443/https, 8080/http, 8443/https, 9443/tls.
	want := []L7Port{
		{Port: 80, Scheme: L7SchemeHTTP},
		{Port: 443, Scheme: L7SchemeHTTPS},
		{Port: 8080, Scheme: L7SchemeHTTP},
		{Port: 8443, Scheme: L7SchemeHTTPS},
		{Port: 9443, Scheme: L7SchemeTLS},
	}
	got := l7EntriesToPorts(plan.l7SteerPorts)
	if len(got) != len(want) {
		t.Fatalf("l7SteerPorts=%+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("l7SteerPorts[%d]=%+v, want %+v", i, got[i], want[i])
		}
	}
	// 1.2.3.4 plain + 2.3.4.5 L7 = 2 allowOutEntries; 8.8.8.8:53:udp = 1 allowOutPortEntry.
	if len(plan.allowOutEntries) != 2 {
		t.Fatalf("len(allowOutEntries)=%d, want 2", len(plan.allowOutEntries))
	}
	if len(plan.allowOutPortEntries) != 1 {
		t.Fatalf("len(allowOutPortEntries)=%d, want 1", len(plan.allowOutPortEntries))
	}
}

func TestBuildNetPolicyPlanRejectsPerSandboxSchemeConflict(t *testing.T) {
	allow := []string{
		"a.example.com:8443:https",
		"b.example.com:8443:tls",
	}
	if _, err := buildNetPolicyPlan(MVMOptions{AllowOut: &allow}); err == nil {
		t.Fatal("expected error for conflicting schemes on port 8443 within one sandbox")
	}

	// Conflict between explicit L7SteerPorts and AllowOut bare domain (port 443).
	allowBare := []string{"example.com"}
	steer := []L7Port{{Port: 443, Scheme: L7SchemeTLS}}
	if _, err := buildNetPolicyPlan(MVMOptions{AllowOut: &allowBare, L7SteerPorts: &steer}); err == nil {
		t.Fatal("expected error for conflicting port 443 scheme (https vs tls)")
	}
}

func TestBuildNetPolicyPlanRejectsMoreThanEightSteeredPorts(t *testing.T) {
	steer := []L7Port{
		{Port: 80, Scheme: L7SchemeHTTP},
		{Port: 443, Scheme: L7SchemeHTTPS},
		{Port: 8001, Scheme: L7SchemeHTTP},
		{Port: 8002, Scheme: L7SchemeHTTP},
		{Port: 8003, Scheme: L7SchemeHTTPS},
		{Port: 8004, Scheme: L7SchemeHTTPS},
		{Port: 8005, Scheme: L7SchemeTLS},
		{Port: 8006, Scheme: L7SchemeTLS},
		{Port: 8007, Scheme: L7SchemeTLS},
	}
	if _, err := buildNetPolicyPlan(MVMOptions{L7SteerPorts: &steer}); err == nil {
		t.Fatal("expected error when steered ports exceed maxL7SteerPorts (8)")
	}
}

func TestBuildNetPolicyPlanRejectsDomainL4Protocols(t *testing.T) {
	for _, target := range []string{"example.com:993:tcp", "example.com:53:udp", "example.com:icmp"} {
		allow := []string{target}
		if _, err := buildNetPolicyPlan(MVMOptions{AllowOut: &allow}); err == nil {
			t.Fatalf("expected error for unsupported domain L4 target %q", target)
		}
	}
}

func TestIsAllowOutDomainTarget(t *testing.T) {
	cases := []struct {
		target string
		want   bool
	}{
		{"example.com", true},
		{"*.example.com", true},
		{"api.example.com:8443:https", true},
		{"api.example.com:8080:http", true},
		{"grpc.example.com:443:tls", true},
		{"1.2.3.4", false},
		{"1.2.3.0/24", false},
		{"8.8.8.8:53:udp", false},
		{"8.8.8.8:icmp", false},
		{"example.com:993:tcp", false},
	}
	for _, tc := range cases {
		if got := IsAllowOutDomainTarget(tc.target); got != tc.want {
			t.Fatalf("IsAllowOutDomainTarget(%q)=%v, want %v", tc.target, got, tc.want)
		}
	}
}

// pinPolicyMaps mounts a scratch bpffs, pins allow_out_v3 and deny_out, and
// creates this ifindex's inner maps.
func pinPolicyMaps(t *testing.T, ifindex uint32) {
	t.Helper()
	clearPolicyInnerCacheForTest()
	clearNetPolicyManagersForTest()
	SetPolicySnapshotDir(t.TempDir())
	t.Cleanup(func() {
		clearPolicyInnerCacheForTest()
		clearNetPolicyManagersForTest()
	})
	mountBpffs(t)

	allowOut := newAllowOutV3OuterMap(t)
	if err := allowOut.Pin(pinPath(MapNameAllowOutV3)); err != nil {
		t.Fatalf("pin %s: %v", MapNameAllowOutV3, err)
	}
	denyOut := newDenyOutOuterMap(t)
	if err := denyOut.Pin(pinPath(MapNameDenyOut)); err != nil {
		t.Fatalf("pin %s: %v", MapNameDenyOut, err)
	}
	if err := initNetPolicy(ifindex); err != nil {
		t.Fatalf("initNetPolicy: %v", err)
	}
}

func newDenyOutOuterMap(t *testing.T) *ebpf.Map {
	t.Helper()
	outer, err := ebpf.NewMap(&ebpf.MapSpec{
		Type:       ebpf.HashOfMaps,
		KeySize:    uint32(unsafe.Sizeof(uint32(0))),
		ValueSize:  uint32(unsafe.Sizeof(uint32(0))),
		MaxEntries: maxNetPolicyEntries,
		InnerMap: &ebpf.MapSpec{
			Type:       ebpf.LPMTrie,
			KeySize:    uint32(unsafe.Sizeof(lpmKey{})),
			ValueSize:  uint32(unsafe.Sizeof(uint32(0))),
			MaxEntries: maxNetPolicyEntries,
			Flags:      unix.BPF_F_NO_PREALLOC,
		},
	})
	if err != nil {
		t.Fatalf("create deny_out outer map: %v", err)
	}
	t.Cleanup(func() { outer.Close() })
	return outer
}

func pinTAPMetadataMaps(t *testing.T) {
	t.Helper()
	pinTAPMetadataMapsWithMetrics(t, true)
}

func pinTAPMetadataMapsWithoutMetrics(t *testing.T) {
	t.Helper()
	pinTAPMetadataMapsWithMetrics(t, false)
}

func pinTAPMetadataMapsWithMetrics(t *testing.T, withMetrics bool) {
	t.Helper()
	pin := func(name string, valueSize, flags uint32) {
		m, err := ebpf.NewMap(&ebpf.MapSpec{
			Type:       ebpf.Hash,
			KeySize:    uint32(unsafe.Sizeof(uint32(0))),
			ValueSize:  valueSize,
			MaxEntries: maxNetPolicyEntries,
			Flags:      flags,
		})
		if err != nil {
			t.Fatalf("create %s: %v", name, err)
		}
		t.Cleanup(func() { m.Close() })
		if err := m.Pin(pinPath(name)); err != nil {
			t.Fatalf("pin %s: %v", name, err)
		}
	}
	pin(MapNameIfindexToMVMMetadata, uint32(unsafe.Sizeof(mvmMetadata{})), 0)
	pin(MapNameMVMIPToIfindex, uint32(unsafe.Sizeof(uint32(0))), 0)
	if withMetrics {
		pin(MapNameSandboxMetrics, uint32(unsafe.Sizeof(sandboxMetricsValue{})), unix.BPF_F_NO_PREALLOC)
	}
}

func mustInner(t *testing.T, mapName string, ifindex uint32) *ebpf.Map {
	t.Helper()
	outer, err := loadPinnedMap(mapName)
	if err != nil {
		t.Fatalf("load %s: %v", mapName, err)
	}
	defer outer.Close()
	inner, err := lookupInnerMap(outer, ifindex, mapName)
	if err != nil {
		t.Fatalf("lookup %s inner for ifindex %d: %v", mapName, ifindex, err)
	}
	return inner
}

func TestBumpPolicyVersionAdvancesGeneration(t *testing.T) {
	mountBpffs(t)
	pinTAPMetadataMaps(t)
	ifindex := uint32(404)
	ip := net.ParseIP("10.0.0.5")
	if err := UpsertTAPDeviceMetadata(ifindex, ip, "sandbox-404", 7); err != nil {
		t.Fatalf("UpsertTAPDeviceMetadata: %v", err)
	}
	if err := setMVMPolicyState(ifindex, policyFlagL7SteerEnabled, []l7PortEntry{{Port: htonsPort(443), Scheme: L7SchemeHTTPS}}); err != nil {
		t.Fatalf("setMVMPolicyState: %v", err)
	}
	if err := bumpPolicyVersion(ifindex); err != nil {
		t.Fatalf("bumpPolicyVersion: %v", err)
	}
	// UpsertTAPDeviceMetadata (recovery) must preserve PolicyVersion & L7Ports.
	if err := UpsertTAPDeviceMetadata(ifindex, ip, "sandbox-404", 8); err != nil {
		t.Fatalf("second UpsertTAPDeviceMetadata: %v", err)
	}

	m, err := loadPinnedMap(MapNameIfindexToMVMMetadata)
	if err != nil {
		t.Fatalf("load %s: %v", MapNameIfindexToMVMMetadata, err)
	}
	defer m.Close()
	var meta mvmMetadata
	if err := m.Lookup(&ifindex, &meta); err != nil {
		t.Fatalf("lookup metadata: %v", err)
	}
	if meta.PolicyVersion != 1 {
		t.Fatalf("PolicyVersion=%d, want 1", meta.PolicyVersion)
	}
	if meta.PolicyFlags != policyFlagL7SteerEnabled || meta.L7PortCount != 1 || meta.L7Ports[0].Port != htonsPort(443) {
		t.Fatalf("L7 steer metadata lost across upsert: %+v", meta)
	}
}
