package cubevs

import (
	"encoding/json"
	"errors"
	"net"
	"testing"

	"github.com/cilium/ebpf"
)

func TestPolicySnapshotPreservesUnknownExtraFields(t *testing.T) {
	raw := `{"schema_version":1,"ifindex":12,"generation":3,"updated_at_ns":99,"future_field":{"x":42}}`
	var snap PolicySnapshot
	if err := json.Unmarshal([]byte(raw), &snap); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if snap.Ifindex != 12 || snap.Generation != 3 {
		t.Fatalf("decoded=%+v", snap)
	}
	if _, ok := snap.Extra["future_field"]; !ok {
		t.Fatalf("Extra missing future_field: %+v", snap.Extra)
	}
	re, err := json.Marshal(&snap)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	var round map[string]any
	if err := json.Unmarshal(re, &round); err != nil {
		t.Fatalf("Unmarshal round-trip: %v", err)
	}
	if _, ok := round["future_field"]; !ok {
		t.Fatalf("round-trip dropped future_field: %s", string(re))
	}
}

func TestApplyAndCleanupTAPDevicePolicyWithBpffs(t *testing.T) {
	ifindex := uint32(55)
	pinPolicyMaps(t, ifindex)
	pinTAPMetadataMapsWithoutMetrics(t)

	ip := net.ParseIP("10.0.0.55")
	allow := []string{"1.2.3.4", "8.8.8.8:53:udp", "api.example.com:8443:https", "grpc.example.com:9443:tls"}
	if err := AddTAPDevice(ifindex, ip, "sb-55", 1, MVMOptions{
		AllowInternetAccess: boolPtr(false),
		AllowOut:            &allow,
	}); err != nil {
		t.Fatalf("AddTAPDevice: %v", err)
	}

	// Verify mvm_meta carries the static L7 steering table.
	metaMap, err := loadPinnedMap(MapNameIfindexToMVMMetadata)
	if err != nil {
		t.Fatalf("load metadata map: %v", err)
	}
	defer metaMap.Close()
	var meta mvmMetadata
	if err := metaMap.Lookup(&ifindex, &meta); err != nil {
		t.Fatalf("lookup mvm_meta: %v", err)
	}
	if meta.PolicyFlags != policyFlagL7SteerEnabled || meta.L7PortCount != 2 {
		t.Fatalf("unexpected mvm_meta policy state: flags=%#x count=%d", meta.PolicyFlags, meta.L7PortCount)
	}

	// Update policy removing domains -> L7 steer ports cleared, PolicyVersion bumped.
	allowIPOnly := []string{"1.2.3.4"}
	if err := UpdateTAPDevicePolicy(ifindex, MVMOptions{
		AllowInternetAccess: boolPtr(false),
		AllowOut:            &allowIPOnly,
	}); err != nil {
		t.Fatalf("UpdateTAPDevicePolicy: %v", err)
	}
	if err := metaMap.Lookup(&ifindex, &meta); err != nil {
		t.Fatalf("lookup mvm_meta after update: %v", err)
	}
	if meta.PolicyFlags != 0 || meta.L7PortCount != 0 || meta.PolicyVersion != 1 {
		t.Fatalf("after update: flags=%#x count=%d policyVer=%d, want 0/0/1",
			meta.PolicyFlags, meta.L7PortCount, meta.PolicyVersion)
	}

	// CleanupTAPDevicePolicy flushes maps and clears metadata policy fields.
	if err := CleanupTAPDevicePolicy(ifindex); err != nil {
		t.Fatalf("CleanupTAPDevicePolicy: %v", err)
	}
	allowInner := mustInner(t, MapNameAllowOutV3, ifindex)
	k := lpmKeyV3{Prefixlen: 32, IP: mustParseCIDRForTest(t, "1.2.3.4/32").IP}
	var v netPolicyValueV3
	if err := allowInner.Lookup(&k, &v); !errors.Is(err, ebpf.ErrKeyNotExist) {
		t.Fatalf("allow_out_v3 entry survived cleanup: err=%v", err)
	}
}
