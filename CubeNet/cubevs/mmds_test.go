package cubevs

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target $GOARCH mmdsgw ../src/mmds_test.bpf.c -- -I../vmlinux/$GOARCH

import (
	"encoding/binary"
	"net"
	"testing"

	"github.com/cilium/ebpf"
)

// MMDS datapath tests. Requests run through the production from_cube
// (portmap harness), replies through the production from_envoy (mmdsgw
// harness); both record bpf_redirect() instead of executing it.
//
// Address plan (shipped .rodata defaults unless noted):
//   - guest inner IP: 169.254.68.6, gateway 169.254.68.5
//   - cube-dev:       203.0.113.1, cubegw0_ifindex = 216
//   - sandbox A:      192.168.0.10 on TAP ifindex 100 (reply path)
const (
	tcActShotRet = 2

	mmdsTestGuestIP   = "169.254.169.254"
	mmdsTestGuestPort = uint16(80)
	mmdsTestCubegw0IP = "203.0.113.1"
	mmdsTestGatewayIP = "169.254.68.5"
	mmdsTestTapIfidx  = uint32(100)
	mmdsTestClient    = uint16(40000)
)

func setMMDSHostPort(port uint16) func(*testing.T, *ebpf.CollectionSpec) {
	return func(t *testing.T, spec *ebpf.CollectionSpec) {
		t.Helper()
		v := spec.Variables[globalNameMMDSHostPort]
		if v == nil {
			t.Fatalf("%s missing from spec", globalNameMMDSHostPort)
		}
		if err := v.Set(htons(port)); err != nil {
			t.Fatalf("set %s: %v", globalNameMMDSHostPort, err)
		}
	}
}

// csum16 is the Internet checksum (RFC 1071) of b, seeded with sum.
func csum16(sum uint32, b []byte) uint16 {
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

func tcpPseudoSum(pkt []byte) uint32 {
	ip := pkt[14:34]
	var sum uint32
	for i := 12; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(ip[i:]))
	}
	sum += uint32(ip[9])
	sum += uint32(len(pkt) - 34)
	return sum
}

// fillChecksums writes valid IPv4 and TCP checksums into a packet built by
// buildTCPPacket.
func fillChecksums(pkt []byte) []byte {
	ip := pkt[14:34]
	binary.BigEndian.PutUint16(ip[10:12], 0)
	binary.BigEndian.PutUint16(ip[10:12], csum16(0, ip))
	tcp := pkt[34:]
	binary.BigEndian.PutUint16(tcp[16:18], 0)
	binary.BigEndian.PutUint16(tcp[16:18], csum16(tcpPseudoSum(pkt), tcp))
	return pkt
}

func assertChecksums(t *testing.T, pkt []byte) {
	t.Helper()
	if got := csum16(0, pkt[14:34]); got != 0 {
		t.Fatalf("IPv4 header checksum invalid (residual %#x)", got)
	}
	if got := csum16(tcpPseudoSum(pkt), pkt[34:]); got != 0 {
		t.Fatalf("TCP checksum invalid (residual %#x)", got)
	}
}

func mmdsRequest() []byte {
	return fillChecksums(buildTCPPacket(hairpinInnerIP, mmdsTestGuestIP, mmdsTestClient, mmdsTestGuestPort, 1000, 0, tcpFlagSYN))
}

func TestMMDSRequestRedirectedToHost(t *testing.T) {
	env := loadPortmapTestEnvWith(t, setMMDSHostPort(MMDSHostPort))
	env.setMvmMeta(t, 7, hairpinVmAIP)
	// MMDS must stay reachable under a deny-all egress policy.
	env.denyAll(t)

	ret, out, rec := env.runFromCube(t, mmdsRequest())
	if ret != tcActRedirectRet {
		t.Fatalf("from_cube returned %d, want TC_ACT_REDIRECT", ret)
	}
	if rec.Calls != 1 || rec.Ifindex != hairpinGwIfindex || rec.Flags != bpfFIngressFlag {
		t.Fatalf("redirect={calls:%d ifindex:%d flags:%d}, want {1 %d %d} (cube-dev ingress)",
			rec.Calls, rec.Ifindex, rec.Flags, hairpinGwIfindex, bpfFIngressFlag)
	}
	if out.srcIP.String() != hairpinVmAIP || out.sport != mmdsTestClient {
		t.Fatalf("src=%s:%d, want %s:%d", out.srcIP, out.sport, hairpinVmAIP, mmdsTestClient)
	}
	if out.dstIP.String() != mmdsTestCubegw0IP || out.dport != MMDSHostPort {
		t.Fatalf("dst=%s:%d, want %s:%d", out.dstIP, out.dport, mmdsTestCubegw0IP, MMDSHostPort)
	}
	if !out.syn {
		t.Fatal("SYN flag lost")
	}
}

func TestMMDSRequestChecksumsStayValid(t *testing.T) {
	env := loadPortmapTestEnvWith(t, setMMDSHostPort(MMDSHostPort))
	env.setMvmMeta(t, 7, hairpinVmAIP)
	env.resetRedirectLog(t)

	_, out, err := env.fromCube.Test(mmdsRequest())
	if err != nil {
		if bpfTestUnavailable(err) {
			t.Skipf("kernel BPF test-run unavailable: %v", err)
		}
		t.Fatalf("run from_cube: %v", err)
	}
	assertChecksums(t, out)
}

func TestMMDSRequestOnlyPort80Intercepted(t *testing.T) {
	env := loadPortmapTestEnvWith(t, setMMDSHostPort(MMDSHostPort))
	env.setMvmMeta(t, 7, hairpinVmAIP)
	env.denyAll(t)

	in := fillChecksums(buildTCPPacket(hairpinInnerIP, mmdsTestGuestIP, mmdsTestClient, 8080, 1000, 0, tcpFlagSYN))
	_, out, rec := env.runFromCube(t, in)
	if rec.Calls > 0 && rec.Ifindex == hairpinGwIfindex && rec.Flags == bpfFIngressFlag {
		t.Fatal("non-MMDS port to 169.254.169.254 must not reach cube-dev")
	}
	if out.dstIP.String() == mmdsTestCubegw0IP {
		t.Fatalf("dst rewritten to %s for a non-MMDS port", out.dstIP)
	}
}

func TestMMDSRequestDisabledFallsThrough(t *testing.T) {
	env := loadPortmapTestEnv(t) // shipped default: mmds_host_port = 0
	env.setMvmMeta(t, 7, hairpinVmAIP)
	env.denyAll(t)

	_, out, rec := env.runFromCube(t, mmdsRequest())
	if rec.Calls > 0 && rec.Ifindex == hairpinGwIfindex && rec.Flags == bpfFIngressFlag {
		t.Fatal("disabled MMDS must not redirect to cube-dev")
	}
	if out.dstIP.String() == mmdsTestCubegw0IP {
		t.Fatalf("dst rewritten to %s while MMDS is disabled", out.dstIP)
	}
}

func TestMMDSRequestFragmentDropped(t *testing.T) {
	env := loadPortmapTestEnvWith(t, setMMDSHostPort(MMDSHostPort))
	env.setMvmMeta(t, 7, hairpinVmAIP)

	in := buildTCPPacket(hairpinInnerIP, mmdsTestGuestIP, mmdsTestClient, mmdsTestGuestPort, 1000, 0, tcpFlagSYN)
	binary.BigEndian.PutUint16(in[14+6:14+8], 0x2000) // MF
	ret, _, rec := env.runFromCube(t, fillChecksums(in))
	if ret != tcActShotRet || rec.Calls != 0 {
		t.Fatalf("fragment: ret=%d redirects=%d, want TC_ACT_SHOT and no redirect", ret, rec.Calls)
	}
}

type mmdsReplyEnv struct {
	fromEnvoy *ebpf.Program
	redirect  *ebpf.Map
}

func loadMMDSReplyEnv(t *testing.T, port uint16) *mmdsReplyEnv {
	t.Helper()
	spec, err := loadMmdsgw()
	if err != nil {
		t.Fatalf("load mmdsgw spec: %v", err)
	}
	setMMDSHostPort(port)(t, spec)
	for _, m := range spec.Maps {
		m.Pinning = ebpf.PinNone
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		if bpfTestUnavailable(err) {
			t.Skipf("kernel BPF test unavailable: %v", err)
		}
		t.Fatalf("load mmdsgw collection: %v", err)
	}
	t.Cleanup(coll.Close)

	env := &mmdsReplyEnv{fromEnvoy: coll.Programs["from_envoy"], redirect: coll.Maps["redirect_log"]}
	ipToTap := coll.Maps["mvmip_to_ifindex"]
	if env.fromEnvoy == nil || env.redirect == nil || ipToTap == nil {
		t.Fatal("loaded mmdsgw programs or maps missing")
	}
	key := ipToUint32(net.ParseIP(hairpinVmAIP))
	tap := mmdsTestTapIfidx
	if err := ipToTap.Put(&key, &tap); err != nil {
		t.Fatalf("set mvmip_to_ifindex: %v", err)
	}
	return env
}

func (env *mmdsReplyEnv) run(t *testing.T, pkt []byte) (uint32, []byte, mmdsgwRedirectRecord) {
	t.Helper()
	zero := uint32(0)
	if err := env.redirect.Put(&zero, &mmdsgwRedirectRecord{}); err != nil {
		t.Fatalf("reset redirect_log: %v", err)
	}
	ret, out, err := env.fromEnvoy.Test(pkt)
	if err != nil {
		if bpfTestUnavailable(err) {
			t.Skipf("kernel BPF test-run unavailable: %v", err)
		}
		t.Fatalf("run from_envoy: %v", err)
	}
	var rec mmdsgwRedirectRecord
	if err := env.redirect.Lookup(&zero, &rec); err != nil {
		t.Fatalf("read redirect_log: %v", err)
	}
	return ret, out, rec
}

func TestMMDSReplyRestoresGuestVisibleSource(t *testing.T) {
	env := loadMMDSReplyEnv(t, MMDSHostPort)

	in := fillChecksums(buildTCPPacket(mmdsTestCubegw0IP, hairpinVmAIP, MMDSHostPort, mmdsTestClient, 5000, 1001, tcpFlagSYN|tcpFlagACK))
	ret, raw, rec := env.run(t, in)
	if ret != tcActRedirectRet || rec.Calls != 1 || rec.Ifindex != mmdsTestTapIfidx || rec.Flags != 0 {
		t.Fatalf("ret=%d redirect={calls:%d ifindex:%d flags:%d}, want REDIRECT {1 %d 0}",
			ret, rec.Calls, rec.Ifindex, rec.Flags, mmdsTestTapIfidx)
	}
	out := parseTCPPacket(t, raw)
	if out.srcIP.String() != mmdsTestGuestIP || out.sport != mmdsTestGuestPort {
		t.Fatalf("src=%s:%d, want %s:%d", out.srcIP, out.sport, mmdsTestGuestIP, mmdsTestGuestPort)
	}
	if out.dstIP.String() != hairpinInnerIP || out.dport != mmdsTestClient {
		t.Fatalf("dst=%s:%d, want %s:%d", out.dstIP, out.dport, hairpinInnerIP, mmdsTestClient)
	}
	assertChecksums(t, raw)
}

func TestMMDSReplyOtherCubegwTrafficUsesGateway(t *testing.T) {
	env := loadMMDSReplyEnv(t, MMDSHostPort)

	// Host-initiated traffic (e.g. Cubelet -> envd) keeps the gateway SNAT.
	in := fillChecksums(buildTCPPacket(mmdsTestCubegw0IP, hairpinVmAIP, 12345, 49983, 5000, 0, tcpFlagSYN))
	_, raw, rec := env.run(t, in)
	if rec.Calls != 1 || rec.Ifindex != mmdsTestTapIfidx {
		t.Fatalf("redirect={calls:%d ifindex:%d}, want {1 %d}", rec.Calls, rec.Ifindex, mmdsTestTapIfidx)
	}
	out := parseTCPPacket(t, raw)
	if out.srcIP.String() != mmdsTestGatewayIP || out.sport != 12345 {
		t.Fatalf("src=%s:%d, want %s:12345", out.srcIP, out.sport, mmdsTestGatewayIP)
	}
	assertChecksums(t, raw)
}

func TestMMDSReplyDisabledUsesGateway(t *testing.T) {
	env := loadMMDSReplyEnv(t, 0)

	in := fillChecksums(buildTCPPacket(mmdsTestCubegw0IP, hairpinVmAIP, MMDSHostPort, mmdsTestClient, 5000, 1001, tcpFlagSYN|tcpFlagACK))
	_, raw, _ := env.run(t, in)
	out := parseTCPPacket(t, raw)
	if out.srcIP.String() != mmdsTestGatewayIP || out.sport != MMDSHostPort {
		t.Fatalf("src=%s:%d, want %s:%d while MMDS is disabled", out.srcIP, out.sport, mmdsTestGatewayIP, MMDSHostPort)
	}
}
