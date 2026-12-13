package cubevs

import (
	"reflect"
	"testing"

	"golang.org/x/sys/unix"
)

func TestSessionClassificationStrings(t *testing.T) {
	for _, tt := range []struct {
		value uint8
		want  string
	}{
		{packetClassSNAT, "snat"},
		{packetClassL7Proxy, "l7_proxy"},
		{packetClassPortMapping, "port_mapping"},
		{9, "unknown(9)"},
	} {
		if got := packetClassToString(tt.value); got != tt.want {
			t.Fatalf("packetClassToString(%d)=%q, want %q", tt.value, got, tt.want)
		}
	}

	for _, tt := range []struct {
		value uint8
		want  string
	}{
		{L7SchemeNone, "none"},
		{L7SchemeHTTP, "http"},
		{L7SchemeHTTPS, "https"},
		{L7SchemeTLS, "tls"},
		{9, "unknown(9)"},
	} {
		if got := l7SchemeToString(tt.value); got != tt.want {
			t.Fatalf("l7SchemeToString(%d)=%q, want %q", tt.value, got, tt.want)
		}
	}
}

func TestBusinessMapNamesReturnsCopy(t *testing.T) {
	names := BusinessMapNames()
	if len(names) == 0 {
		t.Fatal("BusinessMapNames returned empty list")
	}

	names[0] = "mutated"
	if got := BusinessMapNames()[0]; got == "mutated" {
		t.Fatal("BusinessMapNames returned shared backing array")
	}
}

func TestNormalizeBusinessMapNames(t *testing.T) {
	got, err := normalizeBusinessMapNames([]string{
		MapNameDenyOut,
		MapNameDenyOut,
		MapNameAllowOutV3,
	})
	if err != nil {
		t.Fatalf("normalizeBusinessMapNames returned error: %v", err)
	}

	want := []string{MapNameDenyOut, MapNameAllowOutV3}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("normalizeBusinessMapNames()=%v, want %v", got, want)
	}
}

func TestNormalizeBusinessMapNamesAll(t *testing.T) {
	got, err := normalizeBusinessMapNames([]string{"all"})
	if err != nil {
		t.Fatalf("normalizeBusinessMapNames returned error: %v", err)
	}
	if !reflect.DeepEqual(got, BusinessMapNames()) {
		t.Fatalf("normalizeBusinessMapNames(all)=%v, want all business maps", got)
	}
}

func TestDumpSessionKey(t *testing.T) {
	key := sessionKey{
		SourceIP:   ipToUint32([]byte{10, 0, 0, 2}),
		TargetIP:   ipToUint32([]byte{8, 8, 8, 8}),
		SourcePort: htons(12345),
		TargetPort: htons(443),
		Version:    7,
		Protocol:   unix.IPPROTO_TCP,
	}

	got := dumpSessionKey(key)
	if got.SourceIP != "10.0.0.2" || got.TargetIP != "8.8.8.8" {
		t.Fatalf("dumpSessionKey IPs=%s->%s, want 10.0.0.2->8.8.8.8", got.SourceIP, got.TargetIP)
	}
	if got.SourcePort != 12345 || got.TargetPort != 443 {
		t.Fatalf("dumpSessionKey ports=%d->%d, want 12345->443", got.SourcePort, got.TargetPort)
	}
	if got.ProtocolName != "tcp" {
		t.Fatalf("ProtocolName=%q, want tcp", got.ProtocolName)
	}
}

func TestL7PortEntriesToDumpRendersHostByteOrder(t *testing.T) {
	ports := []l7PortEntry{
		{Port: htonsPort(8443), Scheme: L7SchemeHTTPS},
		{Port: htonsPort(8080), Scheme: L7SchemeHTTP},
		{Port: htonsPort(9443), Scheme: L7SchemeTLS},
	}

	got := l7PortEntriesToDump(ports, 3)
	if len(got) != 3 {
		t.Fatalf("len(got)=%d, want 3", len(got))
	}
	if got[0].Port != 8443 || got[0].Scheme != "https" {
		t.Fatalf("entry[0]=%+v, want port 8443 scheme https", got[0])
	}
	if got[1].Port != 8080 || got[1].Scheme != "http" {
		t.Fatalf("entry[1]=%+v, want port 8080 scheme http", got[1])
	}
	if got[2].Port != 9443 || got[2].Scheme != "tls" {
		t.Fatalf("entry[2]=%+v, want port 9443 scheme tls", got[2])
	}

	if got := l7PortEntriesToDump(ports, 0); got != nil {
		t.Fatalf("count=0 rendered %v, want nil", got)
	}
}
