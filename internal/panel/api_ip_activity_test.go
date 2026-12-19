package panel

import (
	"net/netip"
	"testing"
)

func TestIPActivityKind(t *testing.T) {
	for ip, want := range map[string]string{
		"8.8.8.8": "public", "2606:4700:4700::1111": "public",
		"::ffff:10.0.0.5": "private", "::1": "private", "fe80::a%eth0": "private",
		"100.64.5.8": "special", "192.0.2.9": "special", "2001:db8::5": "special",
		"::": "special", "255.255.255.255": "special", "ff01::1": "special",
	} {
		if got := ipActivityKind(netip.MustParseAddr(ip)); got != want {
			t.Errorf("%s classified %q, want %q", ip, got, want)
		}
	}
}
