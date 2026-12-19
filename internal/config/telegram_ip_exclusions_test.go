package config

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestTelegramIPExclusions(t *testing.T) {
	input := []string{" 192.0.2.10 ", "::ffff:192.0.2.10", "192.0.2.10/32", "198.51.100.55/24", "2001:0db8:0042::5/48", "::ffff:203.0.113.7/120"}
	exclusions, err := ParseTelegramIPExclusions(input)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := CanonicalTelegramIPExclusions(exclusions), []string{"192.0.2.10", "198.51.100.0/24", "2001:db8:42::/48", "203.0.113.0/24"}; !slices.Equal(got, want) {
		t.Fatalf("normalized = %v, want %v", got, want)
	}
	for ip, want := range map[string]bool{"::ffff:192.0.2.10": true, "192.0.2.11": false, "198.51.100.255": true, "2001:db8:42::9": true, "2001:db8:43::1": false, "203.0.113.8": true} {
		if got := IPExcluded(netip.MustParseAddr(ip), exclusions); got != want {
			t.Errorf("match %s = %v, want %v", ip, got, want)
		}
	}
}

func TestTelegramIPExclusionsRejectsInvalidLists(t *testing.T) {
	for _, entries := range [][]string{
		{"example.org"},
		{"192.0.2.*"},
		{"192.0.2.0/33"},
		{"fe80::1%eth0"},
		{"::ffff:192.0.2.1/64"},
		{strings.Repeat(" ", 65)},
		make([]string, 129),
	} {
		if _, err := ParseTelegramIPExclusions(entries); err == nil {
			t.Errorf("accepted invalid list %q", entries)
		}
	}
}
