package config

import (
	"fmt"
	"net/netip"
	"strings"
)

// ParseTelegramIPExclusions validates and normalizes a bounded list of literal
// addresses or CIDRs. Matching uses the same unmapped address as DNS analytics.
func ParseTelegramIPExclusions(entries []string) ([]netip.Prefix, error) {
	if len(entries) > 128 {
		return nil, fmt.Errorf("enter at most 128 excluded IP addresses or CIDRs")
	}
	var prefixes []netip.Prefix
	seen := make(map[netip.Prefix]bool, len(entries))
	for i, entry := range entries {
		invalid := func() ([]netip.Prefix, error) {
			return nil, fmt.Errorf("excluded IP entry %d must be an IPv4 or IPv6 address or CIDR", i+1)
		}
		// Cap the raw entry too: whitespace is not allowed to bypass the limit.
		if len(entry) > 64 {
			return invalid()
		}
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		var prefix netip.Prefix
		if addr, err := netip.ParseAddr(entry); err == nil && addr.Zone() == "" {
			addr = addr.Unmap()
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		} else {
			var err error
			prefix, err = netip.ParsePrefix(entry)
			if err != nil {
				return invalid()
			}
			if prefix.Addr().Is4In6() {
				if prefix.Bits() < 96 {
					return invalid()
				}
				prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
			}
		}
		prefix = prefix.Masked()
		if !seen[prefix] {
			prefixes = append(prefixes, prefix)
			seen[prefix] = true
		}
	}
	return prefixes, nil
}

func CanonicalTelegramIPExclusions(prefixes []netip.Prefix) []string {
	var entries []string
	for _, prefix := range prefixes {
		if prefix.Bits() == prefix.Addr().BitLen() {
			entries = append(entries, prefix.Addr().String())
		} else {
			entries = append(entries, prefix.String())
		}
	}
	return entries
}

func IPExcluded(ip netip.Addr, exclusions []netip.Prefix) bool {
	ip = ip.Unmap()
	for _, prefix := range exclusions {
		if prefix.Contains(ip) {
			return true
		}
	}
	return false
}
