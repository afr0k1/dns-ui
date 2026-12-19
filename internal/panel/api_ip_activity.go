package panel

import (
	"context"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/dnssrv"
)

const ipActivityLimit = 50

var publicV6 = netip.MustParsePrefix("2000::/3")
var specialIPRanges = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("3fff::/20"),
}

func ipActivityKind(ip netip.Addr) string {
	ip = ip.WithZone("").Unmap()
	if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return "private"
	}
	if !ip.IsGlobalUnicast() || ip.Is6() && !publicV6.Contains(ip) {
		return "special"
	}
	for _, reserved := range specialIPRanges {
		if reserved.Contains(ip) {
			return "special"
		}
	}
	return "public"
}

type ipActivityRow struct {
	IP           string `json:"ip"`
	ClientName   string `json:"client_name"`
	Country      string `json:"country"`
	Kind         string `json:"kind"`
	FirstSeen    int64  `json:"first_seen"`
	LastSeen     int64  `json:"last_seen"`
	Queries      int64  `json:"queries"`
	ASN          uint32 `json:"asn,omitempty"`
	Organization string `json:"organization,omitempty"`
	LookupURL    string `json:"lookup_url,omitempty"`
}

func (w *webServer) overviewClients(rw http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	period := q.Get("window")
	if period == "" {
		period = "5m"
	}
	window, ok := map[string]time.Duration{"5m": overviewDNSWindow, "1h": time.Hour, "24h": 24 * time.Hour}[period]
	if !ok {
		writeErr(rw, http.StatusBadRequest, "window must be 5m, 1h or 24h")
		return
	}
	offset := 0
	if raw := q.Get("offset"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 {
			writeErr(rw, http.StatusBadRequest, "invalid offset")
			return
		}
		offset = n
	}
	rw.Header().Set("Cache-Control", "no-store")
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	now := time.Now()
	activity, err := w.p.Logs.DNSClients(ctx, now.Add(-window).UnixMilli(), now.UnixMilli())
	if err != nil {
		w.p.Log.Warn("could not load DNS client activity", "err", err)
		writeErr(rw, http.StatusServiceUnavailable, "DNS client activity is temporarily unavailable")
		return
	}

	// Reuse the resolver's match precedence for displaying configured names.
	// Use a local-only policy, independent of whether the DNS server allows
	// clients without a configured name.
	named := dnssrv.NewPolicy()
	named.Whitelist = true
	if clients, err := w.p.DB.Clients(); err == nil {
		for _, c := range clients {
			named.AddClient(&dnssrv.ClientRule{Name: c.Name}, c.IPs)
		}
	}

	start := min(offset, len(activity))
	end := start + min(ipActivityLimit, len(activity)-start)
	rows := make([]ipActivityRow, 0, end-start)
	for _, a := range activity[start:end] {
		row := ipActivityRow{IP: a.IP.String(), Kind: ipActivityKind(a.IP), FirstSeen: a.FirstSeen, LastSeen: a.LastSeen, Queries: a.Queries}
		if c, _ := named.Client(a.IP); c != nil {
			row.ClientName = c.Name
		}
		if row.Kind == "public" {
			row.Country = w.p.Country(a.IP)
			if w.p.asn != nil {
				var datum struct {
					Number       uint32 `maxminddb:"autonomous_system_number"`
					Organization string `maxminddb:"autonomous_system_organization"`
				}
				if err := w.p.asn.Lookup(a.IP).Decode(&datum); err == nil {
					row.ASN, row.Organization = datum.Number, datum.Organization
				}
			}
			// A link, not an external fetch. The browser only sends this
			// address if an administrator deliberately clicks the link.
			row.LookupURL = "https://stat.ripe.net/resource/" + url.PathEscape(row.IP)
		}
		rows = append(rows, row)
	}
	writeJSON(rw, map[string]any{"rows": rows, "total": len(activity), "limit": ipActivityLimit, "offset": start})
}
