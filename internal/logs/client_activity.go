package logs

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"time"

	"github.com/miekg/dns"
)

// UniqueDNSClients counts distinct normalized addresses whose latest accepted
// DNS request was in the selected window, across restarts and without a log cap.
func (l *Logs) UniqueDNSClients(ctx context.Context, from, until int64) (int, error) {
	var n int
	err := l.db.R.QueryRowContext(ctx, `SELECT COUNT(*) FROM dns_client_activity WHERE last_seen BETWEEN ? AND ?`, from, until).Scan(&n)
	return n, err
}

// DNSClientUsage summarizes accepted queries for the address in the selected window.
type DNSClientUsage struct {
	IP        netip.Addr
	FirstSeen int64
	LastSeen  int64
	Queries   int64
}

var dnsDayTable = regexp.MustCompile(`^dns_[0-9]{8}$`)

// DNSClients queries only the UTC log tables overlapping the bounded time window.
// Aggregate before joining the IP dictionary; merge textual aliases afterwards.
func (l *Logs) DNSClients(ctx context.Context, from, until int64) ([]DNSClientUsage, error) {
	if from <= 0 || until < from || until-from > int64(24*time.Hour/time.Millisecond) {
		return nil, errors.New("invalid DNS activity window")
	}
	firstDay, lastDay := Day(from), Day(until)
	byIP := map[netip.Addr]DNSClientUsage{}
	for _, table := range l.Tables("dns") {
		if !dnsDayTable.MatchString(table) || table[4:] < firstDay || table[4:] > lastDay {
			continue
		}
		q := fmt.Sprintf(`SELECT c.ip, q.first_seen, q.last_seen, q.n
			FROM (SELECT client_id, MIN(ts) AS first_seen, MAX(ts) AS last_seen, COUNT(*) AS n
				FROM "%s" WHERE ts BETWEEN ? AND ? AND rcode<>? GROUP BY client_id) q
			JOIN dict_client c ON c.id=q.client_id`, table)
		rows, err := l.db.R.QueryContext(ctx, q, from, until, dns.RcodeRefused)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var addr string
			var first, last, n int64
			if err := rows.Scan(&addr, &first, &last, &n); err != nil {
				rows.Close()
				return nil, err
			}
			ip, err := netip.ParseAddr(addr)
			if err != nil {
				continue
			}
			ip = ip.WithZone("").Unmap()
			out, ok := byIP[ip]
			if !ok {
				out = DNSClientUsage{IP: ip, FirstSeen: first, LastSeen: last}
			}
			out.FirstSeen = min(out.FirstSeen, first)
			out.LastSeen = max(out.LastSeen, last)
			out.Queries += n
			byIP[ip] = out
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return nil, err
		}
	}
	out := make([]DNSClientUsage, 0, len(byIP))
	for _, v := range byIP {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].LastSeen != out[j].LastSeen {
			return out[i].LastSeen > out[j].LastSeen
		}
		return out[i].IP.Compare(out[j].IP) < 0
	})
	return out, nil
}
