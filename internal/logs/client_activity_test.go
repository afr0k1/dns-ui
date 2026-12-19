package logs

import (
	"context"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

func TestDNSClientActivityWindowAndFirstObservation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "activity.db")
	db, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { db.Close() }()
	l := New(db, 100, slog.Default())
	cfg := config.Telegram{Enabled: true, Token: "test", ChatID: "123"}
	if err := db.PutJSON(config.KeyTelegram, cfg); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Millisecond)
	id := now.UnixMilli() * 1000
	q := func(ip string, age time.Duration, rcode int) Query {
		id++
		return Query{ID: id, TS: now.Add(-age).UnixMilli(), Client: ip, Name: "example.test", Rcode: rcode}
	}
	if err := l.write([]any{q("192.0.2.1", time.Second, dns.RcodeSuccess)}); err != nil {
		t.Fatal(err)
	}
	cfg.Notify.NewIP = true
	if err := db.PutJSON(config.KeyTelegram, cfg); err != nil {
		t.Fatal(err)
	}
	if err := l.write([]any{
		q("192.0.2.1", 0, dns.RcodeSuccess), q("::ffff:192.0.2.1", 0, dns.RcodeSuccess),
		q("2001:0db8::23", 5*time.Minute, dns.RcodeNameError), q("2001:db8::23", 5*time.Minute, dns.RcodeSuccess),
		q("192.0.2.2", 6*time.Minute, dns.RcodeSuccess), q("192.0.2.3", 0, dns.RcodeRefused),
		q("not-an-address", 0, dns.RcodeSuccess), q("192.0.2.4", -time.Second, dns.RcodeSuccess),
	}); err != nil {
		t.Fatal(err)
	}
	count := func(want int) {
		t.Helper()
		got, err := l.UniqueDNSClients(context.Background(), now.Add(-5*time.Minute).UnixMilli(), now.UnixMilli())
		if err != nil || got != want {
			t.Fatalf("unique DNS clients = %d, %v; want %d", got, err, want)
		}
	}
	count(2)
	db.Close()
	db, err = store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	l = New(db, 100, slog.Default())
	count(2)
	var due int64
	if err := db.R.QueryRow(`SELECT notice_after FROM dns_client_activity WHERE ip='192.0.2.1'`).Scan(&due); err != nil || due != 0 {
		t.Fatalf("address known before opt-in was queued: %d %v", due, err)
	}
	var queued int
	if err := db.R.QueryRow(`SELECT COUNT(*) FROM dns_client_activity WHERE ip='2001:db8::23' AND notice_chat='123' AND notice_after>0`).Scan(&queued); err != nil || queued != 1 {
		t.Fatalf("new address must have one persistent pending alert: %d %v", queued, err)
	}
}

func TestDNSClientsWindowAcrossMidnightAndNormalizedAliases(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "overview.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	l := New(db, 100, slog.Default())
	now := time.Date(2026, 12, 19, 0, 1, 0, 0, time.UTC)
	query := func(age time.Duration, addr string, rcode int) Query {
		ts := now.Add(-age).UnixMilli()
		return Query{ID: l.NextID(ts), TS: ts, Client: addr, Rcode: rcode}
	}
	// Insert normal chronological data spanning a UTC partition boundary.
	if err := l.write([]any{
		query(6*time.Minute, "192.0.2.3", dns.RcodeSuccess),
		query(5*time.Minute, "192.0.2.2", dns.RcodeSuccess),
		query(4*time.Minute, "192.0.2.1", dns.RcodeSuccess),
		query(30*time.Second, "::ffff:192.0.2.1", dns.RcodeNameError),
		query(20*time.Second, "192.0.2.5", dns.RcodeRefused),
	}); err != nil {
		t.Fatal(err)
	}
	from, until := now.Add(-5*time.Minute).UnixMilli(), now.UnixMilli()
	rows, err := l.DNSClients(context.Background(), from, until)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || rows[0].IP.String() != "192.0.2.1" || rows[0].Queries != 2 ||
		rows[0].FirstSeen != now.Add(-4*time.Minute).UnixMilli() ||
		rows[0].LastSeen != now.Add(-30*time.Second).UnixMilli() ||
		rows[1].FirstSeen != from {
		t.Fatalf("unexpected IP activity: %+v", rows)
	}
	if _, err := l.DNSClients(context.Background(), now.Add(-25*time.Hour).UnixMilli(), until); err == nil {
		t.Fatal("unbounded window accepted")
	}
}

func TestExcludedIPStillCountedInOverview(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "activity.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	cfg := config.Telegram{Enabled: true, Token: "test", ChatID: "123", Notify: config.Notify{NewIP: true},
		NewIPExclusions: []string{"192.0.2.0/24"}}
	if err := db.PutJSON(config.KeyTelegram, cfg); err != nil {
		t.Fatal(err)
	}
	l := New(db, 100, slog.Default())
	now := time.Now().UnixMilli()
	if err := l.write([]any{
		Query{ID: l.NextID(now), TS: now, Client: "::ffff:192.0.2.42"},
		Query{ID: l.NextID(now), TS: now, Client: "198.51.100.9"},
	}); err != nil {
		t.Fatal(err)
	}
	if n, err := l.UniqueDNSClients(context.Background(), now-1, now+1); err != nil || n != 2 {
		t.Fatalf("excluded IP must still count in analytics: %d %v", n, err)
	}
	var queued int
	if err := db.R.QueryRow(`SELECT COUNT(*) FROM dns_client_activity WHERE ip='192.0.2.42' AND notice_after>0`).Scan(&queued); err != nil || queued != 0 {
		t.Fatalf("excluded IP must never enqueue: %d %v", queued, err)
	}
}
