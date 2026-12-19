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
