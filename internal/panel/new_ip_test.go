package panel

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/geo"
	"github.com/Sir-MmD/dns-ui/internal/store"
	"google.golang.org/protobuf/encoding/protowire"
)

func TestNewIPNoticeRetryAndRecipient(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "notice.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	p := &Panel{DB: db}
	ctx := context.Background()
	now := time.Now().Truncate(time.Millisecond)
	cfg := config.Telegram{Enabled: true, Token: "test", ChatID: "123", Notify: config.Notify{NewIP: true}}
	if err := db.PutJSON(config.KeyTelegram, cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := db.W.Exec(`INSERT INTO dns_client_activity (ip,last_seen,notice_after,notice_chat)
		VALUES ('192.0.2.1',?,?,'123'), ('192.0.2.2',?,?,'999')`, now.UnixMilli(), now.UnixMilli(), now.UnixMilli(), now.UnixMilli()); err != nil {
		t.Fatal(err)
	}
	calls := 0
	send := func(_ context.Context, ip string) error {
		calls++
		if ip != "DNS-UI: New DNS client IP: 192.0.2.1 · Country: unknown" {
			t.Fatalf("sent to a different admin's queue: %s", ip)
		}
		if calls == 1 {
			return errors.New("temporary failure")
		}
		return nil
	}
	if err := p.deliverNewIPNotices(ctx, cfg, now, send); err == nil || calls != 1 {
		t.Fatalf("expected failed first attempt: %v, %d", err, calls)
	}
	if err := p.deliverNewIPNotices(ctx, cfg, now.Add(time.Second), send); err != nil || calls != 1 {
		t.Fatalf("expected delayed retry: %v, %d", err, calls)
	}
	for i := 1; i <= 2; i++ {
		if err := p.deliverNewIPNotices(ctx, cfg, now.Add(time.Duration(i)*time.Minute), send); err != nil || calls != 2 {
			t.Fatalf("expected one successful submission in total: %v, %d", err, calls)
		}
	}
}

func TestNewIPNoticeBurstAndExclusion(t *testing.T) {
	file := filepath.Join(t.TempDir(), "burst.db")
	db, err := store.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	now := time.Now().Truncate(time.Millisecond)
	cfg := config.Telegram{Enabled: true, Token: "test", ChatID: "123", Notify: config.Notify{NewIP: true}}
	queue := func(db *store.DB, ip string, stamp time.Time) {
		t.Helper()
		_, err := db.W.Exec(`INSERT INTO dns_client_activity (ip,last_seen,notice_after,notice_chat)
			VALUES (?,?,?,'123')`, ip, stamp.UnixMilli(), stamp.UnixMilli())
		if err != nil {
			t.Fatal(err)
		}
	}
	queue(db, "192.0.2.1", now)
	queue(db, "192.0.2.2", now)
	queue(db, "192.0.2.3", now)
	queue(db, "2001:db8:1::1", now)
	defer func() { db.Close() }()
	p := &Panel{DB: db, Geo: newIPCountryFixture(t)}
	if err := db.PutJSON(config.KeyTelegram, cfg); err != nil {
		t.Fatal(err)
	}
	var messages []string
	send := func(_ context.Context, msg string) error {
		messages = append(messages, msg)
		return nil
	}
	deliver := func(at time.Time) {
		t.Helper()
		if err := p.deliverNewIPNotices(ctx, cfg, at, send); err != nil {
			t.Fatal(err)
		}
	}
	deliver(now)
	if len(messages) != 1 || messages[0] != "DNS-UI: New DNS client IP: 192.0.2.1 · Country: DE" {
		t.Fatalf("first IP should not wait for a digest: %q", messages)
	}
	// A settings edit during the cooldown removes pending addresses before
	// any network call. The cooldown is durable across a real database reopen.
	cfg.NewIPExclusions = []string{"192.0.2.2"}
	if err := db.PutJSON(config.KeyTelegram, cfg); err != nil {
		t.Fatal(err)
	}
	db.Close()
	db, err = store.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	p.DB = db
	deliver(now.Add(20 * time.Second))
	if len(messages) != 1 {
		t.Fatalf("cooldown lost on restart: %q", messages)
	}
	var seen, due int64
	if err := db.R.QueryRow(`SELECT last_seen,notice_after FROM dns_client_activity WHERE ip='192.0.2.2'`).Scan(&seen, &due); err != nil || seen != now.UnixMilli() || due != 0 {
		t.Fatalf("excluded IP was not cleared from the outbox or disappeared from analytics: last_seen=%d due=%d err=%v", seen, due, err)
	}
	// Removing the exclusion does not replay the already-cleared IP.
	cfg.NewIPExclusions = nil
	if err := db.PutJSON(config.KeyTelegram, cfg); err != nil {
		t.Fatal(err)
	}
	deliver(now.Add(time.Minute))
	deliver(now.Add(2 * time.Minute))
	if len(messages) != 2 || messages[1] != "DNS-UI: 2 new DNS client IPs:\n192.0.2.3 · Country: unknown\n2001:db8:1::1 · Country: NL" {
		t.Fatalf("remaining addresses should appear once, together: %q", messages)
	}
	t.Logf("Synthetic Telegram payloads (no network):\n%s\n\n%s", messages[0], messages[1])
}

// Synthetic same-format database: only reserved example addresses are used.
func newIPCountryFixture(t *testing.T) *geo.Store {
	t.Helper()
	dir := t.TempDir()
	field := func(b []byte, n protowire.Number, v []byte) []byte {
		return protowire.AppendBytes(protowire.AppendTag(b, n, protowire.BytesType), v)
	}
	entry := func(b []byte, country string, prefix netip.Prefix) []byte {
		cidr := field(nil, 1, prefix.Addr().AsSlice())
		cidr = protowire.AppendVarint(protowire.AppendTag(cidr, 2, protowire.VarintType), uint64(prefix.Bits()))
		return field(b, 1, field(field(nil, 1, []byte(country)), 2, cidr))
	}
	ipData := entry(nil, "DE", netip.MustParsePrefix("192.0.2.1/32"))
	ipData = entry(ipData, "NL", netip.MustParsePrefix("2001:db8:1::/48"))
	for name, content := range map[string][]byte{
		"geoip.dat": ipData, "geosite.dat": field(nil, 1, field(nil, 1, []byte("TEST"))),
		"version.txt": []byte("zz-telegram-country-fixture"),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	store, err := geo.Open(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func TestNewIPNoticeTextMaxLength(t *testing.T) {
	ips := make([]string, newIPDigestLimit)
	for i := range ips {
		ips[i] = fmt.Sprintf("2001:abcd:aaaa:aaaa:aaaa:aaaa:aaaa:%04x", 0xaaaa+i)
	}
	msg := newIPNoticeText(ips, func(netip.Addr) string { return "" })
	if utf8.RuneCountInString(msg) > 4096 {
		t.Fatal("a full digest exceeds the Telegram message limit")
	}
}
