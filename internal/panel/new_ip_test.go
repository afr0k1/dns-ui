package panel

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/store"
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
		if ip != "192.0.2.1" {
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
