package panel

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
)

const (
	newIPBurstKey      = "telegram_new_ip_burst"
	newIPBurstInterval = time.Minute
	newIPDigestLimit   = 50 // 50 full IPv6 lines with country labels fit in a Telegram message.
	newIPScanLimit     = 160
)

type newIPBurstState struct {
	ChatID      string `json:"chat_id"`
	LastAttempt int64  `json:"last_attempt"`
}

// runNewIPNotices drains the SQLite outbox outside the DNS request and log
// writer. A failed delivery is retried, without re-enqueueing repeat queries.
func (p *Panel) runNewIPNotices(ctx context.Context) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			cfg := config.LoadTelegram(p.DB)
			if !cfg.Enabled || !cfg.Notify.NewIP || cfg.Token == "" || cfg.ChatID == "" {
				continue
			}
			err := p.deliverNewIPNotices(ctx, cfg, time.Now(), func(ctx context.Context, text string) error {
				deadline, cancel := context.WithTimeout(ctx, 15*time.Second)
				defer cancel()
				return p.tgSend(deadline, cfg, text)
			})
			if err != nil && ctx.Err() == nil {
				p.Log.Warn("new DNS client notification failed", "comp", "telegram", "err", err)
			}
		}
	}
}

func sameNewIPRecipient(cfg, current config.Telegram) bool {
	return current.Enabled && current.Notify.NewIP && current.Token != "" && current.ChatID != "" &&
		current.ChatID == cfg.ChatID && current.Token == cfg.Token
}

func (p *Panel) deliverNewIPNotices(ctx context.Context, cfg config.Telegram, now time.Time, send func(context.Context, string) error) error {
	// Bind notices to the admin chat configured when the address was first
	// seen. Never redirect a queued address to a newly configured recipient.
	stamp := now.UnixMilli()
	rows, err := p.DB.R.QueryContext(ctx, `SELECT ip FROM dns_client_activity
		WHERE notice_chat=? AND notice_after>0 AND notice_after<=?
		ORDER BY notice_after, ip LIMIT ?`, cfg.ChatID, stamp, newIPScanLimit)
	if err != nil {
		return err
	}
	var queued []string
	for rows.Next() {
		var ip string
		if err := rows.Scan(&ip); err != nil {
			rows.Close()
			return err
		}
		queued = append(queued, ip)
	}
	err = rows.Err()
	rows.Close()
	if err != nil || len(queued) == 0 {
		return err
	}
	current := config.LoadTelegram(p.DB)
	if !sameNewIPRecipient(cfg, current) {
		return nil
	}
	exclusions, err := config.ParseTelegramIPExclusions(current.NewIPExclusions)
	if err != nil {
		return err // Fail closed rather than sharing an address on invalid config.
	}
	var eligible, excluded []string
	for _, ip := range queued {
		addr, err := netip.ParseAddr(ip)
		if err != nil || addr.Zone() != "" || config.IPExcluded(addr, exclusions) {
			excluded = append(excluded, ip)
		} else {
			eligible = append(eligible, ip)
		}
	}
	// Remove exclusions from pending deliveries even during the cooldown.
	// Keep their activity rows so Overview still counts them. A later policy
	// edit must not cause these already observed addresses to be replayed.
	if len(excluded) != 0 {
		if err := p.markNewIPNotices(ctx, cfg.ChatID, excluded, 0, nil); err != nil {
			return err
		}
	}
	if len(eligible) == 0 {
		return nil
	}
	var burst newIPBurstState
	if err := p.DB.GetJSON(newIPBurstKey, &burst); err != nil {
		return err
	}
	digestLimit := newIPDigestLimit
	age := time.Duration(stamp-burst.LastAttempt) * time.Millisecond
	if burst.ChatID != cfg.ChatID || burst.LastAttempt == 0 || age >= 2*newIPBurstInterval {
		digestLimit = 1 // The first detection of a new burst is sent immediately.
	} else if age >= 0 && age < newIPBurstInterval {
		return nil
	}
	eligible = eligible[:min(digestLimit, len(eligible))]
	msg := newIPNoticeText(eligible, p.Country)
	// Recheck immediately before the network call. Process a newer exclusion
	// list on the next tick rather than risk sending stale queued addresses.
	latest := config.LoadTelegram(p.DB)
	if !sameNewIPRecipient(cfg, latest) || !slices.Equal(current.NewIPExclusions, latest.NewIPExclusions) {
		return nil
	}
	due := int64(0)
	sendErr := send(ctx, msg)
	if sendErr != nil {
		due = now.Add(newIPBurstInterval).UnixMilli()
	}
	state := &newIPBurstState{ChatID: cfg.ChatID, LastAttempt: stamp}
	if err := p.markNewIPNotices(ctx, cfg.ChatID, eligible, due, state); err != nil {
		return err
	}
	return sendErr
}

// Use the panel's local country lookup; never send addresses to a geolocation API.
func newIPNoticeText(ips []string, country func(netip.Addr) string) string {
	lines := make([]string, len(ips))
	for i, ip := range ips {
		cc := "unknown"
		if addr, err := netip.ParseAddr(ip); err == nil {
			if code := country(addr.Unmap()); len(code) == 2 &&
				'A' <= code[0] && code[0] <= 'Z' && 'A' <= code[1] && code[1] <= 'Z' {
				cc = code
			}
		}
		lines[i] = ip + " · Country: " + cc
	}
	if len(lines) == 1 {
		return "DNS-UI: New DNS client IP: " + lines[0]
	}
	return fmt.Sprintf("DNS-UI: %d new DNS client IPs:\n%s", len(lines), strings.Join(lines, "\n"))
}

// Persist the batch acknowledgement and its cooldown together. This gives
// at-least-once delivery: Telegram may have accepted a timed-out request or
// the panel could crash before it commits the acknowledgement.
func (p *Panel) markNewIPNotices(ctx context.Context, chat string, ips []string, due int64, burst *newIPBurstState) error {
	tx, err := p.DB.W.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmt, err := tx.PrepareContext(ctx, `UPDATE dns_client_activity SET notice_after=?
		WHERE ip=? AND notice_chat=? AND notice_after>0`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, ip := range ips {
		if _, err := stmt.ExecContext(ctx, due, ip, chat); err != nil {
			return err
		}
	}
	if burst != nil {
		value, err := json.Marshal(burst)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO settings (key,value) VALUES (?,?)
			ON CONFLICT(key) DO UPDATE SET value=excluded.value`, newIPBurstKey, string(value)); err != nil {
			return err
		}
	}
	return tx.Commit()
}
