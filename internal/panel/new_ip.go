package panel

import (
	"context"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
)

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
			err := p.deliverNewIPNotices(ctx, cfg, time.Now(), func(ctx context.Context, ip string) error {
				deadline, cancel := context.WithTimeout(ctx, 15*time.Second)
				defer cancel()
				return p.tgSend(deadline, cfg, "DNS-UI: New DNS client IP: "+ip)
			})
			if err != nil && ctx.Err() == nil {
				p.Log.Warn("new DNS client notification failed", "comp", "telegram", "err", err)
			}
		}
	}
}

func (p *Panel) deliverNewIPNotices(ctx context.Context, cfg config.Telegram, now time.Time, send func(context.Context, string) error) error {
	// Bind notices to the admin chat configured when the address was first
	// seen. Never redirect a queued address to a newly configured recipient.
	rows, err := p.DB.R.QueryContext(ctx, `SELECT ip FROM dns_client_activity
		WHERE notice_chat=? AND notice_after>0 AND notice_after<=?
		ORDER BY notice_after, ip LIMIT 10`, cfg.ChatID, now.UnixMilli())
	if err != nil {
		return err
	}
	var ips []string
	for rows.Next() {
		var ip string
		if err := rows.Scan(&ip); err != nil {
			rows.Close()
			return err
		}
		ips = append(ips, ip)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	for _, ip := range ips {
		// Recheck before each send in case the admin disabled sharing or
		// changed the destination while a previous send was in progress.
		current := config.LoadTelegram(p.DB)
		if !current.Enabled || !current.Notify.NewIP || current.ChatID != cfg.ChatID || current.Token != cfg.Token {
			return nil
		}
		due := int64(0)
		sendErr := send(ctx, ip)
		if sendErr != nil {
			due = now.Add(time.Minute).UnixMilli()
		}
		if _, err := p.DB.W.ExecContext(ctx, `UPDATE dns_client_activity SET notice_after=?
			WHERE ip=? AND notice_chat=? AND notice_after>0`, due, ip, cfg.ChatID); err != nil {
			return err
		}
		if sendErr != nil {
			return sendErr
		}
	}
	return nil
}
