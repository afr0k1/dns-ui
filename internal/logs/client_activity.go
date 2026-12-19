package logs

import "context"

// UniqueDNSClients counts distinct normalized addresses whose latest accepted
// DNS request was in the selected window, across restarts and without a log cap.
func (l *Logs) UniqueDNSClients(ctx context.Context, from, until int64) (int, error) {
	var n int
	err := l.db.R.QueryRowContext(ctx, `SELECT COUNT(*) FROM dns_client_activity WHERE last_seen BETWEEN ? AND ?`, from, until).Scan(&n)
	return n, err
}
