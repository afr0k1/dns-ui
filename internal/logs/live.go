package logs

import (
	"fmt"
	"slices"
	"sort"
	"strings"
)

// liveModes accepts the Overview's layer filters only. Keep the disk and
// in-memory predicates equivalent instead of silently ignoring other filters.
func liveModes(f Filter) ([3]bool, error) {
	out := [3]bool{true, true, true}
	if f.From != 0 || f.To != 0 || strings.TrimSpace(f.Text) != "" {
		return out, fmt.Errorf("live DNS pages support only mode filters")
	}
	for _, c := range f.F {
		if c.K != "mode" || c.Text != "" {
			return out, fmt.Errorf("live DNS pages support only mode filters")
		}
		var match [3]bool
		for _, v := range c.Vals {
			if mode, ok := layer(v); ok {
				match[mode.(int)] = true
			}
		}
		for i := range out {
			out[i] = out[i] && (match[i] != c.Not)
		}
	}
	return out, nil
}

// ringWindow indexes the ring in increasing publication (ID) order.
func (r *ring[T]) ringWindow() (int, int) {
	if r.full {
		return r.next, len(r.buf)
	}
	return 0, r.next
}

func (l *Logs) liveBefore(before int64, limit int, modes [3]bool) []Query {
	r := l.dns
	r.mu.RLock()
	defer r.mu.RUnlock()
	start, size := r.ringWindow()
	at := func(i int) Query { return r.buf[(start+i)%len(r.buf)] }
	stop := size
	if before > 0 {
		stop = sort.Search(size, func(i int) bool { return at(i).ID >= before })
	}
	var out []Query
	for i := stop - 1; i >= 0 && len(out) < limit; i-- {
		if q := at(i); q.Layer >= 0 && q.Layer < len(modes) && modes[q.Layer] {
			out = append(out, q)
		}
	}
	return out
}

func (l *Logs) liveAfter(after int64, limit int) (out []Query, oldest int64) {
	r := l.dns
	r.mu.RLock()
	defer r.mu.RUnlock()
	start, size := r.ringWindow()
	if size == 0 {
		return nil, 0
	}
	at := func(i int) Query { return r.buf[(start+i)%len(r.buf)] }
	i := sort.Search(size, func(i int) bool { return at(i).ID > after })
	for ; i < size && len(out) < limit; i++ {
		out = append(out, at(i))
	}
	return out, at(0).ID
}

// ListLiveDNS merges the persisted page and the recent ring, newest first.
// An equal ID is one query, and next is always the last returned ID, never
// the IDs of lookahead rows.
func (l *Logs) ListLiveDNS(f Filter, before int64, limit int) ([]Query, int64, error) {
	modes, err := liveModes(f)
	if err != nil {
		return nil, 0, err
	}
	if limit <= 0 || limit > 5000 {
		limit = 50
	}
	memory := l.liveBefore(before, limit+1, modes)
	// The ring is a suffix of the log even if individual writes were dropped.
	if len(memory) > limit {
		return memory[:limit], memory[limit-1].ID, nil
	}
	disk, diskNext, err := l.ListDNS(f, before, 0, limit)
	if err != nil {
		return nil, 0, err
	}
	out := make([]Query, 0, limit+1)
	for len(out) <= limit && (len(memory) > 0 || len(disk) > 0) {
		switch {
		case len(disk) == 0 || len(memory) > 0 && memory[0].ID > disk[0].ID:
			out = append(out, memory[0])
			memory = memory[1:]
		case len(memory) == 0 || disk[0].ID > memory[0].ID:
			out = append(out, disk[0])
			disk = disk[1:]
		default:
			out = append(out, memory[0])
			memory, disk = memory[1:], disk[1:]
		}
	}
	if len(out) > limit || diskNext > 0 && len(out) == limit {
		return out[:limit], out[limit-1].ID, nil
	}
	return out, 0, nil
}

// OrderedQueries returns the newest initial page (after=0), or the oldest
// still-retained unseen batch (after>0), always in ascending ID order.
func (l *Logs) OrderedQueries(after int64, limit int) ([]Query, error) {
	if limit <= 0 || limit > 2000 {
		limit = 500
	}
	if after <= 0 {
		out, _, err := l.ListLiveDNS(Filter{}, 0, limit)
		slices.Reverse(out)
		return out, err
	}
	memory, oldest := l.liveAfter(after, limit)
	if oldest > 0 && after >= oldest {
		return memory, nil
	}
	// The cursor is outside the ring: fill the older part from disk, never
	// asking the database to duplicate IDs already in the memory snapshot.
	var out []Query
	tables := l.Tables("dns")
	slices.Reverse(tables)
	for _, table := range tables {
		if strings.TrimPrefix(table, "dns_") < Day(after/1000) {
			continue
		}
		args := []any{after}
		cond := "t.id>?"
		if oldest > 0 {
			cond += " AND t.id<?"
			args = append(args, oldest)
		}
		args = append(args, limit-len(out))
		q := "SELECT " + dnsKind.cols + " FROM " + dnsKind.from(table) + " WHERE " + cond + " ORDER BY t.id ASC LIMIT ?"
		rows, err := l.db.R.Query(q, args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			row, err := scanDNS(rows)
			if err != nil {
				rows.Close()
				return nil, err
			}
			out = append(out, row)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return nil, err
		}
		if len(out) == limit {
			return out, nil
		}
	}
	return append(out, memory[:min(len(memory), limit-len(out))]...), nil
}
