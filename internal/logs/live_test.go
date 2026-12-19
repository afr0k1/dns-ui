package logs

import (
	"log/slog"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/store"
)

func liveTestLogs(t *testing.T, ringSize int) *Logs {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "live.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return New(db, ringSize, slog.Default())
}

func TestOrderedQueriesConcurrentBurst(t *testing.T) {
	const goroutines, perWorker, chunk = 16, 150, 500
	l := liveTestLogs(t, goroutines*perWorker)
	ts := time.Now().UnixMilli()
	l.AddQuery(Query{TS: ts, Client: "192.0.2.1"})
	before := l.LastQueries(1)[0].ID
	var wg sync.WaitGroup
	for range goroutines {
		wg.Go(func() {
			for range perWorker {
				l.AddQuery(Query{TS: ts, Client: "192.0.2.1"})
			}
		})
	}
	wg.Wait()
	// The first row is overwritten. The cursor immediately precedes the retained suffix,
	// and every retained row must still be delivered in monotonic batches.
	n := 0
	for {
		rows, err := l.OrderedQueries(before, chunk)
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) == 0 {
			break
		}
		for _, row := range rows {
			n++
			if row.ID != before+1 {
				t.Fatalf("gap, duplicate or out of order: got %d after %d", row.ID, before)
			}
			before = row.ID
		}
	}
	if n != goroutines*perWorker {
		t.Fatalf("returned %d rows, expected %d", n, goroutines*perWorker)
	}
}

func TestLiveDNSPagesMergePendingAndPersisted(t *testing.T) {
	l := liveTestLogs(t, 16)
	ts := time.Now().UnixMilli()
	add := func(n int) {
		for i := range n {
			l.AddQuery(Query{TS: ts, Client: "192.0.2.1", Name: "test.example", Layer: i % 3})
		}
	}
	add(12)
	batch := make([]any, 0, 12)
	for range 12 {
		batch = append(batch, <-l.in)
	}
	if err := l.write(batch); err != nil {
		t.Fatal(err)
	}
	add(9)
	start := batch[0].(Query).ID
	latest := l.LastQueries(1)[0].ID

	for cursor, want := start, start+1; want <= latest; {
		points, err := l.OrderedQueries(cursor, 3)
		if err != nil || len(points) == 0 {
			t.Fatalf("ordered query after %d: %v, %v", cursor, points, err)
		}
		for _, q := range points {
			if q.ID != want {
				t.Fatalf("expected %d, got %d", want, q.ID)
			}
			cursor, want = want, want+1
		}
	}
	initial, err := l.OrderedQueries(0, 20)
	if err != nil || len(initial) != 20 || initial[0].ID != start+1 || initial[19].ID != latest {
		t.Fatalf("initial page: %v (err %v)", initial, err)
	}

	f := Filter{F: []Cond{{K: "mode", Vals: []string{"L7", "L4"}}}}
	var before int64
	n := 0
	for {
		page, next, err := l.ListLiveDNS(f, before, 3)
		if err != nil || len(page) == 0 {
			t.Fatalf("descending page before %d: %v, %v", before, page, err)
		}
		for _, q := range page {
			if q.Layer == Direct || before > 0 && q.ID >= before {
				t.Fatalf("unexpected query %v before %d", q, before)
			}
			n++
			before = q.ID
		}
		if next == 0 {
			break
		}
		if next != before || len(page) != 3 {
			t.Fatalf("invalid lookahead: next %d, last %d, page size %d", next, before, len(page))
		}
	}
	if n != 14 {
		t.Fatalf("filtered query count: got %d expected 14", n)
	}

	// Disk-only log behavior remains unchanged.
	disk, _, err := l.ListDNS(Filter{}, 0, 0, 20)
	if err != nil || len(disk) != 12 || disk[0].ID != start+11 {
		t.Fatalf("unexpected persisted page: %v, %v", disk, err)
	}

	restart := New(l.db, 16, slog.Default())
	if id := restart.NextID(ts - 1000); id <= disk[0].ID {
		t.Fatalf("ID after backward clock step and restart: %d <= %d", id, disk[0].ID)
	}
}
