// Written by Richard Christopher, Copyright 2026 NeoTec, LLC
package embedded

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/NeoTecDigital/LumberJack/internal/store"
)

func TestRecordOpenSeparatesProfilesAndDoesNotRewrite(t *testing.T) {
	cfg := embeddedConfig(t)
	dir, name := cfg.Process.DatabasePath, cfg.Process.Name
	legacy, e := Open(cfg, "system")
	if e != nil {
		t.Fatal(e)
	}
	if e = legacy.Close(); e != nil {
		t.Fatal(e)
	}
	if r, e := OpenRecords(dir, name, "owner"); e == nil {
		r.Close()
		t.Fatal("record open adopted legacy store")
	}
	dir = t.TempDir()
	cfg.Process.DatabasePath = dir
	r, e := OpenRecords(dir, name, "owner")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = r.Apply([]byte(`{"command_id":"a","edits":[{"op":"create","kind":"item"}]}`)); e != nil {
		t.Fatal(e)
	}
	if e = r.Close(); e != nil {
		t.Fatal(e)
	}
	stamp := time.Unix(1234, 0)
	files, e := filepath.Glob(filepath.Join(dir, name+".dat*"))
	if e != nil {
		t.Fatal(e)
	}
	if len(files) < 3 {
		t.Fatal("missing marker, lock or log")
	}
	originals := map[string][]byte{}
	for _, p := range files {
		if e = os.Chtimes(p, stamp, stamp); e != nil {
			t.Fatal(e)
		}
		originals[p], e = os.ReadFile(p)
		if e != nil {
			t.Fatal(e)
		}
	}
	if _, e := OpenRecords(dir, name, "other"); !errors.Is(e, store.ErrDenied) {
		t.Fatal(e)
	}
	if bad, e := Open(cfg, "system"); e == nil {
		bad.Close()
		t.Fatal("legacy open adopted record store")
	}
	r, e = OpenRecords(dir, name, "owner")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = r.Page([]byte(`{"by":"kind","kind":"item"}`)); e != nil {
		t.Fatal(e)
	}
	if e = r.Close(); e != nil {
		t.Fatal(e)
	}
	after, e := filepath.Glob(filepath.Join(dir, name+".dat*"))
	if e != nil || len(after) != len(files) {
		t.Fatal(after, e)
	}
	for _, p := range after {
		b, e := os.ReadFile(p)
		if e != nil {
			t.Fatal(e)
		}
		st, e := os.Stat(p)
		if e != nil || !st.ModTime().Equal(stamp) || !bytes.Equal(b, originals[p]) {
			t.Fatal("populated open wrote", p, e)
		}
	}
}

// One serial Apply per operation: a command commits 1 or 64 records (4 or 256 edits).
func BenchmarkIndexedRecordsLocalSync(b *testing.B) {
	b.Run("records=1", func(b *testing.B) { benchmarkIndexedRecords(b, 1) })
	b.Run("records=64", func(b *testing.B) { benchmarkIndexedRecords(b, 64) })
}

func benchmarkIndexedRecords(b *testing.B, records int) {
	h, finish := openBookBenchmark(b)
	prefix := bookCommandPrefix(records)
	var seq int64
	for b.Loop() {
		seq++
		raw := strconv.AppendInt(prefix, seq, 10)
		if _, err := h.Apply(append(raw, '"', '}')); err != nil {
			b.Fatal(err)
		}
	}
	finish(records * b.N)
}

// Closed-loop, not scheduled arrivals: one outstanding Apply per writer on a shared store.
// Use a fixed command count (e.g. -benchtime=128x); keep one result per command for exact ranks.
func BenchmarkRecordConcurrentLocalSync(b *testing.B) {
	for _, writers := range []int{1, 8, 16, 32, 64} {
		b.Run(fmt.Sprintf("writers=%d", writers), func(b *testing.B) {
			benchmarkBookWriters(b, writers)
		})
	}
}

type bookReply struct {
	raw     []byte
	err     error
	latency time.Duration
}

func benchmarkBookWriters(b *testing.B, writers int) {
	h, finish := openBookBenchmark(b)
	replies := make([]bookReply, b.N)
	start := make(chan struct{})
	var ready, done sync.WaitGroup
	ready.Add(writers)
	for writer := range writers {
		done.Go(func() {
			prefix := bookCommandPrefix(1)
			ready.Done()
			<-start
			// Disjoint IDs and result slots; surplus writers are idle during calibration.
			for i := writer; i < len(replies); i += writers {
				raw := strconv.AppendInt(prefix, int64(i+1), 10)
				cmd := append(raw, '"', '}')
				r := &replies[i]
				before := time.Now()
				r.raw, r.err = h.Apply(cmd)
				r.latency = time.Since(before)
			}
		})
	}
	ready.Wait()
	b.ResetTimer()
	close(start)
	done.Wait()
	b.StopTimer()

	checkBookReplies(b, replies)
	finish(b.N)
}

func checkBookReplies(b *testing.B, replies []bookReply) {
	seen := make([]bool, len(replies)+1)
	for i, reply := range replies {
		if reply.err != nil {
			b.Fatalf("command %d: %v", i+1, reply.err)
		}
		var r store.Receipt
		if err := json.Unmarshal(reply.raw, &r); err != nil {
			b.Fatalf("command %d: %v", i+1, err)
		}
		if r.ID != "delivery-"+strconv.Itoa(i+1) || len(r.Created) != 1 || r.Created[0] == "" ||
			r.Sequence == 0 || r.Sequence > uint64(len(replies)) || seen[r.Sequence] {
			b.Fatalf("command %d: invalid or duplicate receipt %+v", i+1, r)
		}
		seen[r.Sequence] = true
	}

	slices.SortFunc(replies, func(x, y bookReply) int { return cmp.Compare(x.latency, y.latency) })
	for _, p := range []int64{50, 95, 99} {
		rank := (p*int64(len(replies)) + 99) / 100
		b.ReportMetric(float64(replies[rank-1].latency), fmt.Sprintf("p%d-ns", p))
	}
	b.ReportMetric(float64(replies[len(replies)-1].latency), "max-ns")
}

func openBookBenchmark(b *testing.B) (*RecordHandle, func(int)) {
	dir := b.TempDir()
	defs := []RecordIndex{
		{Name: "genre", Kind: "book", Field: "genre", Type: "string"},
		{Name: "volume", Kind: "book", Field: "volume", Type: "int64"},
	}
	open := func() *RecordHandle {
		h, err := OpenIndexedRecords(dir, "library", "owner", defs, false)
		if err != nil {
			b.Fatal(err)
		}
		return h
	}
	h := open()
	b.Cleanup(func() {
		if err := h.Close(); err != nil {
			b.Error(err)
		}
	})
	b.ReportAllocs()
	return h, func(records int) {
		b.ReportMetric(0, "ns/op")
		b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N), "ns/command")
		b.ReportMetric(float64(records)/b.Elapsed().Seconds(), "records/s")

		if err := h.Close(); err != nil {
			b.Fatal(err)
		}
		h = open()
		for _, def := range defs {
			checkBookIndex(b, h, def.Name, records)
		}
	}
}

// Encode the edits once. Only the command ID changes; each create mints a new ID.
func bookCommandPrefix(records int) []byte {
	books := make([]string, records)
	for i := range records {
		books[i] = fmt.Sprintf(`{"op":"create","kind":"book"},`+
			`{"op":"field","id":"$%[1]d","key":"genre","value":"science"},`+
			`{"op":"field","id":"$%[1]d","key":"volume","value":%[2]d},`+
			`{"op":"slot","id":"$%[1]d","key":"details","value":{"pages":192}}`, 4*i, i+1)
	}
	edits := strings.Join(books, ",")
	return fmt.Appendf(make([]byte, 0, len(edits)+64), `{"edits":[%s],"command_id":"delivery-`, edits)
}

func checkBookIndex(b *testing.B, h *RecordHandle, index string, want int) {
	q := fmt.Appendf(nil, `{"by":"key","index":%q,"limit":256}`, index)
	for count := 0; ; {
		var page struct {
			Sequence uint64
			Items    []struct{}
			Cursor   string
		}
		raw, err := h.IndexedPage(q)
		if err != nil || json.Unmarshal(raw, &page) != nil {
			b.Fatalf("read %s index: %s (%v)", index, raw, err)
		}
		count += len(page.Items)
		if page.Sequence != uint64(b.N) || count > want || page.Cursor == "" && count != want {
			b.Fatalf("%s: recovered sequence %d, records %d; want %d, %d", index, page.Sequence, count, b.N, want)
		}
		if page.Cursor == "" {
			return
		}
		q = fmt.Appendf(q[:0], `{"cursor":%q,"limit":256}`, page.Cursor)
	}
}
