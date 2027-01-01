// Written by Richard Christopher, Copyright 2026 NeoTec, LLC
package embedded

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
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
	prefix := bookCommandPrefix(records)
	h := open()
	var seq int64
	b.ReportAllocs()
	for b.Loop() {
		seq++
		raw := strconv.AppendInt(prefix, seq, 10)
		if _, err := h.Apply(append(raw, '"', '}')); err != nil {
			h.Close()
			b.Fatal(err)
		}
	}
	b.ReportMetric(0, "ns/op")
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N), "ns/command")
	b.ReportMetric(float64(records*b.N)/b.Elapsed().Seconds(), "records/s")

	if err := h.Close(); err != nil {
		b.Fatal(err)
	}
	h = open()
	defer h.Close()
	for _, def := range defs {
		checkBookIndex(b, h, def.Name, records*b.N)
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
