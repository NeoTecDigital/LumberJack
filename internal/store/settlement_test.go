// Written by Richard Christopher, Copyright 2026 NeoTec, LLC
package store

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/NeoTecDigital/LumberJack/extension"
)

type outcomeProbe struct {
	wants bool
	seen  []extension.Outcome
}

func (p *outcomeProbe) WantsRevision() bool        { return p.wants }
func (p *outcomeProbe) Settle(o extension.Outcome) { p.seen = append(p.seen, o) }
func TestRecordPermitFieldsMatchSettlement(t *testing.T) {
	s, _ := openTest(t)
	defer s.Close()
	for _, wants := range []bool{true, false} {
		p := &outcomeProbe{wants: wants}
		if _, e := s.Apply("operator", []byte("null"), p); e == nil {
			t.Fatal("accepted invalid command")
		}
		if len(p.seen) != 1 || p.seen[0].State != extension.WriteRefused || p.seen[0].Unchanged != wants || p.seen[0].Commit != (extension.Commit{}) {
			t.Fatal(p.seen)
		}
	}
	p := new(outcomeProbe)
	r, e := s.Apply("operator", []byte(create), p)
	if e != nil || len(p.seen) != 1 || p.seen[0].State != extension.WriteDurable || p.seen[0].Commit.Seq != r.Sequence || p.seen[0].Commit.Path != s.path || p.seen[0].Unchanged {
		t.Fatal(p.seen, e)
	}
	s.mu.Lock()
	s.fault = ErrUnavailable
	s.mu.Unlock()
	assertUnknown := func() {
		t.Helper()
		p := &outcomeProbe{wants: true}
		_, e := s.Apply("operator", []byte(create), p)
		if !errors.Is(e, ErrUnavailable) || len(p.seen) != 1 || p.seen[0].State != extension.WriteUnknown || p.seen[0].Unchanged || p.seen[0].Commit != (extension.Commit{}) {
			t.Fatal(p.seen, e)
		}
	}
	assertUnknown()
	s.mu.Lock()
	s.fault = nil
	s.mu.Unlock()
	if e := s.Close(); e != nil {
		t.Fatal(e)
	}
	assertUnknown()
}

func appendRoot(id string, revision, value int) string {
	return fmt.Sprintf(`{"command_id":%q,"expected":{"root":{"revision":%d}},"edits":[{"op":"append","id":"root","value":%d}]}`, id, revision, value)
}

func requestFor(t *testing.T, s *Store, raw string) *request {
	t.Helper()
	c, digest, err := parseCommand([]byte(raw), s.m.ReceiptKey)
	if err != nil {
		t.Fatal(err)
	}
	return &request{issuer: "operator", c: c, digest: digest, result: make(chan reply, 1)}
}

// Keep pickup of the first request inside the writer until the entire group
// is in FIFO order. All validation, journaling and publication run normally.
func queueTogether(s *Store, group ...*request) {
	ready := make(chan struct{})
	group[0].tracePickup = func() { <-ready }
	for _, q := range group {
		s.queue <- q
	}
	close(ready)
}

func TestGroupRollsBackOnlyRefusedCommand(t *testing.T) {
	s, _ := openTest(t)
	defer s.Close()
	const add = `{"command_id":"add","expected":{"root":{"revision":0}},"edits":[{"op":"create","kind":"row"},{"op":"append","id":"root","value":1}]}`
	const fail = `{"command_id":"edit","expected":{"root":{"revision":1}},"edits":[
		{"op":"append","id":"root","value":99},{"op":"grant_read","principal":"reader","kind":"row"},{"op":"delete","id":"root"}]}`
	first, refused := requestFor(t, s, add), requestFor(t, s, fail)
	fixed := requestFor(t, s, appendRoot("edit", 1, 2))
	replay, conflict := requestFor(t, s, add), requestFor(t, s, appendRoot("add", 2, 3))
	queueTogether(s, first, refused, fixed, replay, conflict)
	a, b := await(t, first.result), await(t, fixed.result)
	if a.err != nil || a.r.Sequence != 1 || len(a.r.Created) != 1 || b.err != nil || b.r.Sequence != 2 {
		t.Fatal(a, b)
	}
	if got := await(t, replay.result); got.err != nil || !reflect.DeepEqual(got.r, a.r) || got.outcome != extension.WriteDurable {
		t.Fatal("same group replay", got)
	}
	for _, q := range []*request{refused, conflict} {
		if got := await(t, q.result); !errors.Is(got.err, ErrConflict) || got.outcome != extension.WriteRefused {
			t.Fatal("not refused", got)
		}
	}
	raw, e := s.Page("operator", PageRequest{By: "id", ID: Root})
	if e != nil || !strings.Contains(string(raw), `"entries":[1,2]`) || !errors.Is(s.MatchOpen("reader", nil, true), ErrDenied) {
		t.Fatalf("refused command leaked: %s %v", raw, e)
	}
}
