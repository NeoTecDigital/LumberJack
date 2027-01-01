// Written by Richard Christopher, Copyright 2026 NeoTec, LLC
package store

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/NeoTecDigital/LumberJack/extension"
)

func TestProcessExitAfterAppendBeforeSync(t *testing.T) {
	if dir := os.Getenv("LJ_RECORD_CRASH_FIXTURE"); dir != "" {
		// A process exits after the physical append; it sends no receipt and performs
		// neither fsync nor Close. The final, torn frame must not enter the store.
		file, e := os.OpenFile(filepath.Join(dir, "live.dat.log.00000000000000000001"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if e != nil {
			t.Fatal(e)
		}
		bytes, e := os.ReadFile(filepath.Join(dir, "prepared"))
		if e != nil {
			t.Fatal(e)
		}
		if _, e = file.Write(bytes[:len(bytes)-9]); e != nil {
			t.Fatal(e)
		}
		os.Exit(0)
	}
	dir := t.TempDir()
	p := filepath.Join(dir, "live.dat")
	s, e := Open(p, "operator")
	if e != nil {
		t.Fatal(e)
	}
	r := must(t, s, create)
	must(t, s, `{"command_id":"torn","edits":[{"op":"create","kind":"item"}]}`)
	log := s.log.Segments()[0]
	if e = s.Close(); e != nil {
		t.Fatal(e)
	}
	if e = os.Rename(log, filepath.Join(dir, "prepared")); e != nil {
		t.Fatal(e)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestProcessExitAfterAppendBeforeSync$")
	cmd.Env = append(os.Environ(), "LJ_RECORD_CRASH_FIXTURE="+dir)
	if out, e := cmd.CombinedOutput(); e != nil {
		t.Fatalf("crash fixture: %s: %v", out, e)
	}
	s, e = Open(p, "operator")
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	again := must(t, s, create)
	if again.Created[0] != r.Created[0] || s.s.sequence != 1 || len(s.s.receipts) != 1 {
		t.Fatal("recovery did not retain exactly the complete prefix")
	}
}

func TestProcessExitAfterAcknowledgedWrites(t *testing.T) {
	const exitAfterAck = 77
	submit := func(s *Store) []Receipt {
		return []Receipt{
			must(t, s, create),
			must(t, s, `{"command_id":"two","edits":[{"op":"append","id":"root","value":2}],"expected":{"root":{"revision":0}}}`),
			must(t, s, `{"command_id":"three","edits":[{"op":"append","id":"root","value":3}],"expected":{"root":{"revision":1}}}`),
		}
	}
	if args := flag.Args(); len(args) == 2 && args[0] == "exit-after-ack" {
		s, err := Open(args[1], "operator")
		if err != nil {
			t.Fatal(err)
		}
		if err := json.NewEncoder(os.Stdout).Encode(submit(s)); err != nil {
			t.Fatal(err)
		}
		os.Exit(exitAfterAck) // No Close; process exit, not power loss.
	}
	path := filepath.Join(t.TempDir(), "live.dat")
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^"+t.Name()+"$", "-test.timeout=30s", "--", "exit-after-ack", path)
	out, err := cmd.Output()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != exitAfterAck {
		t.Fatalf("child: %s: %v", out, err)
	}
	var receipts []Receipt
	if err := json.Unmarshal(out, &receipts); err != nil || len(receipts) != 3 {
		t.Fatalf("child receipts: %s: %v", out, err)
	}
	s, err := Open(path, "operator")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	children := s.s.nodes[Root].Children
	if s.s.sequence != 3 || len(s.s.receipts) != 3 || len(children) != 1 ||
		len(receipts[0].Created) != 1 || !children[receipts[0].Created[0]] {
		t.Fatalf("before retry: sequence %d receipts %d children %v", s.s.sequence, len(s.s.receipts), children)
	}
	for i, got := range submit(s) {
		if got.Sequence != uint64(i+1) || !reflect.DeepEqual(got, receipts[i]) {
			t.Fatalf("retry: %+v, want %+v", got, receipts[i])
		}
	}
	page, err := s.Page("operator", PageRequest{By: "id", ID: Root})
	if err != nil || s.s.sequence != 3 || !strings.Contains(string(page), `"entries":[2,3]`) {
		t.Fatalf("after retry: %s %v", page, err)
	}
}

type partialFailure struct {
	journal
	held             [][]byte
	started, release chan struct{}
	base             uint64
}

func (j *partialFailure) Stage(b []byte) uint64 {
	j.held = append(j.held, b)
	return j.base + uint64(len(j.held))
}
func (j *partialFailure) Commit(_ uint64) error {
	// First call holds the writer, allowing the next two real callers to queue.
	if j.started != nil {
		close(j.started)
		<-j.release
		j.started = nil
		return j.journal.Commit(j.journal.Stage(j.held[0]))
	}
	if len(j.held) != 3 {
		return fmt.Errorf("fixture expected three queued frames, got %d", len(j.held))
	}
	if e := j.journal.Commit(j.journal.Stage(j.held[1])); e != nil {
		return e
	}
	return errors.New("last frame not durable")
}

type settled struct{ out chan extension.Outcome }

func (p settled) WantsRevision() bool        { return false }
func (p settled) Settle(o extension.Outcome) { p.out <- o }
func TestGroupSettlesPermitsByRecoveredPrefix(t *testing.T) {
	s, _ := openTest(t)
	defer s.Close()
	entered, release := make(chan struct{}), make(chan struct{})
	resume := sync.OnceFunc(func() { close(release) })
	defer resume()
	s.log = &partialFailure{journal: s.log, started: entered, release: release}
	// A replay adds no frame. Hold its pickup, not just the previous sync:
	// the writer may be able to take more work while syncing.
	first := make(chan error, 1)
	go func() { _, e := s.Apply("operator", []byte(create), nil); first <- e }()
	await(t, entered)
	replay := requestFor(t, s, create)
	stop, picked, drain := pause(t)
	defer drain()
	replay.tracePickup = stop
	s.queue <- replay
	resume()
	await(t, picked)
	var wg sync.WaitGroup
	p := settled{make(chan extension.Outcome, 2)}
	for _, k := range []string{"two", "three"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			raw := fmt.Sprintf(`{"command_id":%q,"edits":[{"op":"create","kind":"v"}]}`, k)
			s.Apply("operator", []byte(raw), p)
		}()
	}
	deadline := time.Now().Add(10 * time.Second)
	for len(s.queue) != 2 {
		if time.Now().After(deadline) {
			drain()
			wg.Wait()
			t.Fatal("companions did not queue")
		}
		runtime.Gosched()
	}
	drain()
	wg.Wait()
	if e := <-first; e != nil {
		t.Fatal(e)
	}
	if got := await(t, replay.result); got.err != nil || got.r.Sequence != 1 || !reflect.DeepEqual(got.r, must(t, s, create)) {
		t.Fatal("replay changed", got)
	}
	a, b := <-p.out, <-p.out
	states := map[extension.OutcomeState]int{}
	states[a.State]++
	states[b.State]++
	if states[extension.WriteDurable] != 1 || states[extension.WriteRefused] != 1 || s.s.sequence != 2 {
		t.Fatalf("outcomes %+v %+v sequence %d", a, b, s.s.sequence)
	}
}
func TestRejectGapMissingBaseOrMissingPrefix(t *testing.T) {
	for _, which := range []string{"gap", "base", "prefix", "prefix-count"} {
		t.Run(which, func(t *testing.T) {
			s, p := openTest(t)
			f := frame{Version: 1, Sequence: 1, Store: s.m.Store, Issuer: "operator", CommandID: "bad", Digest: strings.Repeat("0", 64)}
			prefix := 0
			id := Root
			if which == "gap" {
				f.Sequence++
			}
			if which == "base" {
				id = "absent"
			}
			if which == "prefix-count" {
				prefix = 2
			}
			v := uint64(0)
			f.Expected = map[string]Expected{id: {Revision: &v}}
			e := framedEdit{Edit: Edit{Op: "append", ID: id, Value: json.RawMessage("42")}, Prefix: &prefix}
			if which == "prefix" {
				e.Prefix = nil
			}
			f.Edits = []framedEdit{e}
			raw, err := json.Marshal(f)
			if err != nil {
				t.Fatal(err)
			}
			if err = s.log.Commit(s.log.Stage(raw)); err != nil {
				t.Fatal(err)
			}
			s.Close()
			h, err := Open(p, "operator")
			if err == nil {
				h.Close()
				t.Fatal("bad frame accepted")
			}
		})
	}
}

func await[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(10 * time.Second):
		t.Fatal("writer did not progress")
		var zero T
		return zero
	}
}

func pause(t *testing.T) (func(), <-chan struct{}, func()) {
	entered, release := make(chan struct{}), make(chan struct{})
	stop := sync.OnceFunc(func() {
		close(entered)
		select {
		case <-release:
		case <-time.After(15 * time.Second):
			t.Error("writer gate timed out")
		}
	})
	return stop, entered, sync.OnceFunc(func() { close(release) })
}

type heldCommit struct {
	journal
	stop    func()
	collide string
}

func (j heldCommit) Commit(seq uint64) error {
	j.stop()
	if j.collide == "" {
		return j.journal.Commit(seq)
	}
	// Force a real O_EXCL failure, then leave the directory clean for replay.
	segment := j.collide + ".log.00000000000000000001"
	if err := os.Mkdir(segment, 0700); err != nil {
		return fmt.Errorf("occupying segment path: %v", err)
	}
	return errors.Join(j.journal.Commit(seq), os.Remove(segment))
}

func TestDrainAfterLostPredecessor(t *testing.T) {
	s, path := openTest(t)
	defer s.Close()
	stop, syncing, resume := pause(t)
	defer resume()
	s.log = heldCommit{s.log, stop, path}
	p := &outcomeProbe{wants: true}
	first := make(chan error, 1)
	go func() { _, e := s.Apply("operator", []byte(appendRoot("lost", 0, 1)), p); first <- e }()
	await(t, syncing)
	// Exactly the opposite commands are valid if the first append disappears.
	dependent := requestFor(t, s, appendRoot("dependent", 1, 2))
	retry := appendRoot("replacement", 0, 3)
	replacement := requestFor(t, s, retry)
	queueTogether(s, dependent, replacement)
	closed := make(chan error, 1)
	go func() { closed <- s.Close() }()
	resume()
	if e := await(t, first); !errors.Is(e, os.ErrExist) || len(p.seen) != 1 || p.seen[0].State != extension.WriteRefused || !p.seen[0].Unchanged {
		t.Fatal(e, p.seen)
	}
	if got := await(t, dependent.result); !errors.Is(got.err, ErrConflict) || got.outcome != extension.WriteRefused {
		t.Fatal("used lost revision", got)
	}
	ok := await(t, replacement.result)
	if e := await(t, closed); e != nil || ok.err != nil || ok.r.Sequence != 1 || ok.outcome != extension.WriteDurable {
		t.Fatal("drain", e, ok)
	}
	reopened, e := Open(path, "operator")
	if e != nil {
		t.Fatal(e)
	}
	defer reopened.Close()
	raw, e := reopened.Page("operator", PageRequest{By: "id", ID: Root})
	if e != nil || !strings.Contains(string(raw), `"entries":[3]`) || !reflect.DeepEqual(must(t, reopened, retry), ok.r) {
		t.Fatalf("recovered replacement: %s %v", raw, e)
	}
}
