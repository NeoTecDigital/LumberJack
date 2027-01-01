// Written by Richard Christopher, Copyright 2026 NeoTec, LLC
package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"runtime/trace"
	"time"

	"github.com/NeoTecDigital/LumberJack/extension"
)

type reply struct {
	r       Receipt
	err     error
	outcome extension.OutcomeState
}
type request struct {
	issuer, digest string
	c              Command
	result         chan reply
	tracePickup    func()
}
type candidate struct {
	q      *request
	answer reply
	ops    changes
	body   []byte
}

func (s *Store) Apply(issuer string, raw []byte, permit extension.Permit) (Receipt, error) {
	answer := s.submit(issuer, raw)
	if permit != nil {
		defer trace.StartRegion(context.Background(), "record.settle").End()
		o := extension.Outcome{State: answer.outcome, Err: answer.err}
		switch o.State {
		case extension.WriteDurable:
			o.Commit = extension.Commit{Tiered: true, Seq: answer.r.Sequence, Path: s.path}
		case extension.WriteRefused:
			o.Unchanged = permit.WantsRevision()
		}
		permit.Settle(o)
	}
	return answer.r, answer.err
}
func (s *Store) submit(issuer string, raw []byte) reply {
	ctx := context.Background()
	admit := trace.StartRegion(ctx, "record.admit")
	s.life.RLock()
	defer s.life.RUnlock()
	s.mu.RLock()
	fenced := s.fault != nil
	s.mu.RUnlock()
	admit.End()
	if s.closed || fenced {
		return reply{err: ErrUnavailable, outcome: extension.WriteUnknown}
	}
	if issuer != s.m.Owner {
		return reply{err: ErrDenied}
	}
	parse := trace.StartRegion(ctx, "record.parse")
	c, digest, err := parseCommand(raw, s.m.ReceiptKey)
	parse.End()
	if err != nil {
		return reply{err: err}
	}
	q := &request{issuer: issuer, digest: digest, c: c, result: make(chan reply, 1)}
	if trace.IsEnabled() {
		taskCtx, task := trace.NewTask(ctx, "record.request")
		defer task.End()
		q.tracePickup = func() { trace.Log(taskCtx, "record.pickup", "") }
		ctx = taskCtx
	}
	// Sending can block on a full queue; waiting for the reply also includes writer work.
	enqueue := trace.StartRegion(ctx, "record.enqueue")
	s.queue <- q
	enqueue.End()
	wait := trace.StartRegion(ctx, "record.waitReply")
	answer := <-q.result
	wait.End()
	return answer
}

// Match the pickup marker P to record.enqueue [S,E] by trace task. Channel
// admission happens somewhere in [S,E], so the time from admission to P is
// bounded by max(0, P-E) and P-S. The receive itself precedes this marker;
// the writer may even get here before the sender resumes. Never update the
// request after sending or wait for the sender to publish an end timestamp.
func (q *request) pickedUp() {
	if mark := q.tracePickup; mark != nil {
		mark()
	}
}

func (s *Store) writer() {
	defer close(s.done)
	for first := range s.queue {
		first.pickedUp()
		batch := []*request{first}
	drain:
		for len(batch) < 32 {
			select {
			case q, ok := <-s.queue:
				if !ok {
					break drain
				}
				q.pickedUp()
				batch = append(batch, q)
			default:
				break drain
			}
		}
		s.commit(batch)
	}
}
func (s *Store) prepare(q *request) candidate {
	c := candidate{q: q}
	if s.fault != nil {
		c.answer = reply{err: ErrUnavailable, outcome: extension.WriteUnknown}
		return c
	}
	if old, ok := s.s.receipts[receiptKey{q.issuer, q.c.ID}]; ok {
		if old.digest == q.digest {
			c.answer = reply{r: old.result, outcome: extension.WriteDurable}
		} else {
			c.answer.err = ErrConflict
		}
		return c
	}
	ctx := context.Background()
	encode := trace.StartRegion(ctx, "record.encodeFrame")
	f, err := s.s.frame(s.m.Store, q.issuer, q.digest, q.c)
	if err == nil {
		c.body, err = json.Marshal(f)
		if err == nil {
			c.body, err = s.key.frame(true, f.Sequence, c.body)
		}
	}
	encode.End()
	if err == nil {
		validate := trace.StartRegion(ctx, "record.validateIndex")
		c.ops, c.answer.r, err = s.s.run(f)
		validate.End()
	}
	if err != nil {
		c.body = nil
		c.answer.err = err
	}
	return c
}

// Temporarily validate successive drafts under the resident hold; undo the tiny
// before-images before releasing it. Readers see only the last published batch.
func (s *Store) commit(batch []*request) {
	ctx := context.Background()
	lock := trace.StartRegion(ctx, "record.lockDraft")
	s.mu.Lock()
	lock.End()
	draft := trace.StartRegion(ctx, "record.draft")
	s.leases.expire(time.Now())
	cs := make([]candidate, 0, len(batch))
	var last uint64
	for _, q := range batch {
		c := s.prepare(q)
		if len(c.body) > 0 {
			stage := trace.StartRegion(ctx, "record.stage")
			last = s.log.Stage(c.body)
			stage.End()
		}
		cs = append(cs, c)
	}
	for i := len(cs) - 1; i >= 0; i-- {
		cs[i].ops.reverse()
	}
	s.mu.Unlock()
	draft.End()
	if last != 0 {
		commit := trace.StartRegion(ctx, "record.commit")
		err := s.log.Commit(last)
		commit.End()
		if err != nil {
			s.reconcile(cs, err)
			return
		}
	}
	lock = trace.StartRegion(ctx, "record.lockPublish")
	s.mu.Lock()
	lock.End()
	publish := trace.StartRegion(ctx, "record.publish")
	for _, c := range cs {
		c.ops.publish()
	}
	s.mu.Unlock()
	publish.End()
	replies := trace.StartRegion(ctx, "record.reply")
	for _, c := range cs {
		if c.answer.err == nil {
			c.answer.outcome = extension.WriteDurable
		}
		c.q.result <- c.answer
	}
	replies.End()
}

// Never call Close on the failed writer: it retries the queued suffix. Recover the
// bytes that actually landed, sync them, then settle each permit from its receipt.
func (s *Store) reconcile(cs []candidate, cause error) {
	defer trace.StartRegion(context.Background(), "record.reconcile").End()
	s.mu.Lock()
	s.fault = ErrUnavailable
	covered := s.s.sequence
	s.mu.Unlock()
	s.log.Abandon()
	log, rs, err := openLog(s.path, covered)
	s.mu.Lock()
	if err == nil {
		err = s.replay(rs)
		if err == nil {
			s.log = log
			s.fault = nil
		} else {
			log.Abandon()
		}
	}
	for i, c := range cs {
		if c.answer.err != nil {
			continue
		}
		switch {
		case err != nil:
			cs[i].answer = reply{err: errors.Join(ErrUnavailable, err), outcome: extension.WriteUnknown}
		default:
			old, ok := s.s.receipts[receiptKey{c.q.issuer, c.q.c.ID}]
			if ok && old.digest == c.q.digest {
				cs[i].answer = reply{r: old.result, outcome: extension.WriteDurable}
			} else {
				cs[i].answer = reply{err: fmt.Errorf("record not committed: %w", cause), outcome: extension.WriteRefused}
			}
		}
	}
	s.mu.Unlock()
	for _, c := range cs {
		c.q.result <- c.answer
	}
}
