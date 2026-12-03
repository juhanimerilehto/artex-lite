package engine

import (
	"context"
	"errors"
	"iter"
	"sync"

	"github.com/Autumn-27/norma/llm"
)

// ErrBudget stops a session when the engagement's token budget is spent.
var ErrBudget = errors.New("token budget reached")

// ErrIntentBudget stops one worker session at the per-intent token cap; the
// run goes on with the next intent.
var ErrIntentBudget = errors.New("intent token cap reached")

// meter wraps the provider for one session. It enforces the token budget
// before every model call (so a long task stops mid-way instead of finishing
// far over budget) and remembers why the last reply ended.
type meter struct {
	inner llm.Provider
	base  int // tokens spent before this session
	limit int // engagement budget; 0: no limit
	cap   int // this session's own cap; 0: no cap
	// cacheSeparate: the provider reports cache reads outside input_tokens
	// (Anthropic); they are added so input means the same for every provider.
	cacheSeparate bool
	onCall        func(llm.Usage) // persists each call's usage

	mu       sync.Mutex
	used     int
	lastStop string
}

// check returns ErrBudget or ErrIntentBudget once a limit is reached.
func (m *meter) check() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	switch {
	case m.limit > 0 && m.base+m.used >= m.limit:
		return ErrBudget
	case m.cap > 0 && m.used >= m.cap:
		return ErrIntentBudget
	}
	return nil
}

func (m *meter) record(u llm.Usage, stop string) {
	if m.cacheSeparate {
		u.InputTokens += u.CacheReadTokens + u.CacheWriteTokens
	}
	m.mu.Lock()
	m.used += u.InputTokens + u.OutputTokens
	m.lastStop = stop
	m.mu.Unlock()
	if m.onCall != nil && u.InputTokens+u.OutputTokens > 0 {
		m.onCall(u)
	}
}

// LastStop is the stop reason of the latest model reply ("end_turn",
// "tool_use", "max_tokens", "refusal", ...).
func (m *meter) LastStop() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lastStop
}

func (m *meter) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		if err := m.check(); err != nil {
			yield(llm.StreamEvent{}, err)
			return
		}
		var u llm.Usage
		stop := ""
		defer func() { m.record(u, stop) }()
		for ev, err := range m.inner.Stream(ctx, req) {
			switch ev.Type {
			case llm.SEMessageStart:
				u.Add(ev.Usage)
			case llm.SEMessageDelta:
				u.MergeEcho(ev.Usage)
				if ev.StopReason != "" {
					stop = ev.StopReason
				}
			}
			if !yield(ev, err) {
				return
			}
		}
	}
}

func (m *meter) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	if err := m.check(); err != nil {
		return llm.Message{}, "", llm.Usage{}, err
	}
	msg, stop, u, err := m.inner.Complete(ctx, req)
	m.record(u, stop)
	return msg, stop, u, err
}
