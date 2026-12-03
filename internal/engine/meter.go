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

// meter wraps the provider for one session. It enforces the token budget
// before every model call (so a long task stops mid-way instead of finishing
// far over budget) and remembers why the last reply ended.
type meter struct {
	inner llm.Provider
	base  int // tokens spent before this session
	limit int // 0: no limit

	mu       sync.Mutex
	used     int
	lastStop string
}

func (m *meter) over() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.limit > 0 && m.base+m.used >= m.limit
}

func (m *meter) record(u llm.Usage, stop string) {
	m.mu.Lock()
	m.used += u.InputTokens + u.OutputTokens
	m.lastStop = stop
	m.mu.Unlock()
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
		if m.over() {
			yield(llm.StreamEvent{}, ErrBudget)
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
	if m.over() {
		return llm.Message{}, "", llm.Usage{}, ErrBudget
	}
	msg, stop, u, err := m.inner.Complete(ctx, req)
	m.record(u, stop)
	return msg, stop, u, err
}
