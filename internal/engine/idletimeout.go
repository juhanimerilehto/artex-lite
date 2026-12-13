package engine

import (
	"errors"
	"io"
	"net/http"
	"sync"
	"time"
)

// Model calls stream their replies. A provider that stops sending mid-stream
// would otherwise block the run forever, because the HTTP client has no
// timeout. These limits abort only a silent connection, never a slow but
// healthy one, and the meter retries the call like any dropped connection.
const (
	llmHeaderTimeout = 2 * time.Minute // request sent, no response headers yet
	llmIdleTimeout   = 2 * time.Minute // response started, no bytes since
)

// errStreamIdle is returned when a model response sends nothing for
// llmIdleTimeout. Its text contains "i/o timeout", which transient() retries.
var errStreamIdle = &idleError{}

type idleError struct{}

func (*idleError) Error() string   { return "llm stream idle: i/o timeout" }
func (*idleError) Timeout() bool   { return true }
func (*idleError) Temporary() bool { return true }

// newLLMHTTPClient returns the client used for model calls: the standard
// transport (proxy from the environment) with a header timeout, and response
// bodies that fail after llmIdleTimeout without data.
func newLLMHTTPClient() *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = http.ProxyFromEnvironment
	tr.ResponseHeaderTimeout = llmHeaderTimeout
	return &http.Client{Transport: idleTransport{base: tr, idle: llmIdleTimeout}}
}

type idleTransport struct {
	base http.RoundTripper
	idle time.Duration
}

func (t idleTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(req)
	if err != nil || resp.Body == nil {
		return resp, err
	}
	resp.Body = newIdleBody(resp.Body, t.idle)
	return resp, nil
}

// idleBody closes the underlying body when no Read returns data for idle.
// The pending Read then fails, and it reports errStreamIdle.
type idleBody struct {
	rc    io.ReadCloser
	idle  time.Duration
	timer *time.Timer
	mu    sync.Mutex
	fired bool
}

func newIdleBody(rc io.ReadCloser, idle time.Duration) *idleBody {
	b := &idleBody{rc: rc, idle: idle}
	b.timer = time.AfterFunc(idle, func() {
		b.mu.Lock()
		b.fired = true
		b.mu.Unlock()
		rc.Close()
	})
	return b
}

func (b *idleBody) Read(p []byte) (int, error) {
	n, err := b.rc.Read(p)
	if n > 0 {
		b.timer.Reset(b.idle)
	}
	if err != nil && !errors.Is(err, io.EOF) {
		b.mu.Lock()
		fired := b.fired
		b.mu.Unlock()
		if fired {
			return n, errStreamIdle
		}
	}
	return n, err
}

func (b *idleBody) Close() error {
	b.timer.Stop()
	return b.rc.Close()
}
