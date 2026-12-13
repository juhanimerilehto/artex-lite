package engine

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// A server that sends part of a reply and then goes silent must fail the read
// with a retryable error instead of hanging.
func TestIdleBodyAbortsSilentStream(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("data: {\"partial\":true}\n\n"))
		w.(http.Flusher).Flush()
		<-release
	}))
	defer srv.Close()
	defer close(release)

	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	client := &http.Client{Transport: idleTransport{base: tr, idle: 200 * time.Millisecond}}
	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	done := make(chan error, 1)
	go func() { _, err := io.ReadAll(resp.Body); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("read of a silent stream returned no error")
		}
		if !transient(err) {
			t.Fatalf("idle error %v is not retried", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("read of a silent stream still blocked after 5s")
	}
}

// A slow stream that keeps sending must not be cut off.
func TestIdleBodyKeepsSlowStream(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for i := 0; i < 5; i++ {
			w.Write([]byte("x"))
			w.(http.Flusher).Flush()
			time.Sleep(100 * time.Millisecond)
		}
	}))
	defer srv.Close()

	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	client := &http.Client{Transport: idleTransport{base: tr, idle: 300 * time.Millisecond}}
	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || string(b) != "xxxxx" {
		t.Fatalf("slow stream: got %q, %v", b, err)
	}
}
