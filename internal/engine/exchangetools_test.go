package engine

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/juhanimerilehto/agentic-cyber-framework-lite/internal/guard"
	"github.com/juhanimerilehto/agentic-cyber-framework-lite/internal/store"
)

func TestSearchAndReadExchange(t *testing.T) {
	f := newFixture(t, "lab")
	ctx := context.Background()
	body := strings.Repeat("var a=1;", 60000) + `fetch("/rest/user/login",{method:"POST"});fetch("/api/Users/")` + strings.Repeat("x", 5000)
	sha, _ := f.blobs.Put([]byte(body))
	id, err := f.eng.RecordExchange(ctx, store.Exchange{Source: "http", Method: "GET", URL: "http://127.0.0.1/main.js",
		Host: "127.0.0.1", Status: 200, RespHeaders: map[string][]string{"Content-Type": {"application/javascript"}}, RespBodySHA: sha, StartedAt: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	r := &run{eng: f.eng, blobs: f.blobs, guard: guard.New(f.eng, "lab", nil)}
	call := func(name string, in map[string]any) string {
		raw, _ := json.Marshal(in)
		var out string
		switch name {
		case "search":
			res, err := r.searchExchangeTool(0).Call(ctx, raw, nil)
			if err != nil {
				t.Fatal(err)
			}
			out = res.Flatten()
		case "read":
			res, err := r.readExchangeTool(0).Call(ctx, raw, nil)
			if err != nil {
				t.Fatal(err)
			}
			out = res.Flatten()
		}
		return out
	}

	got := call("search", map[string]any{"exchange_id": id, "pattern": `/(api|rest)/[A-Za-z/]+`, "context": 20})
	if !strings.Contains(got, "2 matches") || !strings.Contains(got, "/rest/user/login") || !strings.Contains(got, "/api/Users/") {
		t.Fatalf("search:\n%s", got)
	}
	at := strings.Index(got, "\n@")
	if at < 0 {
		t.Fatalf("no offset in %s", got)
	}
	var off int
	for _, c := range got[at+2:] {
		if c < '0' || c > '9' {
			break
		}
		off = off*10 + int(c-'0')
	}
	read := call("read", map[string]any{"exchange_id": id, "offset": off, "length": 16})
	if !strings.Contains(read, "/rest/user/login") {
		t.Fatalf("read at the search offset:\n%s", read)
	}
	if bad := call("search", map[string]any{"exchange_id": id, "pattern": `(`}); !strings.Contains(bad, "bad pattern") {
		t.Fatalf("bad regex: %s", bad)
	}
	if many := call("search", map[string]any{"exchange_id": id, "pattern": `var`, "max_matches": 1000}); !strings.Contains(many, "showing the first 60") {
		t.Fatalf("match cap: %s", many[:200])
	}
	if past := call("read", map[string]any{"exchange_id": id, "offset": 10_000_000}); !strings.Contains(past, "past the end") {
		t.Fatalf("read past end: %s", past)
	}
	if calls, _ := f.eng.ToolCalls(ctx); len(calls) != 5 {
		t.Fatalf("audit rows = %d, want 5", len(calls))
	}
}
