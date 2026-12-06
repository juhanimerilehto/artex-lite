package engine

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/juhanimerilehto/agentic-cyber-framework-lite/internal/browser"
	"github.com/juhanimerilehto/agentic-cyber-framework-lite/internal/doctor"
	"github.com/juhanimerilehto/agentic-cyber-framework-lite/internal/guard"
	"github.com/juhanimerilehto/agentic-cyber-framework-lite/internal/recorder"
	"github.com/juhanimerilehto/agentic-cyber-framework-lite/internal/report"
	"github.com/juhanimerilehto/agentic-cyber-framework-lite/internal/scope"
	"github.com/juhanimerilehto/agentic-cyber-framework-lite/internal/store"
)

// allowAll approves everything; lab mode only.
type allowAll struct{ asked []string }

func (a *allowAll) Approve(_ context.Context, _ int64, tool string, act guard.Action) guard.Answer {
	a.asked = append(a.asked, tool+": "+act.Summary)
	return guard.Yes
}

// TestLiveJuiceShop drives the real engine (scope gate, recorder, browser,
// command runner, store, report) against a running OWASP Juice Shop, with a
// scripted model replaying a typical session. It checks the plumbing against
// a real target; the model's own judgement is not part of it.
//
//	ARTEX_LIVE_URL=http://127.0.0.1:3000 go test -run TestLiveJuiceShop -v ./internal/engine
func TestLiveJuiceShop(t *testing.T) {
	base := strings.TrimRight(os.Getenv("ARTEX_LIVE_URL"), "/")
	if base == "" {
		t.Skip("set ARTEX_LIVE_URL to a running Juice Shop, e.g. http://127.0.0.1:3000")
	}
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "ws.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	include := []string{"127.0.0.0/8", "localhost"}
	eng, err := st.CreateEngagement(ctx, "live", string(scope.ModeLab), "Find verified issues in Juice Shop", include, nil)
	if err != nil {
		t.Fatal(err)
	}
	gate, err := scope.New(scope.Spec{Mode: scope.ModeLab, Include: include}, nil)
	if err != nil {
		t.Fatal(err)
	}
	blobs := recorder.NewBlobs(filepath.Join(dir, "blobs"))
	work := filepath.Join(dir, "work")
	if err := os.MkdirAll(work, 0o755); err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	cfg := Config{
		Engagement: eng, Gate: gate, Recorder: recorder.New(eng, gate, blobs, recorder.Options{}),
		Blobs: blobs, Model: "scripted", Include: include, Log: &log,
		AllowExec: true, WorkDir: work, IntentTokens: 100_000,
	}
	if exe := doctor.FindBrowser(); exe != "" && !testing.Short() {
		br := browser.New(eng, gate, blobs, browser.Options{ExecPath: exe, ProfileDir: filepath.Join(dir, "profile"), Headless: true})
		defer br.Close()
		cfg.Browser = br
	}
	appr := &allowAll{}
	cfg.Approver = appr

	req := func(method, url string, extra map[string]any) turn {
		in := map[string]any{"method": method, "url": url}
		for k, v := range extra {
			in[k] = v
		}
		return turn{tool: "http_request", input: in}
	}
	finding := func(title, sev string, ev ...map[string]any) turn {
		var evidence []any
		for _, e := range ev {
			evidence = append(evidence, e)
		}
		return turn{tool: "report_finding", input: map[string]any{"title": title, "severity": sev,
			"description": "Shown by the recorded exchanges.", "evidence": evidence}}
	}
	quote := func(id int, q string) map[string]any { return map[string]any{"exchange_id": id, "quote": q} }

	worker := []turn{
		// intent 1: exchanges 1-5 in this order
		req("GET", base+"/rest/products/search?q=apple", nil),              // 1
		req("GET", base+"/rest/products/search?q=%27%20OR%201%3D1--", nil), // 2
		finding("SQL injection in product search", "high", quote(2, "SQLITE_ERROR: incomplete input"), quote(1, "Apple Juice")),
		req("POST", base+"/rest/user/login", map[string]any{"headers": map[string]string{"Content-Type": "application/json"},
			"body": `{"email":"' OR 1=1--","password":"x"}`}), // 3
		finding("SQL injection login bypass as admin", "critical", quote(3, `"umail":"admin@juice-sh.op"`)),
		req("GET", base+"/main.js", map[string]any{"preview": 0}), // 4
		{tool: "search_exchange", input: map[string]any{"url_contains": ".js", "pattern": `/rest/[a-z]+`}},
		req("GET", base+"/ftp", nil), // 5
		finding("Directory listing on /ftp", "low", quote(5, "<title>listing directory /ftp</title>")),
		finding("Invented finding", "high", quote(5, "this text is not in the response")), // must be refused
		req("GET", "http://example.com/", nil),                                            // must be denied by scope
		{tool: "decode", input: map[string]any{"value": "eyJ0eXAiOiJKV1QiLCJhbGciOiJub25lIn0.eyJyb2xlIjoiYWRtaW4ifQ."}},
		{text: "Two SQL injections and the /ftp listing verified."},
		// intent 2: commands and browser
		{tool: "run_command", input: map[string]any{"command": []any{"curl", "-s", "-o", "ftp.html", base + "/ftp"}}},
		{tool: "run_command", input: map[string]any{"command": []any{"curl", "-s", "-o", "/tmp/outside.html", base + "/"}}}, // refused: outside the workspace
		{tool: "run_command", input: map[string]any{"command": []any{"sh", "-c", "id"}}},                                    // refused: shell
		{tool: "browser_navigate", input: map[string]any{"url": base + "/#/search?q=apple"}},
		{text: "Commands and the browser checked."},
	}
	if cfg.Browser == nil {
		worker = append(worker[:len(worker)-2], worker[len(worker)-1])
	}
	prov := &scripted{t: t,
		planner: []turn{
			{tool: "add_intent", input: map[string]any{"title": "Verify injection and exposure issues", "priority": 9}},
			{tool: "add_intent", input: map[string]any{"title": "Check tools and browser against the shop", "priority": 1}},
			{text: "queued"},
			{tool: "finish", input: map[string]any{"summary": "Live smoke test complete."}},
			{text: "done"},
		},
		worker: worker,
	}
	cfg.Provider = prov

	out, err := Run(ctx, cfg)
	if err != nil {
		t.Fatalf("run: %v\n%s", err, log.String())
	}
	t.Logf("outcome: %+v", out)

	// Findings: three verified, the invented one refused.
	fs, err := eng.Findings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var titles []string
	for _, f := range fs {
		titles = append(titles, f.Title+" ["+f.Status+"]")
		if f.Status != "verified" {
			t.Errorf("finding %q is %s", f.Title, f.Status)
		}
	}
	if len(fs) != 3 {
		t.Fatalf("findings = %v, want the three real ones", titles)
	}
	// Scope: the outside request was refused before any connection.
	x, _ := eng.Exchange(ctx, 5)
	if x == nil || !strings.HasSuffix(x.URL, "/ftp") {
		t.Fatalf("exchange numbering drifted: %+v", x)
	}
	if err := eng.VerifyAuditChain(ctx); err != nil {
		t.Fatalf("audit chain: %v", err)
	}
	calls, err := eng.ToolCalls(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var denied []string
	for _, c := range calls {
		if c.Decision == "deny" {
			denied = append(denied, c.Tool+" ("+c.DecidedBy+"): "+c.Reason)
		}
	}
	for _, want := range []string{"lab mode allows only loopback", "absolute paths are not allowed", "sh is on the built-in deny list"} {
		if !strings.Contains(strings.Join(denied, "\n"), want) {
			t.Errorf("expected a refusal mentioning %q; denied calls:\n%s", want, strings.Join(denied, "\n"))
		}
	}
	if _, err := os.Stat(filepath.Join(work, "ftp.html")); err != nil {
		t.Errorf("curl -o inside the workspace should have written ftp.html: %v", err)
	}
	if _, err := os.Stat("/tmp/outside.html"); err == nil {
		t.Errorf("curl wrote outside the workspace")
	}
	// The second worker saw what the first one fetched.
	if len(prov.tasks) < 2 || !strings.Contains(prov.tasks[1], "## Already fetched") || !strings.Contains(prov.tasks[1], "/main.js -> 200") {
		t.Errorf("second worker did not get the already-fetched list")
	}
	// Report renders from the store, with token use.
	var rep bytes.Buffer
	if err := report.Write(ctx, &rep, eng, blobs); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rep.String(), "## Token use") || !strings.Contains(rep.String(), "SQLITE_ERROR") {
		t.Errorf("report is missing token use or evidence")
	}
	var browserExchanges int
	for id := int64(1); ; id++ {
		x, err := eng.Exchange(ctx, id)
		if err != nil || x == nil {
			break
		}
		if x.Source == "browser" {
			browserExchanges++
		}
	}
	if cfg.Browser != nil && browserExchanges == 0 {
		t.Errorf("the browser recorded no exchanges")
	}
	t.Logf("tool calls: %d (%d denied), browser exchanges: %d, findings: %v", len(calls), len(denied), browserExchanges, titles)
	t.Logf("denied:\n%s", strings.Join(denied, "\n"))
	_, _ = io.Copy(io.Discard, &log)
}
