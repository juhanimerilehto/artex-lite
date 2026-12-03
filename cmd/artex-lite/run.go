package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"

	"github.com/juhanimerilehto/agentic-cyber-framework-lite/internal/browser"
	"github.com/juhanimerilehto/agentic-cyber-framework-lite/internal/config"
	"github.com/juhanimerilehto/agentic-cyber-framework-lite/internal/doctor"
	"github.com/juhanimerilehto/agentic-cyber-framework-lite/internal/engine"
	"github.com/juhanimerilehto/agentic-cyber-framework-lite/internal/guard"
	"github.com/juhanimerilehto/agentic-cyber-framework-lite/internal/ratelimit"
	"github.com/juhanimerilehto/agentic-cyber-framework-lite/internal/recorder"
	"github.com/juhanimerilehto/agentic-cyber-framework-lite/internal/report"
	"github.com/juhanimerilehto/agentic-cyber-framework-lite/internal/scope"
	"github.com/juhanimerilehto/agentic-cyber-framework-lite/internal/store"
)

// workspace is an opened config + database + engagement.
type workspace struct {
	cfg   *config.Config
	st    *store.Store
	eng   *store.Engagement
	blobs *recorder.Blobs
}

func (w *workspace) Close() { w.st.Close() }

// openWorkspace loads the config and opens the engagement. create makes the
// engagement if it does not exist yet.
func openWorkspace(ctx context.Context, cfgPath string, create bool) (*workspace, error) {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(cfg.DataDir(), 0o700); err != nil {
		return nil, err
	}
	st, err := store.Open(ctx, cfg.DBPath())
	if err != nil {
		return nil, err
	}
	eng, err := st.OpenEngagement(ctx, cfg.Engagement.Name)
	if errors.Is(err, store.ErrNotFound) && create {
		eng, err = st.CreateEngagement(ctx, cfg.Engagement.Name, cfg.Engagement.Mode, cfg.Engagement.Goal, cfg.Scope.Include, cfg.Scope.Exclude)
	}
	if err != nil {
		st.Close()
		if errors.Is(err, store.ErrNotFound) {
			return nil, fmt.Errorf("engagement %q has not run yet; start it with `artex-lite run`", cfg.Engagement.Name)
		}
		return nil, err
	}
	return &workspace{cfg: cfg, st: st, eng: eng, blobs: recorder.NewBlobs(filepath.Join(cfg.DataDir(), "blobs"))}, nil
}

func cmdRun(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	cfgPath := fs.String("config", config.FileName, "config file")
	maxRounds := fs.Int("max-rounds", 30, "max planner rounds")
	noBrowser := fs.Bool("no-browser", false, "do not offer the browser tools")
	headless := fs.Bool("headless", false, "run the browser without a window (no operator handoff)")
	allowShell := fs.Bool("allow-shell", false, "engagement mode: offer run_command (asked every call); lab mode always offers it")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	gate, err := scope.New(cfg.ScopeSpec(), nil)
	if err != nil {
		return err
	}
	provider, err := engine.NewProvider(cfg)
	if err != nil {
		return err
	}
	ws, err := openWorkspace(ctx, *cfgPath, true)
	if err != nil {
		return err
	}
	defer ws.Close()

	ctx, stop := signal.NotifyContext(ctx, os.Interrupt)
	defer stop()

	lab := gate.Mode() == scope.ModeLab
	limiter := ratelimit.New(cfg.Budget.RequestsPerSecond, 20)
	var br *browser.Browser
	if !*noBrowser {
		if exe := doctor.FindBrowser(); exe != "" {
			br = browser.New(ws.eng, gate, ws.blobs, browser.Options{
				ExecPath: exe, ProfileDir: filepath.Join(cfg.DataDir(), "browser-profile"),
				Headless: *headless, InsecureTLS: lab, Limiter: limiter,
				Logf: func(f string, a ...any) { fmt.Fprintf(out, f+"\n", a...) },
			})
			defer br.Close()
		} else {
			fmt.Fprintln(out, "no Chrome or Edge found: browser tools are off")
		}
	}
	approver := newTerminalApprover(os.Stdin, out)
	fmt.Fprintf(out, "engagement %q, mode %s, scope: %s\n", cfg.Engagement.Name, gate.Mode(), strings.Join(cfg.Scope.Include, ", "))
	fmt.Fprintln(out, "Ctrl+C pauses the run; run again to continue.")
	res, err := engine.Run(ctx, engine.Config{
		Engagement: ws.eng, Gate: gate, Blobs: ws.blobs,
		Recorder:  recorder.New(ws.eng, gate, ws.blobs, recorder.Options{InsecureTLS: lab, Limiter: limiter}),
		AllowExec: *allowShell, ExecAllow: cfg.Exec.Allow, Limiter: limiter,
		WorkDir:  filepath.Join(cfg.DataDir(), "work"),
		Provider: provider, Model: cfg.LLM.Model,
		Approver: approver, Operator: approver, Browser: br,
		Log:     out,
		Include: cfg.Scope.Include, Exclude: cfg.Scope.Exclude,
		TaskTokens: cfg.Budget.TaskTokens, IntentTurns: cfg.Budget.IntentTurns, MaxRounds: *maxRounds,
	})
	if err != nil {
		return err
	}
	tokens, _ := ws.eng.TotalTokens(ctx)
	fmt.Fprintf(out, "\nrun ended: %s after %d rounds, %d intents, %d tokens\n", res.Reason, res.Rounds, res.Intents, tokens)
	if res.Summary != "" {
		fmt.Fprintf(out, "summary: %s\n", res.Summary)
	}
	fmt.Fprintln(out, "next: `artex-lite findings` or `artex-lite report -o report.md`")
	return nil
}

func cmdFindings(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("findings", flag.ContinueOnError)
	cfgPath := fs.String("config", config.FileName, "config file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ws, err := openWorkspace(ctx, *cfgPath, false)
	if err != nil {
		return err
	}
	defer ws.Close()
	findings, err := ws.eng.Findings(ctx)
	if err != nil {
		return err
	}
	if len(findings) == 0 {
		fmt.Fprintln(out, "no findings yet")
		return nil
	}
	for _, f := range findings {
		ids := make([]string, len(f.Evidence))
		for i, ev := range f.Evidence {
			ids[i] = fmt.Sprint(ev.ExchangeID)
		}
		fmt.Fprintf(out, "%3d  %-8s  %-9s  %s  (exchanges %s)\n", f.ID, f.Severity, f.Status, f.Title, strings.Join(ids, ", "))
	}
	return nil
}

func cmdReport(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	cfgPath := fs.String("config", config.FileName, "config file")
	outPath := fs.String("o", "", "write to this file instead of stdout")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ws, err := openWorkspace(ctx, *cfgPath, false)
	if err != nil {
		return err
	}
	defer ws.Close()
	w := out
	if *outPath != "" {
		f, err := os.Create(*outPath)
		if err != nil {
			return err
		}
		defer f.Close()
		w = f
	}
	if err := report.Write(ctx, w, ws.eng, ws.blobs); err != nil {
		return err
	}
	if *outPath != "" {
		fmt.Fprintf(out, "wrote %s\n", *outPath)
	}
	return nil
}

func cmdAudit(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	cfgPath := fs.String("config", config.FileName, "config file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ws, err := openWorkspace(ctx, *cfgPath, false)
	if err != nil {
		return err
	}
	defer ws.Close()
	calls, err := ws.eng.ToolCalls(ctx)
	if err != nil {
		return err
	}
	for _, c := range calls {
		fmt.Fprintf(out, "%4d  %s  %-5s %-6s %-15s %s\n", c.ID, c.StartedAt.Format("15:04:05"), c.Decision, c.DecidedBy, c.Tool, c.Reason)
	}
	if err := ws.eng.VerifyAuditChain(ctx); err != nil {
		return err
	}
	fmt.Fprintf(out, "audit chain intact (%d calls)\n", len(calls))
	return nil
}

// terminalApprover asks on the terminal: y = once, a = always for this
// tool+action+host, anything else (or EOF) = no.
type terminalApprover struct {
	mu  sync.Mutex
	in  *bufio.Reader
	out io.Writer
}

func newTerminalApprover(in io.Reader, out io.Writer) *terminalApprover {
	return &terminalApprover{in: bufio.NewReader(in), out: out}
}

func (t *terminalApprover) Approve(_ context.Context, nodeID int64, tool string, a guard.Action) guard.Answer {
	t.mu.Lock()
	defer t.mu.Unlock()
	if tool == "plan" {
		fmt.Fprintf(t.out, "\n[approve] The planner wants to %s\nProceed? [y/N] ", a.Summary)
	} else {
		what := "may change target state"
		if a.Class == guard.Exec {
			what = "runs a program on this machine"
		}
		fmt.Fprintf(t.out, "\n[approve] worker #%d wants to %s (%s, %s)\nAllow? [y]es / [a]lways for %q / [N]o: ", nodeID, a.Summary, tool, what, a.Key)
	}
	line, _ := t.in.ReadString('\n')
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes":
		return guard.Yes
	case "a", "always":
		if tool == "plan" {
			return guard.Yes
		}
		return guard.Always
	default:
		return guard.No
	}
}

// Handoff asks the operator to act in the browser window.
func (t *terminalApprover) Handoff(_ context.Context, nodeID int64, message string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	fmt.Fprintf(t.out, "\n[handoff] worker #%d asks you to: %s\nDo it in the browser window, then press Enter (or type skip): ", nodeID, message)
	line, err := t.in.ReadString('\n')
	return err == nil && strings.ToLower(strings.TrimSpace(line)) != "skip"
}
