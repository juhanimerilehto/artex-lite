# ARTEX Lite

A single-binary rebuild of [ARTEX](https://github.com/baarai/artex), the agentic
security-testing framework: a planner proposes intents, a worker carries them out with
gated tools, and findings are kept only when recorded traffic proves them.

Lite keeps that loop and drops the platform around it: no Docker, no PostgreSQL,
no Node. You get one binary and one SQLite file per workspace, and scope is enforced
inside the binary.

> **Status: early development.** The agent loop runs end to end: planner, one worker,
> scope-gated HTTP and browser with recorded evidence, verified findings, audit log and
> report, installed security tools through a policy-checked `run_command`, and a local
> web UI. See [docs/DESIGN.md](docs/DESIGN.md).

**Use it only on systems you own or are explicitly authorized to test.** See [NOTICE.md](NOTICE.md).

## Build

Requires Go 1.26 (the `toolchain` line in `go.mod` fetches it automatically).

```powershell
# Windows (PowerShell)
.\build.ps1            # -> dist\artex-lite.exe
```

```sh
# Linux / macOS
make build             # -> dist/artex-lite
```

## Quick start

```powershell
artex-lite init -name juice-lab -mode lab
# edit artex-lite.toml: add targets under [scope] include, set [llm] model
$env:ANTHROPIC_API_KEY = "..."
artex-lite scope check localhost:3000
artex-lite run                 # prints a UI link; approve the plan there or in the terminal; Ctrl+C pauses
artex-lite findings
artex-lite report -o report.md
```

When a page needs a login, the worker asks you to sign in yourself in the browser
window (`[handoff]` in the terminal), then carries on with your session.

For a local practice target, OWASP Juice Shop works well:
`docker run --rm -p 3000:3000 bkimminich/juice-shop`, then scope `localhost` in lab mode.

## Commands

| Command | What it does |
| --- | --- |
| `init` | Writes `artex-lite.toml` and creates the workspace database |
| `scope check <host>...` | Shows whether the scope gate allows each target, and why |
| `run` | Runs the planner and worker loop; asks you to approve the first plan and, in engagement mode, every state-changing request. Uses your installed Chrome or Edge (own profile) when found; `-no-browser` turns it off, `-headless` hides the window. Installed tools (nmap, httpx, nuclei, ffuf, curl, ...) run through `run_command`: in lab mode you approve each program once; in engagement mode only with `-allow-shell`, approved per call |
| `findings` | Lists verified findings |
| `report -o FILE` | Writes a Markdown report built only from recorded evidence |
| `audit` | Prints the tool-call log and verifies its hash chain |
| `ui` | Opens a read-only UI for a past run |

`run` also starts a local web UI (`-no-ui` turns it off). It shows what is waiting for you
(plan, approvals, browser handoffs: answer in the UI or the terminal, whichever is first),
findings with their highlighted evidence, the exploration graph, exchanges and the audit log,
updating live. It listens on 127.0.0.1 only and needs the token in the printed link.
When the run ends, the UI stays open read-only until you press Enter.

Every run appends to `.artex-lite/run.log` in the workspace; `ui` shows it too.

The token budget (`budget.task_tokens`) is checked before every model call. When it is
reached, the current intent is paused; raise the budget and `run` again to continue.
`budget.intent_tokens` (default 150,000) caps a single task: it ends as exhausted and the
run moves on. Long responses reach the model in part only; it fetches large files without
a preview and searches stored responses (one, or all whose URL matches) instead of fetching
them again. `budget.context_tokens` (default 32,000) sets when old tool output is dropped
from the prompt. Commands write files only inside the workspace. The report's "Token use"
table, the UI and the run log show model calls and input/output tokens per task and for
the planner, so you can see where the budget went.
If the model declines a task or returns nothing, the intent is marked blocked with the
model's stop reason, so you can see which work did not happen and why.
| `doctor` | Shows the config, the database and which optional tools were found |
| `version` | Prints the version |

## Layout

| Path | Contents |
| --- | --- |
| `cmd/artex-lite` | CLI entry point |
| `internal/scope` | Scope gate: deny-by-default checks and the pinned dialer |
| `internal/store` | SQLite schema, exploration graph, intent claim/lease |
| `internal/config` | `artex-lite.toml` loading and validation |
| `internal/recorder` | Scope-gated HTTP client; exchanges and bodies as evidence |
| `internal/browser` | Chrome/Edge over CDP: scope-enforcing proxy, evidence from network events |
| `internal/cmdpolicy` | Which commands may run: built-in deny list, allow list, target arguments |
| `internal/ratelimit` | Per-host pacing (quiet by default) |
| `internal/ui` | Local web UI: server-rendered, token + Host + Origin checks, strict CSP |
| `internal/guard` | Approval policy and the hash-chained audit of every tool call |
| `internal/engine` | Planner / worker loop on the Norma runtime, tools, prompts |
| `internal/report` | Markdown report from the store |
| `internal/evidence` | Quotes grouped per exchange, multi-quote excerpts and marking |
| `internal/doctor` | Detection of optional tools and browsers |

## License

AGPL-3.0, like ARTEX. See [LICENSE](LICENSE) and [NOTICE.md](NOTICE.md).
