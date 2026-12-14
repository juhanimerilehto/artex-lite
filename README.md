# ARTEX Lite

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/overview-dark.svg">
    <img alt="ARTEX Lite overview: the planner, worker, guard and tools reach targets only through the scope gate; everything else is refused, and every step is stored in one SQLite file. 1 binary, 7.3k lines of Go, 20 Juice Shop issues verified across 9 live runs, 87–89% of tokens on tasks that finish." src="docs/assets/overview-light.svg" width="100%">
  </picture>
</p>

A single-binary agentic security-testing tool, rebuilt from [ARTEX](https://github.com/baarai/artex).
A planner proposes focused tasks (intents), a worker carries each one out with gated tools,
and a finding is kept only when recorded traffic proves it.

Lite keeps that loop and drops the platform around it: no Docker, no PostgreSQL, no Node.
You get one static binary (about 17 MB) and one SQLite file per workspace, and scope is
enforced inside the binary, not by convention.

> **Use it only on systems you own or are explicitly authorized to test.** The tool refuses
> to run without a scope and denies everything outside it. See [NOTICE.md](NOTICE.md).

**Status:** v0.1.1, beta. Tested end to end against OWASP Juice Shop in nine live runs with
Claude, GLM-5.4 and GLM-5.3-flashx, including a simulated engagement; see
[docs/REPORT.md](docs/REPORT.md). A larger study (29 runs against Juice Shop, VAmPI and a
hardened VAmPI, with every finding adjudicated by hand and an adversarial egress corpus)
is published with its data: [doi:10.5281/zenodo.25205332](https://doi.org/10.5281/zenodo.25205332).

## How it works

```
operator ── approves plan / state-changing actions (terminal or local web UI)
   │
planner ──► intents ──► worker (one at a time, token-capped)
                           │  http_request · browser_* · run_command · search/read_exchange · decode
                           ▼
                   scope gate (deny by default, pinned DNS) ──► target
                           │
                 recorder: every request/response stored as an exchange
                           │
       report_finding ── accepted only if every quote occurs verbatim in a stored response
```

- **Scope is enforced, not advised.** Every connection (HTTP tool, browser, external tools)
  dials through the gate, which checks the target and pins the approved addresses so DNS
  rebinding cannot swap them. Cloud metadata, link-local and address tricks
  (`2130706433`, `127.1`, NAT64) are refused.
- **Evidence or nothing.** Findings carry exchange ids and quotes; the quote must appear
  verbatim in the stored response, or the finding is rejected.
- **Everything is audited.** Every tool call, allowed or denied, goes into a hash-chained log
  (`artex-lite audit` verifies it).
- **Budgets are real.** Tokens are checked before every model call, per run and per task,
  and the report shows where they went.

The design decisions and their invariants are in [docs/DESIGN.md](docs/DESIGN.md).

## Install

Download the binary for your platform from the
[releases page](https://github.com/juhanimerilehto/artex-lite/releases)
and check it against `SHA256SUMS.txt`:

```powershell
# Windows (PowerShell)
(Get-FileHash .\artex-lite-windows-amd64.exe -Algorithm SHA256).Hash.ToLower()
Select-String artex-lite-windows-amd64.exe .\SHA256SUMS.txt
```

```sh
# Linux / macOS
sha256sum -c SHA256SUMS.txt --ignore-missing
```

Each release also ships an SPDX SBOM (`artex-lite.sbom.spdx.json`) and a signed build-provenance
attestation, which ties each binary to the workflow run that built it:

```sh
gh attestation verify artex-lite-windows-amd64.exe -R juhanimerilehto/artex-lite
```

### Build from source

```sh
go install github.com/juhanimerilehto/artex-lite/cmd/artex-lite@latest
```

Or from a clone:

Requires Go 1.26 (the `toolchain` line in `go.mod` fetches it automatically).

```powershell
.\build.ps1            # Windows -> dist\artex-lite.exe
```

```sh
make build             # Linux / macOS -> dist/artex-lite
```

Builds are static (`CGO_ENABLED=0`) and reproducible (`-trimpath`, no build ID).

## Quick start

A local practice target: `docker run --rm -p 3000:3000 bkimminich/juice-shop`.

```powershell
mkdir juice-lab; cd juice-lab
artex-lite init -name juice-lab -mode lab      # writes artex-lite.toml and the workspace database
# edit artex-lite.toml: scope include = ["localhost"], set [llm] provider/model/api_key_env
$env:ANTHROPIC_API_KEY = "..."                 # or the variable named in api_key_env
artex-lite doctor                              # config, database, optional tools found
artex-lite scope check localhost:3000          # allowed or denied, and why
artex-lite run                                 # prints a UI link; approve the plan; Ctrl+C pauses
artex-lite findings
artex-lite report -o report.md
```

When a page needs a login, the worker asks you to sign in yourself in the browser window
(`[handoff]`), then carries on with your session.

If something else on your machine listens on the same port over IPv4, `127.0.0.1:3000` and
`localhost:3000` can reach different services. Scope the one that serves your target.

## Configuration

`artex-lite init` writes a commented `artex-lite.toml`. Unknown keys are rejected.

| Key | Default | Meaning |
| --- | --- | --- |
| `engagement.mode` | `engagement` | `lab`: loopback and private ranges only, state-changing requests allowed. `engagement`: real authorized targets, state-changing requests asked |
| `engagement.goal` | | What the planner works toward |
| `scope.include` / `scope.exclude` | | Host names, `*.domain`, IPs, CIDR ranges. Nothing runs without an include rule; exclude always wins |
| `llm.provider` | `anthropic` | `anthropic`, `openai` (any OpenAI-compatible API) or `ollama` |
| `llm.model` | | Model name |
| `llm.base_url` | | For OpenAI-compatible providers, e.g. `https://api.z.ai/api/paas/v4` |
| `llm.api_key_env` | | Environment variable that holds the key; the key is never stored |
| `budget.task_tokens` | 300000 | Whole run; the run pauses when reached and continues on the next `run` |
| `budget.intent_tokens` | 150000 | One task; it ends as exhausted and the run moves on |
| `budget.context_tokens` | 32000 | Older tool output is cleared from the prompt past ~60% of this |
| `budget.intent_turns` | 40 | Model turns per task |
| `budget.requests_per_second` | 5 | Per target host, short bursts allowed |
| `exec.allow` | | Extra programs for `run_command`; shells, interpreters and destructive tools stay blocked |

Example for an OpenAI-compatible provider:

```toml
[llm]
provider = "openai"
model = "glm-5.4"
base_url = "https://api.z.ai/api/paas/v4"
api_key_env = "ZAI_API_KEY"
```

## Commands

| Command | What it does |
| --- | --- |
| `init` | Writes `artex-lite.toml` and creates the workspace database |
| `doctor` | Shows the config, the database and which optional tools were found |
| `scope check <host>...` | Shows whether the scope gate allows each target, and why |
| `run` | Runs the planner and worker loop (flags: `-no-browser`, `-headless`, `-no-ui`, `-ui-port`, `-allow-shell`, `-max-rounds`) |
| `findings` | Lists verified findings |
| `report -o FILE` | Writes a Markdown report built only from recorded evidence, with token use per task |
| `audit` | Prints the tool-call log and verifies its hash chain |
| `ui` | Opens a read-only UI for a past run |
| `version` | Prints the version |

### During a run

- **Approvals.** The first plan always needs your approval. In engagement mode, so does every
  state-changing request. Answer in the terminal or the local web UI; the first answer wins.
- **Browser.** Your installed Chrome or Edge, with its own profile, runs behind an in-process
  proxy that enforces scope. No MITM certificate is installed; evidence comes from CDP network
  events.
- **External tools.** nmap, httpx, nuclei, ffuf, curl and others run through `run_command`:
  argument lists only (no shell), every target argument checked, output files only inside the
  workspace, proxy variables pointing at the scope proxy. In lab mode you approve each program
  once; in engagement mode only with `-allow-shell`, approved per call.
- **Web UI.** It listens on 127.0.0.1 only, needs the token in the printed link, and shows
  pending approvals, findings with highlighted evidence, the exploration graph, exchanges, the
  audit log and token use, live. It stays open read-only after the run until you press Enter.
- **Run log.** Every run appends to `.artex-lite/run.log` in the workspace.

### Budgets and model behaviour

- **Budget.** Checked before every model call. When it runs out, the current task is paused;
  raise `task_tokens` and `run` again to continue where it stopped.
- **Large responses.** The model sees at most 6 KB of a response. It searches or reads the
  stored copy instead of downloading files again, and each worker is told what earlier workers
  already fetched.
- **Dropped connections.** A model reply cut off by a dropped connection is re-sent; if the
  provider keeps failing, the task is paused, not lost.
- **Refusals.** If the model declines a task or returns nothing, the task is marked blocked with
  the model's stop reason.

## Layout

| Path | Contents |
| --- | --- |
| `cmd/artex-lite` | CLI entry point |
| `internal/scope` | Scope gate: deny-by-default checks and the pinned dialer |
| `internal/store` | SQLite schema and migrations, exploration graph, intent claim/lease, usage |
| `internal/config` | `artex-lite.toml` loading and validation |
| `internal/recorder` | Scope-gated HTTP client; exchanges and bodies as evidence |
| `internal/browser` | Chrome/Edge over CDP: scope-enforcing proxy, evidence from network events |
| `internal/cmdpolicy` | Which commands may run: deny list, allow list, target and output-path checks |
| `internal/ratelimit` | Per-host pacing |
| `internal/guard` | Approval policy and the hash-chained audit of every tool call |
| `internal/engine` | Planner / worker loop on the Norma runtime, tools, prompts, token meter |
| `internal/evidence` | Quotes grouped per exchange, multi-quote excerpts and marking |
| `internal/report` | Markdown report from the store |
| `internal/ui` | Local web UI: server-rendered, token + Host + Origin checks, strict CSP |
| `internal/doctor` | Detection of optional tools and browsers |

## Development

```sh
go vet ./...
go test -race ./...        # includes a security suite that attacks the gate through every tool
```

See [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities as described in
[SECURITY.md](SECURITY.md).

## License

AGPL-3.0, like ARTEX. See [LICENSE](LICENSE) and [NOTICE.md](NOTICE.md).
