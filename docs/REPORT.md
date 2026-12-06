# ARTEX Lite v0.1.0 — Technical report card

3 December 2026, updated 6 December 2026 with the sandbox runs. A shareable version with diagrams lives in the project doc
"ARTEX Lite v0.1.0 — Technical Report Card".

## Summary

**Verdict: ready for lab use and supervised engagements.** ARTEX Lite v0.1.0 meets nine of the
ten Phase-1 targets, adds scope enforcement that ARTEX itself lacked, and turns a 1M-token
budget into 5–11 verified findings against OWASP Juice Shop, up from 1 before the
evaluation-driven fixes. The latest run verified 11, finished on its own with 18% of the
budget left, and no task was cut off.

- **Footprint:** one 16.7 MB static binary and one SQLite file, replacing 3 containers,
  PostgreSQL and a Node UI. That is 7,254 lines of Go against ARTEX's ≈120k.
- **Safety:** every connection passes a deny-by-default scope gate with pinned DNS. A security
  suite attacks that gate through every tool, 67 test functions run on Linux and Windows in CI,
  and an opt-in smoke test drives the real engine against a live Juice Shop.
- **Results:** across the GLM runs since the first fixes, 53 findings were accepted, each
  backed by verbatim quotes from recorded traffic. On review all 53 are real Juice Shop
  weaknesses or exposures, though their severity ratings vary between runs.
- **Engagement mode:** a simulated engagement contacted only the scoped host and asked the
  operator before each of its two state-changing requests, as designed.
- **Main gaps:** the third-party package count misses its target (99 against <80). The
  evaluation is one target, GLM models only and one run per build. Budgets count cached input
  at full price.

## Scorecard

| Area | ARTEX (measured, commit 613ae14) | Phase-1 target | Lite v0.1.0 | Result |
| --- | --- | --- | --- | --- |
| Runtime | 3 containers + 2 build-only images | 1 process | 1 process | Met |
| External services | PostgreSQL, Docker daemon | None | None | Met |
| Go code, non-test | ≈120k lines (+≈109k test) | ≤30k lines | 7,254 lines (+3,116 test) | Met |
| Web UI | Next.js + React, ≈65k lines TS, Node toolchain | ≤3k lines, no Node | 785 lines Go + 299 lines templates and assets, no Node | Met |
| Database | PostgreSQL, ≈66 tables | ≈12 tables, SQLite | 12 tables, SQLite, versioned migrations | Met |
| HTTP routes | 297 | ≈25 | 8 (local UI only) | Met |
| Configuration | 108 ARTEX_* environment variables | ≤10 variables + one TOML file | One TOML file; one variable (the API key, named in the file) | Met |
| Binary | 45.8 MB, 351 third-party packages | ≤20 MB, <80 packages | 16.7 MB (Windows), 99 packages, 63 of them chromedp's CDP bindings | **Partly** |
| Scope enforcement | RoE mechanism removed; egress control only in the Docker sandbox | Enforced inside the binary | Gate on every dial, pinned DNS, lab mode, security suite | Met |
| Bundled tools | nmap, nuclei, httpx, sqlmap and others, plus 3 Chromium builds | None bundled | Detected on PATH, run under command policy | Met |

Counts use `go list -deps` (stdlib and the module itself excluded) and `wc -l`. A cold build
takes 36 s with a warm module cache; ARTEX's 1 min 27 s was measured differently, so the two
are not compared here.

## What was built

ARTEX's planner → intent → worker loop runs as one process. Every tool call goes through the
guard, and every connection through the scope gate.

```
                       Operator (approves the plan and risky actions)
                                         │
Planner ──intents──► Worker ──tool calls──► Guard ──► Tools ──► Scope gate ──approved dial──► Target
                       │                     │          │        (deny by default,
                 facts, findings           audit    exchanges     pinned DNS)
                       ▼                     ▼          ▼
Report, UI ◄──── SQLite workspace: exchanges and bodies, graph, findings, audit, token use
```

- **Loop:** the planner reads the stored state and queues up to three intents a round. One
  worker takes each intent under a lease and a token cap, and writes facts, assets and findings
  back to the graph.
- **Tools:** recorded HTTP, a full browser over CDP, policy-checked external commands, and local
  tools (`search_exchange`, `read_exchange`, `decode`). The local tools read stored responses,
  so large files are searched instead of fetched again.
- **Runtime:** Norma provides the agent sessions, with compaction keeping each call's context
  under 32k tokens. A meter checks budgets before every model call, records usage per call, and
  re-sends replies cut off by dropped connections.

## Security model

Scope is enforced where every connection passes, not left to the model. Eighteen invariants in
[DESIGN.md](DESIGN.md) pin down the rest, and each boundary below has tests that try to cross it.

| Boundary | How it is enforced | Tested by |
| --- | --- | --- |
| Network scope | Deny by default: a target must match an include rule and no exclude rule, and every address it resolves to must pass. The dialer connects only to the approved addresses, so DNS rebinding cannot swap them | Scope tests; security suite through HTTP, browser and commands |
| Address tricks | Numeric hosts (`2130706433`, `127.1`), IPv4 embedded in IPv6 (NAT64, 6to4), zones, metadata and link-local addresses are refused | Scope tests |
| Lab mode | Only loopback, private and CGNAT ranges, checked on every resolved address | Scope tests |
| Browser | The user's Chrome or Edge runs behind an in-process proxy that dials through the gate. Evidence comes from CDP network events, so no MITM certificate is installed | Browser end-to-end test |
| External commands | Argument lists only, no shell. A built-in deny list (shells, interpreters, destructive and system tools, brute forcers) cannot be overridden. Every target argument is checked; output files must stay inside the workspace; the scope proxy is forced through the environment | Command-policy tests; security suite |
| Secrets | The API key is read from an environment variable named in the config, never written to the workspace. Child processes get an allow-listed environment without it | Command tests (secrets in the environment never reach a child process) |
| Approvals | The first plan always needs the operator. In engagement mode, every state-changing request does too | Engine tests |
| Findings | Accepted only when every quote occurs verbatim in the stored response | Engine tests |
| Audit | Every tool call, allowed or denied, is hash-chained; `artex-lite audit` verifies the chain | Store tests |
| Local UI | Loopback only, per-run token, Host and Origin checks, CSRF field, strict CSP, all target content escaped | UI tests, including XSS payloads |

**Residual risk:** an external tool that ignores proxy variables and discovers new targets by
itself is limited only by the argument check. [SECURITY.md](../SECURITY.md) lists this as out of
scope and says how to report a bypass of anything above.

## Evaluation

Nine live runs against OWASP Juice Shop drove six rounds of fixes. Verified findings rose from 1
to 5–11 per million tokens, and each run's main waste became the next fix.

**Setup.**

- **Target:** OWASP Juice Shop in Docker Desktop on a Windows workstation, lab mode, scope
  `localhost` and `127.0.0.1`.
- **Model:** GLM-5.4 through z.ai's OpenAI-compatible API with a 1M-token budget per run, plus
  one earlier run with Claude Sonnet 5.5 and a 300k budget.
- **Sandbox runs (A, B):** Juice Shop v20.5.0 from its prebuilt Linux release, restarted clean
  before each run, in the build sandbox. The operator approved the plan and each program
  automatically (lab mode, loopback only).
- **Sandbox C:** engagement mode, scoped to the sandbox's own address (`192.0.2.2`) only, so
  loopback and the internet were out of scope. Default command policy (no `-allow-shell`);
  the operator approved each request it was asked about.
- **Procedure:** each run used a fresh workspace and that day's build.

| Run | Build tested | Tokens | Verified findings | What it showed (fix that followed) |
| --- | --- | --- | --- | --- |
| Claude | Steps 1–5 | 341k of 300k | 7 | Budget overshoot, duplicate findings, refusals recorded as done (#5) |
| GLM 1 | #5 | 1.03M | 1 | One worker spent most of the budget reading a 1.2 MB bundle; `curl -o` wrote outside the workspace (#6) |
| GLM 2 | #6 | 1.01M | 7 | 11 tasks; three hit the 150k cap with nothing to show, about 450k (#7) |
| GLM 3 | #7 | 1.00M | 6 | 13 tasks; input was 90% of spend, but usage was stored per session only (#8) |
| GLM 4 | #8 | 1.01M | 7 | 17 tasks; three were lost to dropped provider connections, 94.5k (#9) |
| GLM 5 | #9, 100k task cap | 1.03M | 5 | 23 tasks; another service on `127.0.0.1:3000` misled seven of them (106k), and earlier fetches were repeated (#10) |
| Sandbox A | #11–#13, GLM-5.4, 100k task cap | 1.01M | 8 | 12 tasks; four hit the cap after about 9 calls (46%); a dropped connection was retried and recovered live (#15) |
| Sandbox B | #15, GLM-5.3-flashx, 150k task cap | 0.82M, ended by the planner | 11 | 18 tasks, all finished in 3–7 calls; 75% of input cached |
| Sandbox C | #15, engagement mode, GLM-5.3-flashx | 1.00M | 9 | 17 tasks, none capped; the operator was asked 3 times (the plan and two login POSTs); 38 requests, all to the scoped host |

**Coverage.** Twenty distinct Juice Shop weaknesses and exposures were verified across GLM
runs 2–5 and the three sandbox runs. Each run verified 5–11 of them, so a single run is a sample,
not a full assessment.

| Weakness | Runs that verified it |
| --- | --- |
| SQL injection auth bypass on `/rest/user/login` | 2, 3, 4, 5, A, B, C |
| SQL injection in `/rest/products/search` (in C, a UNION read of the Users table) | 2, 3, 4, 5, B, C |
| `/ftp` directory listing | 2, 4, 5, A, B, C |
| Verbose errors and stack traces | 2, 3, A, B, C |
| Null-byte bypass of the `/ftp` extension allowlist (a KeePass database in run 4) | 4, 5, A, C |
| Application configuration readable without authentication | 4, B, C |
| Other users' baskets readable through `/rest/basket/{id}` | A, B |
| Swagger UI and B2B API spec exposed | 3, 5 |
| JWT with `alg:none` accepted | 2, A |
| No Content-Security-Policy or HSTS | 4, A |
| Open redirect through the `/redirect` allowlist | A |
| `/ftp/quarantine` serves `.url` files despite the filter | 2 |
| Full user list through the SQL-injection admin token | 3 |
| B2B order created with the SQL-injection admin token | 3 |
| Feedback with a wallet seed phrase readable without authentication | B |
| Account existence and security question revealed per email | B, C |
| `/support/logs` listing and log files readable without authentication | C |
| Order tracking data readable without authentication | C |
| Application version readable without authentication | B, C (low) |
| Continue-code token and security-question catalog public | B (info) |

The quote check means no finding is invented. Severity is still the model's call: the login
bypass was rated critical in two runs and high in two.

## Where the tokens go

Most of the cost is context sent again on every model call, so the fixes went after calls that
produce nothing. With the flow fixes in #15, 87–89% of tokens went to tasks that finished, up
from 38–59% before.

| Share of tokens | GLM run 3 | GLM run 4 | GLM run 5 | Sandbox A | Sandbox B | Sandbox C |
| --- | --: | --: | --: | --: | --: | --: |
| Finished tasks | 38% | 59% | 54% | 49% | 89% | 87% |
| Planner | 11% | 8% | 11% | 5% | 11% | 7% |
| Capped dead ends | 49% | 16% | 12% | 46% | 0% | 0% |
| Dropped connections | | 9% | | | | |
| Wrong target | | | 10% | | | |
| Cut off at budget end | 2% | 8% | 12% | | | 6% |
| Total tokens | 1,002,068 | 1,006,288 | 1,030,053 | 1,006,432 | 816,290 | 1,003,591 |

- **Per call:** 7.7–8.4k tokens on average in runs 4–5, of which 6.8–7.4k is input. About 3k of
  each call is fixed overhead: the tool definitions (7.0 KB) and the worker prompt (3.4 KB).
- **Cache:** 38–39% of input was served from the provider's cache.
- **Typical task:** a finished task's median cost was 36k tokens in run 4 and 20k in run 5. The
  smallest finished in 3 calls and about 11k tokens.
- **What #15 changed:** a worker near its task budget is told to record what it has and finish,
  large scripts and source maps are stored without a preview, and the planner sizes tasks to
  about 8–12 calls. In sandbox B the median task took 4 calls and 32k tokens, and the largest
  142k, inside the 150k default. The model changed in the same run, so the gain is not credited
  to the fixes alone.
- **What each earlier fix bought:**
    - #9's retry would have saved run 4's 94.5k lost to dropped connections; in sandbox A it
      recovered a dropped connection live.
    - #10's already-fetched list targets the repeated fetches seen in run 5.
    - Run 5's wrong-target waste came from the test machine, not the tool. Roadmap item 3 would
      catch it.

## Limitations

The evaluation shows trends, not statistics. The tool's known weak spots are in what it does not
verify, not in what it reports.

- **Small sample.** One target, GLM models only, one run per build. Runs of similar builds differ
  by up to three findings, and sandbox B changed the model and the flow at once.
- **Negative results are unverified.** Only findings need evidence. Run 5's wrong-host tasks
  reported "no /ftp listing" and "no robots.txt" with confidence, and both were false for
  Juice Shop.
- **Severity is the model's judgement**, and it varies between runs.
- **Budgets overstate cost.** They count all input at full price, though 38–39% of input was
  cache hits that providers bill lower.
- **One worker at a time.** The claim protocol supports parallel workers; the engine does not
  use it yet.
- **Dependencies.** 99 third-party packages against a target of <80, almost all from the CDP
  bindings.
- **Release provenance.** GitHub build-provenance attestations need a public repository or an
  Enterprise plan. Private releases ship an SBOM and checksums only.
- **Not yet on a real network.** Engagement mode ran once in the sandbox (run C), where scope,
  approvals and the audit trail behaved as designed. A trial on an authorized target over a real
  network (latency, WAF, rate limits) is still to do.

## Roadmap

1. **Cost-weighted budgets:** count cached input at the provider's price, so budgets track spend.
2. **Smaller fixed overhead:** tool definitions (7.0 KB) and the worker prompt (3.4 KB) cost
   about 3k tokens on every call; tighter wording saves roughly 8% of input.
3. **Target check at run start:** fetch the same path through each scoped address and warn when
   they answer differently, as `127.0.0.1` and `localhost` did in run 5.
4. **Evidence-backed negatives:** let workers record "not present" with the exchange that shows
   it, and mark unbacked negatives in the report.
5. **Severity rubric** in the worker prompt, for consistent ratings.
6. **Repeatable benchmark:** three scripted Juice Shop runs per build, scored against the known
   challenge list.
7. **Parallel workers** on the existing claim protocol.
8. **Engagement-mode field trial** on an authorized target.

## Reproducing the evaluation

```powershell
docker run --rm -p 3000:3000 bkimminich/juice-shop
mkdir juice-lab; cd juice-lab
artex-lite init -name juice-lab -mode lab
# artex-lite.toml: [scope] include = ["localhost"]; [llm] provider, model, base_url, api_key_env;
#                  [budget] task_tokens = 1000000, intent_tokens = 100000
artex-lite run
artex-lite report -o report.md     # its Token use table gives the breakdown used here
```

Sources: this repository at v0.1.0 ([DESIGN.md](DESIGN.md), [CHANGELOG.md](../CHANGELOG.md)),
the Phase-1 analysis "ARTEX Lite — Analysis and Design", and the run reports and logs from
3 and 6 December 2026.
