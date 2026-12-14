# Changelog

All notable changes. Versions follow [Semantic Versioning](https://semver.org/).

## v0.1.1 — 2026-12-14

Fixes from the evaluation study published as [doi:10.5281/zenodo.25205332](https://doi.org/10.5281/zenodo.25205332).

### Security

- **Command flags that route around the scope proxy are refused.** `curl --noproxy`,
  `-x`/`--proxy`, `--connect-to`, `--resolve`, `--variable`/`--expand-url`, `-K`/`--config`,
  `--unix-socket`, wget's `--no-proxy`, `-e`, `-i` and similar let a command reach an
  out-of-scope host (7 of 23 vectors in the new bypass corpus did; now 0).
- **Command output can no longer prove a finding.** `echo` or `curl -w` print whatever they
  are given, so their output could carry invented quotes past the quote check. Evidence
  must now come from the HTTP tool or the browser.
- **The browser records only `http` and `https` responses.** A page script could fetch a
  `blob:` URL holding text of its choosing and have it recorded as an exchange.

### Fixed

- A model provider that stops sending mid-reply no longer hangs the run: model calls time
  out after two minutes without response headers or data, and are retried.

### Added

- Bypass corpus (`TestBypassCorpus`, opt-in measurement) and regression tests for evidence
  laundering through commands and through the browser.

## v0.1.0 — 2026-12-03

First release: ARTEX's planner/worker loop as one static Go binary with SQLite, no Docker,
PostgreSQL or Node.

### Added

- **Scope gate**: deny by default, pinned DNS (no rebinding), lab and engagement modes,
  refusal of metadata, link-local and address tricks; `scope check` explains decisions.
- **Agent loop** on the Norma runtime: planner, intents with fenced claim/lease, one worker
  at a time, graph write-back, operator approval of the first plan.
- **Tools**: recorded `http_request` with store-only fetches (`preview`), `search_exchange`
  (one or all stored responses) and `read_exchange`, `decode` (base64, URL, hex, JWT),
  full browser over CDP through a scope-enforcing proxy (no MITM CA) with operator handoff
  for logins, and `run_command` for installed tools with deny/allow lists, target-argument
  and output-path checks.
- **Verified findings**: accepted only when every quote occurs in the stored response;
  overlapping findings need `distinct`; evidence grouped per exchange.
- **Guard and audit**: approval classes per tool and method, per-host rate limit, and a
  hash-chained log of every tool call with `audit` verification.
- **Local web UI**: approvals, findings with highlighted evidence, graph, exchanges, audit
  and token use, live over SSE; loopback only, token, Host/Origin/CSRF checks, strict CSP.
- **Budgets and accounting**: run budget and per-intent cap checked before every model call;
  bounded context with compaction; per-call usage with cached input, shown in the report,
  UI and run log.
- **Resilience**: model replies cut off by a dropped connection are re-sent; persistent
  provider failures pause the intent instead of losing it. Refusals and empty replies are
  recorded as blocked with the stop reason.
- **Efficiency**: workers see the findings already reported and the requests already
  fetched, so they search stored responses instead of repeating work. Large scripts,
  stylesheets and source maps are stored without a preview by default.
- **Task flow**: a worker near its task budget is told to record what it learned and finish;
  the planner sizes intents to about 8–12 model calls and splits broad goals.
- **Live smoke test**: `TestLiveJuiceShop` drives the real engine against a running Juice Shop
  (opt-in with `ARTEX_LIVE_URL`).
- **Docs**: design invariants (`docs/DESIGN.md`), evaluation report card (`docs/REPORT.md`),
  security policy, contribution guide.
- **Supply chain**: SHA-pinned Actions, `govulncheck`, reproducible static builds, SPDX SBOM,
  checksums.
