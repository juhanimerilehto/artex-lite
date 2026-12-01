# ARTEX Lite: design decisions

The full analysis and design live in the project doc "ARTEX Lite — Analysis and Design".
This file records the decisions the code depends on.

## Shape

- One static Go binary (`CGO_ENABLED=0`), one process, no Docker, no PostgreSQL, no Node.
- Storage: SQLite in WAL mode (`modernc.org/sqlite`, pure Go), one file per workspace.
  Large bodies go to content-addressed files next to it.
- Agent loop kept from ARTEX: planner → intents → one worker → graph write-back,
  with fenced claim / heartbeat / settle / reclaim on intents.

## Invariants

1. **No scope, no run.** An engagement cannot start without at least one include rule.
2. **Deny by default.** A target is allowed only if it matches an include rule and
   no exclude rule, and every address it resolves to passes the address checks.
3. **Check, then pin.** Network code dials the exact addresses the gate approved
   (`scope.Gate.DialContext`), so DNS rebinding cannot swap the target after the check.
4. **Never by accident:** cloud metadata, link-local, multicast and unspecified
   addresses are denied unless a CIDR include rule names them explicitly.
   A hostname that resolves to a loopback or private address is denied unless a
   CIDR include rule covers that address.
5. **Lab mode** (`mode = "lab"`): include rules may only name loopback or private
   ranges or hostnames, and every resolved address must be loopback or private.
   In lab mode the shell tool is available (approval per new command prefix);
   in engagement mode it stays off unless `--allow-shell` is given, with per-call approval.
6. **Full browser** for authenticated testing: the user's installed Chrome/Edge over CDP,
   a dedicated profile, all traffic through an in-process forward proxy that dials via
   the scope gate (`--proxy-server`, `--proxy-bypass-list=<-loopback>`, QUIC off). Exchanges
   are captured from CDP network events, so no MITM certificate authority is needed.
7. **Approval policy** (`internal/guard`): graph writes and GET/HEAD/OPTIONS are allowed;
   other methods are allowed in lab mode and asked in engagement mode ([y]es, [a]lways for
   tool+method+host, [N]o). The first plan always needs the operator's approval.
8. **Findings are verified or rejected.** `report_finding` is accepted only when every
   quote occurs verbatim in its exchange's stored response; there are no unverified candidates.

## Implementation order

1. Skeleton and supply-chain baseline: done.
2. SQLite store and scope gate: done.
3. Headless engine and CLI `run` with Norma and the HTTP tool through the recorder: done.
   The CDP browser tool is the remaining part of this step.
4. Guard hardening: approval policy, budgets on by default, hash-chained audit.
5. Optional tool manifests (nmap, httpx, nuclei, ffuf) and the minimal web UI.
