# Contributing

## Setup

Go 1.26 (the `toolchain` line in `go.mod` fetches it). No C compiler, Docker or Node is
needed. Chrome or Edge is used by the browser tests when installed; they skip otherwise.

```sh
go vet ./...
gofmt -l .                 # must print nothing
go test -race ./...
```

On Windows, `.\build.ps1` builds `dist\artex-lite.exe`; elsewhere `make build`.

### Live smoke test

`TestLiveJuiceShop` drives the real engine (scope gate, recorder, browser, command
runner, store, report) against a running OWASP Juice Shop with a scripted model. It is
skipped unless `ARTEX_LIVE_URL` is set:

```sh
docker run --rm -p 3000:3000 bkimminich/juice-shop
ARTEX_LIVE_URL=http://127.0.0.1:3000 go test -run TestLiveJuiceShop -v ./internal/engine
```

It checks that three real issues are verified, an invented finding is refused, an
out-of-scope request, an absolute output path and a shell are refused, the browser
records exchanges, the audit chain holds and the report renders.

## Rules for changes

- **Invariants first.** If a change touches scope, commands, approvals, findings, the audit
  log or the UI, read [docs/DESIGN.md](docs/DESIGN.md) and keep every invariant. A change
  that adds a way to reach the network or run a program needs a test in the security suite
  that tries to escape it.
- **Deny by default.** New tools start in the strictest approval class; loosening needs a
  reason in the PR.
- **Evidence-backed behaviour.** Engine changes that affect cost or model behaviour should
  say what they are expected to change in a run (tokens, calls, findings) and, where
  possible, show the token-use table from a real run before and after.
- **Schema changes** add a numbered step to `store.migrations` and update `schema.sql`;
  older workspaces must keep opening.
- **Dependencies** stay few: pure Go, no CGO. Pin GitHub Actions by commit SHA.
- **Commits**: one topic per commit, imperative subject line; the PR says what and why.

## Releases

Update `CHANGELOG.md`, then tag `vX.Y.Z` on `main`. The release workflow builds the
binaries, an SPDX SBOM and `SHA256SUMS.txt` (plus a provenance attestation on public
repositories) and opens a draft release with the changelog section as its notes.
