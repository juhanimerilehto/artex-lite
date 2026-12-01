# ARTEX Lite

A single-binary rebuild of [ARTEX](https://github.com/baarai/artex), the agentic
security-testing framework: a planner proposes intents, a worker carries them out with
gated tools, and findings are kept only when recorded traffic proves them.

Lite keeps that loop and drops the platform around it: no Docker, no PostgreSQL,
no Node. You get one binary and one SQLite file per workspace, and scope is enforced
inside the binary.

> **Status: early development.** The scope gate, the store and the CLI basics work.
> The agent loop (`run`) is the next milestone. See [docs/DESIGN.md](docs/DESIGN.md).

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
# edit artex-lite.toml: add your targets under [scope] include
artex-lite scope check localhost 127.0.0.1 example.com
artex-lite doctor
```

## Commands

| Command | What it does |
| --- | --- |
| `init` | Writes `artex-lite.toml` and creates the workspace database |
| `scope check <host>...` | Shows whether the scope gate allows each target, and why |
| `doctor` | Shows the config, the database and which optional tools were found |
| `version` | Prints the version |

## Layout

| Path | Contents |
| --- | --- |
| `cmd/artex-lite` | CLI entry point |
| `internal/scope` | Scope gate: deny-by-default checks and the pinned dialer |
| `internal/store` | SQLite schema, exploration graph, intent claim/lease |
| `internal/config` | `artex-lite.toml` loading and validation |
| `internal/doctor` | Detection of optional tools and browsers |

## License

AGPL-3.0, like ARTEX. See [LICENSE](LICENSE) and [NOTICE.md](NOTICE.md).
