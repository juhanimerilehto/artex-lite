# Notice

ARTEX Lite is a derivative work of **ARTEX**.

- Original author: **Autumn-27** (`github.com/Autumn-27/artex`)
- Maintained fork used as the source for this rebuild: **BaaRai** (`github.com/baarai/artex`), commit `613ae14`
- Agent runtime: **Norma** (`github.com/BaaRai/Norma`, Apache-2.0), used as a dependency
  (module path `github.com/Autumn-27/norma`, replaced by `github.com/BaaRai/Norma v0.4.13`)

ARTEX is licensed under the GNU Affero General Public License v3.0, so ARTEX Lite is
also distributed under AGPL-3.0 (see `LICENSE`). ARTEX Lite is a rewrite; where a
design is ported from ARTEX (the intent claim protocol in `internal/store/exploration.go`),
the file says so in a header comment and the original copyright is kept.

## Intended use

ARTEX Lite is for security testing of systems you own or are explicitly authorized to
test: your own lab, your organization's assets with written permission, or a bug
bounty / vulnerability disclosure program within its published rules. The tool
refuses to run without a scope, and it denies targets outside that scope. You
remain responsible for staying within your authorization and the law.
