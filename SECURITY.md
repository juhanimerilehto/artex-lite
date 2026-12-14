# Security policy

ARTEX Lite drives network traffic and local programs on behalf of a language model, so its
own security boundaries matter as much as what it finds. This file says what those
boundaries are and how to report a way around them.

## Reporting a vulnerability

Report privately to the maintainer: through GitHub's **Security → Report a vulnerability**
form where private vulnerability reporting is enabled, otherwise by direct message to the
repository owner. Do not open a public issue. Include the
version (`artex-lite version`), the config (with keys removed), and the smallest run log or
test that shows the problem. You should get a first answer within a week.

## Supported versions

Only the latest release gets fixes while the project is below 1.0.

## What counts as a vulnerability

Anything that breaks an invariant in [docs/DESIGN.md](docs/DESIGN.md), in particular:

- reaching a target outside the configured scope, by any tool (HTTP, browser, `run_command`),
  including through redirects, DNS rebinding, address encodings or proxy bypasses;
- lab mode reaching a public address;
- `run_command` executing a denied program, a shell, or writing outside the workspace;
- a state-changing action in engagement mode without the operator's approval;
- a finding accepted without its quotes occurring in the stored response, or on evidence
  that is not a network response from the target (command output, page-created content);
- tampering with the audit log going undetected by `artex-lite audit`;
- the local UI being reachable or controllable by anything other than the operator's
  browser holding the run token (other hosts, other origins, DNS rebinding, CSRF);
- target content executing as script in the UI or reports;
- API keys being written to the workspace, logs or reports.

Each confirmed issue gets a regression test in the security suite
(`internal/engine/security_test.go` and the package tests).

## Out of scope

- What the model chooses to test inside the authorized scope. Scope, approvals and budgets
  are the controls; choose the mode and scope to match your authorization.
- Findings about the targets you test; report those to their owners.
- External tools' own behaviour (nmap, nuclei, ...) beyond the argument and proxy checks
  described in DESIGN.md: a tool that ignores proxy variables and discovers new targets on
  its own is limited only by the argument and flag checks.
