# AI DevSecOps Remediation Platform

A dry-run-first reference platform for turning vulnerability findings into constrained,
deterministically validated remediation proposals and draft pull-request previews.

This is a clean-room public portfolio project. It demonstrates security boundaries, AI
governance, auditability and safe developer workflows; it is not an autonomous patch bot.

## Safety invariants

- Scanner and repository content is untrusted data.
- The only model implementation is deterministic and offline.
- Every editable path must be supplied through an exact allowlist.
- Path, diff-size and secret checks are fail-closed.
- Failed validation produces no pull-request preview.
- Audit records are append-only JSONL with a SHA-256 hash chain.
- No code path merges, deploys, suppresses findings or calls GitHub.

## Supported inputs

- `fixtures/dependabot.json`: strict Dependabot-style schema version `1`.
- `fixtures/trivy.json`: strict, documented Trivy schema version `2` subset.

Unknown fields are rejected. Adding a scanner requires a versioned adapter contract and negative
tests; scanner formats are never treated as interchangeable.

## Quick start

Requires Python 3.13 or newer. Python 3.14 is the current feature release; CI covers 3.13 and
3.14.

```bash
make install
make validate
```

The example dry run writes `.artifacts/audit.jsonl` and prints a draft PR preview:

```bash
make dry-run
make audit-verify
```

No external network call is made at runtime. Dependency installation and security advisory
updates require network access.

## Architecture and governance

- [Architecture overview](docs/architecture/overview.md)
- [Trust boundaries](docs/architecture/trust-boundaries.md)
- [Data flow](docs/architecture/data-flow.md)
- [Threat model](docs/security/threat-model.md)
- [AI autonomy policy](docs/security/ai-autonomy-policy.md)
- [Contracts](docs/contracts/)
- [Failure modes](docs/security/failure-modes.md)
- [GitHub App roadmap](docs/roadmap/github-app.md)

## Development

Gitflow and Conventional Commits are required. See [CONTRIBUTING.md](CONTRIBUTING.md). Security
reports follow [SECURITY.md](SECURITY.md). Licensed under Apache-2.0.
