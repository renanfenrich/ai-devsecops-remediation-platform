# Architecture overview

The platform is a local, typed pipeline. It accepts scanner JSON, produces a proposal and audit
record, and deliberately stops before any remote GitHub operation.

| Module | Responsibility | Trust posture |
| --- | --- | --- |
| `collectors` | Parse one supported scanner contract | Strict boundary; unknown fields fail |
| `normalizers` | Map typed scanner reports to schema v1 | Typed internal contract |
| `policy` | Decide approved, manual review or rejected | Deterministic |
| `planner` | Convert approved findings to constrained plans | No repository instructions |
| `planner.providers` | Produce structured model proposals | Output remains untrusted |
| `patcher` | Render preview-only unified diffs | No filesystem writes |
| `validators` | Enforce path, size, secret and command controls | Fail-closed |
| `github` | Render a draft PR payload | No API client or merge surface |
| `audit` | Append hash-chained JSONL | Metadata only; no full content |
| `cli` | Expose ingest, dry-run and audit verification | Dry-run only |

The normalized model is the center of the design: scanner-specific names stop at collectors,
while policy and downstream code consume a single versioned contract. A future real provider
must implement `ModelProvider`; it does not gain filesystem, GitHub, credential or command
authority by doing so.

Deployment, real GitHub authentication, finding suppression and automatic merge are
architecturally absent.
