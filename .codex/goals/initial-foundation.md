# Initial foundation

Status: implemented on `feature/initial-platform-foundation`.

Acceptance evidence:

- strict adapters for one Dependabot-style fixture and a documented Trivy subset;
- normalized finding schema version `1.0`;
- deterministic policy, plan, proposal, validation and draft PR preview;
- append-only hash-chained audit JSONL;
- negative tests for malformed, oversized and adversarial input;
- local quality, security and example-run Make targets.

Out of scope: real model calls, GitHub App credentials, remote PR creation, merge, deploy,
automatic suppression, arbitrary command execution and container publication.
