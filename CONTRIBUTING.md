# Contributing

## Branch workflow

This project uses Gitflow:

- `main`: reviewed release history;
- `develop`: integration base;
- `feature/*`, `fix/*`, `chore/*`, `docs/*`, `test/*`: normal work;
- `release/*`: release stabilization;
- `hotfix/*`: urgent fixes based on `main`.

Fetch and fast-forward `develop`, create a dedicated branch, keep the diff focused, run
`make validate`, use Conventional Commits and open a pull request into `develop`. Do not push
directly to protected branches.

## Pull requests

Explain assumptions, evidence, security impact, validation and unresolved risks. A completed,
locally validated slice should be ready for review. Do not include secrets, real customer
findings or proprietary repository content in issues, fixtures, commits or PRs.

Changes to trust boundaries, audit schema, command allowlists, action permissions or autonomy
require explicit security review.
