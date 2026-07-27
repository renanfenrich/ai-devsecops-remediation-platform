# GitHub App integration roadmap

This roadmap is not implemented and does not authorize remote writes.

1. Read-only discovery: installation-scoped access to metadata and explicitly selected findings.
2. Isolated checkout: ephemeral workspace, commit SHA pinning, no production credentials.
3. Patch validation: apply only exact allowlisted changes, run language-specific approved checks.
4. Draft PR creation: short-lived token with contents and pull-request scope only; base/head and
   repository identity revalidated immediately before creation.
5. Audit correlation: GitHub request IDs, commit SHA and PR URL stored without sensitive content.
6. Human gate: reviews and branch protection remain authoritative; no merge endpoint is exposed.

Required controls include webhook signature verification, replay prevention, installation allowlist,
least-privilege manifest review, outbound network policy, rate limits, idempotency, kill switch and
credential rotation. Permission changes require a separate ADR and human approval.
