# Failure-mode analysis

| Failure | Safe disposition | Operator action |
| --- | --- | --- |
| Malformed or unknown scanner data | `ingest_rejected` | Confirm adapter version; do not loosen globally |
| Oversized input or finding count | `ingest_rejected` | Reduce report at source or review limit explicitly |
| No policy-approved finding | `policy_rejected` | Human triage; no automatic suppression |
| Unsafe or non-allowlisted path | `validation_failed` | Correct explicit scope; investigate injection |
| Diff/file limit exceeded | `validation_failed` | Split into smaller reviewed proposals |
| Secret pattern detected | `validation_failed` | Remove and rotate any real credential |
| Approved command times out | Failed validation | Inspect isolated environment; do not raise globally by default |
| Audit append fails | Run fails closed | Restore safe local storage; never emit unaudited preview |
| Provider unavailable or invalid | Run fails closed | Retry or use deterministic provider |
| GitHub unavailable | No impact in first slice | Preview remains local; future integration must retry safely |

No failure path should create a remote PR, merge, deploy or silently drop a finding.
