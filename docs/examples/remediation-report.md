# Example remediation report

This synthetic example corresponds to `fixtures/dependabot.json`.

## Disposition

`proposal_ready` — a local draft PR preview may be shown to a human. Nothing was written to a
repository or GitHub.

## Evidence and decision

- Finding: `GHSA-demo-0001` / `CVE-2099-0001` (illustrative identifiers)
- Component: `example-lib` `1.2.0`
- Scanner-reported fix: `1.2.1`
- Severity: high
- Policy: approved for proposal generation
- Assumption: `requirements.txt` contains the exact pinned line

## Proposed change

`requirements.txt`: replace `example-lib==1.2.0` with `example-lib==1.2.1`.

## Validation

The exact path is allowlisted; file, line and byte limits pass; supported secret patterns are
absent. The first slice does not apply the patch or run repository tests, so manifest syntax and
application compatibility remain unresolved human-review risks.
