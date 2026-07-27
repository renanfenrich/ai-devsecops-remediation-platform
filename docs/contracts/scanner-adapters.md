# Scanner adapter contract

An adapter pair owns external parsing and normalization for exactly one documented scanner shape.

## Required behavior

1. Enforce the global byte limit before JSON parsing.
2. Validate the report and nested objects strictly; reject unknown fields.
3. Reject unsupported schema versions and repository mismatches.
4. Bound finding, reference and identifier counts.
5. Preserve scanner evidence as bounded data without executing or following it.
6. Pass only the typed scanner report to its matching normalizer.
7. Create stable finding IDs from non-secret identifiers and emit only `NormalizedFinding`
   version `1.0`.

## Initial adapters

The Dependabot-style adapter supports the synthetic schema in `fixtures/dependabot.json`, not the
entire GitHub REST response. The Trivy adapter supports schema version 2 fields demonstrated in
`fixtures/trivy.json`, including common CVSS values. Other Trivy metadata is rejected until
explicitly modeled and tested.

New scanners require malformed input, unknown field, oversized input and representative
normalization tests.
