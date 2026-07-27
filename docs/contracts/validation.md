# Validation contract

A pull-request preview exists only when every deterministic validator passes.

| Validator | Pass condition |
| --- | --- |
| Path policy | Relative POSIX path, no `..` or backslash, exact editable-file match |
| Diff limits | At most 3 unique files, 200 changed lines and 20 KiB |
| Secret detection | No supported key, token, password or private-key pattern |

The command runner is separate from proposal validation. It accepts only exact argv tuples,
uses `shell=False`, has no stdin, receives a minimal environment, sanitizes bounded output and
times out after 120 seconds. It never interprets repository-provided commands.

Static validation is sufficient for this preview-only first slice because the fake provider does
not edit a checkout. A future isolated patch application must add content-aware language tests
before a preview can pass; it must not weaken the current controls.
