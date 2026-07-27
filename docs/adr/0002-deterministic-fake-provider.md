# ADR 0002: Deterministic fake model provider

Status: accepted.

## Decision

The initial provider deterministically maps an approved dependency plan to a structured
line-replacement proposal. It makes no network call and needs no API key. A small `ModelProvider`
protocol defines the future integration seam explicitly required by the product goal.

## Consequences

Tests are reproducible, the project is usable without paid access and model output cannot
silently drift. The fake provider is not dependency-file intelligence: it does not resolve
versions, modify files or assert correctness. A future real provider remains untrusted and must
pass the identical deterministic gates.
