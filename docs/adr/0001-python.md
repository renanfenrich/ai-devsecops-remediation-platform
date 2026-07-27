# ADR 0001: Python

Status: accepted.

## Decision

Use typed Python with `requires-python >=3.13`; test Python 3.13 and 3.14. Python 3.14 is the
current stable feature series, while 3.13 remains supported and broadly available.

Python provides mature scanner parsing, security tooling and GitHub integration libraries.
Pydantic supplies strict runtime boundary validation and JSON Schema generation; the standard
library supplies CLI, hashing, diffs, subprocess control and append-only files.

## Consequences

Runtime dependencies stay at one (`pydantic`). Type checks and strict tests are mandatory.
Adapters must not rely on Python's permissive JSON or dictionary behavior to accept unknown data.
