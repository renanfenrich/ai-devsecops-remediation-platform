from __future__ import annotations

import re
from pathlib import PurePosixPath

from remediation_platform.models import (
    RemediationProposal,
    RenderedPatch,
    ValidationResult,
    ValidationStatus,
)
from remediation_platform.settings import SecurityLimits
from remediation_platform.validators.commands import (
    APPROVED_COMMANDS,
    CommandResult,
    run_approved_command,
)

SECRET_PATTERNS = (
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    re.compile(r"(?i)(?:api[_-]?key|token|password)\s*[:=]\s*[\"']?[A-Za-z0-9_./+=-]{16,}"),
    re.compile(r"\bgh[opsu]_[A-Za-z0-9]{30,}\b"),
)


def _result(name: str, passed: bool, detail: str) -> ValidationResult:
    return ValidationResult(
        validator=name,
        status=ValidationStatus.PASSED if passed else ValidationStatus.FAILED,
        detail=detail,
    )


def validate_proposal(
    proposal: RemediationProposal,
    patches: list[RenderedPatch],
    editable_files: frozenset[str],
    limits: SecurityLimits,
) -> list[ValidationResult]:
    paths = [change.path for change in proposal.changes]
    valid_paths = all(
        not PurePosixPath(path).is_absolute()
        and ".." not in PurePosixPath(path).parts
        and "\\" not in path
        and path in editable_files
        for path in paths
    )
    path_detail = (
        "All proposed paths are relative and explicitly allowlisted."
        if valid_paths
        else "A proposed path is unsafe or absent from the editable-file allowlist."
    )
    file_count_ok = len(set(paths)) <= limits.max_files_changed
    diff_lines = sum(patch.changed_lines for patch in patches)
    diff_bytes = sum(len(patch.diff.encode()) for patch in patches)
    diff_ok = (
        file_count_ok
        and diff_lines <= limits.max_diff_lines
        and diff_bytes <= limits.max_diff_bytes
    )
    secret_free = not any(
        pattern.search(change.replacement)
        for change in proposal.changes
        for pattern in SECRET_PATTERNS
    )
    return [
        _result("path-policy", valid_paths, path_detail),
        _result(
            "diff-limits",
            diff_ok,
            (
                f"files={len(set(paths))}/{limits.max_files_changed}, "
                f"lines={diff_lines}/{limits.max_diff_lines}, "
                f"bytes={diff_bytes}/{limits.max_diff_bytes}"
            ),
        ),
        _result(
            "secret-detection",
            secret_free,
            "No supported secret patterns found."
            if secret_free
            else "A supported secret pattern was detected.",
        ),
    ]


def all_passed(results: list[ValidationResult]) -> bool:
    return all(result.status is ValidationStatus.PASSED for result in results)


__all__ = [
    "APPROVED_COMMANDS",
    "CommandResult",
    "all_passed",
    "run_approved_command",
    "validate_proposal",
]
