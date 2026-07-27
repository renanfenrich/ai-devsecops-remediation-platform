from __future__ import annotations

import re
import subprocess  # nosec B404
from dataclasses import dataclass
from pathlib import Path

from remediation_platform.settings import SecurityLimits

APPROVED_COMMANDS = frozenset(
    {
        ("python", "-m", "compileall", "-q", "."),
        ("python", "-m", "pytest", "-q"),
    }
)
REDACTION = re.compile(r"(?i)\b(api[_-]?key|authorization|password|token)\b\s*[:=]\s*\S+")


@dataclass(frozen=True, slots=True)
class CommandResult:
    argv: tuple[str, ...]
    return_code: int
    output: str


def _sanitize(value: str) -> str:
    return REDACTION.sub(r"\1=[REDACTED]", value)[:4_000]


def run_approved_command(
    argv: tuple[str, ...], repository: Path, limits: SecurityLimits
) -> CommandResult:
    if argv not in APPROVED_COMMANDS:
        raise ValueError("command_not_allowlisted")
    working_directory = repository.resolve(strict=True)
    if not working_directory.is_dir():
        raise ValueError("repository_not_directory")
    completed = subprocess.run(  # noqa: S603  # nosec B603
        argv,
        cwd=working_directory,
        env={"PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C.UTF-8"},
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=limits.command_timeout_seconds,
        check=False,
        shell=False,
    )
    return CommandResult(
        argv=argv,
        return_code=completed.returncode,
        output=_sanitize(completed.stdout + completed.stderr),
    )
