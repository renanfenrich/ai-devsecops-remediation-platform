from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class SecurityLimits:
    max_input_bytes: int = 5 * 1024 * 1024
    max_findings: int = 100
    max_files_changed: int = 3
    max_diff_lines: int = 200
    max_diff_bytes: int = 20 * 1024
    command_timeout_seconds: int = 120
    max_audit_line_bytes: int = 256 * 1024


DEFAULT_LIMITS = SecurityLimits()
