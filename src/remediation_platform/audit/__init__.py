from __future__ import annotations

import fcntl
import hashlib
import json
import os
from datetime import datetime
from pathlib import Path
from typing import Any, Literal

from pydantic import Field

from remediation_platform.models import (
    Disposition,
    Identifier,
    PolicyDecision,
    StrictModel,
    ValidationResult,
)
from remediation_platform.settings import SecurityLimits


class AuditEvent(StrictModel):
    record_version: Literal["1.0"] = "1.0"
    run_id: Identifier
    timestamp: datetime
    input_hashes: dict[Identifier, Identifier]
    finding_identifiers: list[Identifier]
    policy_decisions: dict[Identifier, PolicyDecision]
    model_provider: Identifier
    prompt_template_version: Identifier
    files_proposed: list[Identifier]
    validation_commands: list[Identifier]
    validation_results: list[ValidationResult]
    final_disposition: Disposition
    refusal_reason: Identifier | None = None


class AuditRecord(AuditEvent):
    previous_record_hash: str = Field(pattern=r"^(?:[a-f0-9]{64}|GENESIS)$")
    record_hash: str = Field(pattern=r"^[a-f0-9]{64}$")


def _canonical(data: dict[str, Any]) -> bytes:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def _record_hash(data: dict[str, Any]) -> str:
    return hashlib.sha256(_canonical(data)).hexdigest()


class AuditLog:
    def __init__(self, path: Path, limits: SecurityLimits) -> None:
        self.path = path
        self.limits = limits

    def append(self, event: AuditEvent) -> AuditRecord:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        descriptor = os.open(self.path, os.O_RDWR | os.O_APPEND | os.O_CREAT, 0o600)
        with os.fdopen(descriptor, "r+", encoding="utf-8") as handle:
            fcntl.flock(handle, fcntl.LOCK_EX)
            handle.seek(0)
            lines = [line for line in handle if line.strip()]
            previous_hash = (
                AuditRecord.model_validate_json(lines[-1]).record_hash if lines else "GENESIS"
            )
            data = event.model_dump(mode="json")
            data["previous_record_hash"] = previous_hash
            data["record_hash"] = _record_hash(data)
            record = AuditRecord.model_validate(data)
            encoded = record.model_dump_json() + "\n"
            if len(encoded.encode()) > self.limits.max_audit_line_bytes:
                raise ValueError("audit_record_too_large")
            handle.seek(0, os.SEEK_END)
            handle.write(encoded)
            handle.flush()
            os.fsync(handle.fileno())
            fcntl.flock(handle, fcntl.LOCK_UN)
            return record

    def verify(self) -> int:
        previous_hash = "GENESIS"
        count = 0
        with self.path.open(encoding="utf-8") as handle:
            for line in handle:
                if not line.strip():
                    continue
                if len(line.encode()) > self.limits.max_audit_line_bytes:
                    raise ValueError("audit_record_too_large")
                record = AuditRecord.model_validate_json(line)
                data = record.model_dump(mode="json")
                actual_hash = data.pop("record_hash")
                if data["previous_record_hash"] != previous_hash:
                    raise ValueError("audit_chain_broken")
                if _record_hash(data) != actual_hash:
                    raise ValueError("audit_record_hash_mismatch")
                previous_hash = actual_hash
                count += 1
        return count


__all__ = ["AuditEvent", "AuditLog"]
