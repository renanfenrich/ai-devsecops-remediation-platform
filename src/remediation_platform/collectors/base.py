from __future__ import annotations

from typing import Protocol

from pydantic import BaseModel

from remediation_platform.models import FindingSource


class Collector(Protocol):
    source: FindingSource

    def parse(self, raw: bytes) -> BaseModel: ...
