from __future__ import annotations

from pydantic import Field, HttpUrl

from remediation_platform.models import (
    FindingSource,
    Identifier,
    RelativeFile,
    Severity,
    ShortText,
    StrictModel,
)


class DependabotFinding(StrictModel):
    artifact: RelativeFile
    package: Identifier
    ecosystem: Identifier
    installed_version: Identifier
    fixed_version: Identifier | None = None
    severity: Severity
    identifiers: list[Identifier] = Field(min_length=1, max_length=20)
    summary: ShortText
    references: list[HttpUrl] = Field(default_factory=list, max_length=20)
    known_exploited: bool | None = None
    epss_score: float | None = Field(default=None, ge=0, le=1)


class DependabotReport(StrictModel):
    schema_version: str = Field(pattern=r"^1$")
    source: FindingSource = FindingSource.DEPENDABOT
    repository: Identifier
    findings: list[DependabotFinding] = Field(min_length=1, max_length=100)


class DependabotCollector:
    source = FindingSource.DEPENDABOT

    def parse(self, raw: bytes) -> DependabotReport:
        return DependabotReport.model_validate_json(raw)
