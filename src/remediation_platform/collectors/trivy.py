from __future__ import annotations

from pydantic import Field, HttpUrl

from remediation_platform.models import (
    FindingSource,
    Identifier,
    Severity,
    ShortText,
    StrictModel,
)


class TrivyCvss(StrictModel):
    V2Vector: ShortText | None = None
    V3Vector: ShortText | None = None
    V2Score: float | None = Field(default=None, ge=0, le=10)
    V3Score: float | None = Field(default=None, ge=0, le=10)


class TrivyVulnerability(StrictModel):
    VulnerabilityID: Identifier
    PkgName: Identifier
    InstalledVersion: Identifier
    FixedVersion: Identifier | None = None
    Severity: Severity
    Title: ShortText | None = None
    Description: ShortText | None = None
    PrimaryURL: HttpUrl | None = None
    References: list[HttpUrl] = Field(default_factory=list, max_length=20)
    Status: Identifier | None = None
    CVSS: dict[Identifier, TrivyCvss] = Field(default_factory=dict, max_length=10)
    KnownExploited: bool | None = None
    EPSS: float | None = Field(default=None, ge=0, le=1)


class TrivyResult(StrictModel):
    Target: Identifier
    Class: Identifier
    Type: Identifier
    Vulnerabilities: list[TrivyVulnerability] = Field(default_factory=list, max_length=100)


class TrivyReport(StrictModel):
    SchemaVersion: int = Field(ge=2, le=2)
    ArtifactName: Identifier
    ArtifactType: Identifier
    Results: list[TrivyResult] = Field(min_length=1, max_length=100)


class TrivyCollector:
    source = FindingSource.TRIVY

    def parse(self, raw: bytes) -> TrivyReport:
        return TrivyReport.model_validate_json(raw)
