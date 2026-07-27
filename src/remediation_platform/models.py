from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, HttpUrl, StringConstraints

ShortText = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=500)]
Identifier = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=200)]
RelativeFile = Annotated[
    str, StringConstraints(strip_whitespace=True, min_length=1, max_length=300)
]


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)


class FindingSource(StrEnum):
    DEPENDABOT = "dependabot"
    TRIVY = "trivy"


class Severity(StrEnum):
    UNKNOWN = "UNKNOWN"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class PolicyDecision(StrEnum):
    APPROVED = "approved"
    MANUAL_REVIEW = "manual_review"
    REJECTED = "rejected"


class RecommendedAction(StrEnum):
    PROPOSE_PATCH = "propose_patch"
    HUMAN_TRIAGE = "human_triage"
    MONITOR = "monitor"


class Disposition(StrEnum):
    PROPOSAL_READY = "proposal_ready"
    POLICY_REJECTED = "policy_rejected"
    VALIDATION_FAILED = "validation_failed"
    INGEST_REJECTED = "ingest_rejected"


class ValidationStatus(StrEnum):
    PASSED = "passed"
    FAILED = "failed"


class ExploitabilityMetadata(StrictModel):
    known_exploited: bool | None = None
    epss_score: float | None = Field(default=None, ge=0, le=1)
    cvss_score: float | None = Field(default=None, ge=0, le=10)
    attack_vector: ShortText | None = None


class NormalizedFinding(StrictModel):
    schema_version: Literal["1.0"] = "1.0"
    finding_id: Identifier
    source: FindingSource
    repository: Identifier
    artifact: RelativeFile
    component: Identifier
    installed_version: Identifier
    fixed_version: Identifier | None = None
    severity: Severity
    vulnerability_identifiers: list[Identifier] = Field(min_length=1, max_length=20)
    evidence: list[ShortText] = Field(default_factory=list, max_length=20)
    references: list[HttpUrl] = Field(default_factory=list, max_length=20)
    remediation_available: bool
    exploitability: ExploitabilityMetadata | None = None
    policy_decision: PolicyDecision | None = None
    recommended_next_action: RecommendedAction | None = None


class RemediationPlan(StrictModel):
    finding_id: Identifier
    target_file: RelativeFile
    component: Identifier
    installed_version: Identifier
    fixed_version: Identifier
    rationale: ShortText


class FileChange(StrictModel):
    path: RelativeFile
    original: ShortText
    replacement: ShortText
    reason: ShortText


class RemediationProposal(StrictModel):
    proposal_version: Literal["1.0"] = "1.0"
    provider: Identifier
    prompt_template_version: Identifier
    summary: ShortText
    finding_ids: list[Identifier] = Field(min_length=1, max_length=100)
    changes: list[FileChange] = Field(min_length=1, max_length=100)


class RenderedPatch(StrictModel):
    path: RelativeFile
    diff: str = Field(max_length=25_000)
    changed_lines: int = Field(ge=0)


class ValidationResult(StrictModel):
    validator: Identifier
    status: ValidationStatus
    detail: ShortText


class PullRequestPreview(StrictModel):
    draft: Literal[True] = True
    base: Literal["develop"] = "develop"
    title: ShortText
    body: str = Field(min_length=1, max_length=10_000)
    files: list[RelativeFile] = Field(min_length=1)
    patches: list[RenderedPatch] = Field(min_length=1)


class RunOutcome(StrictModel):
    run_id: Identifier
    timestamp: datetime
    disposition: Disposition
    findings: list[NormalizedFinding] = Field(default_factory=list)
    proposal: RemediationProposal | None = None
    validations: list[ValidationResult] = Field(default_factory=list)
    pull_request_preview: PullRequestPreview | None = None
    refusal_reason: Identifier | None = None
