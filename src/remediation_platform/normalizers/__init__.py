from pydantic import BaseModel

from remediation_platform.collectors.dependabot import DependabotReport
from remediation_platform.collectors.trivy import TrivyReport
from remediation_platform.models import FindingSource, NormalizedFinding
from remediation_platform.normalizers.dependabot import normalize_dependabot
from remediation_platform.normalizers.trivy import normalize_trivy


def normalize_report(
    source: FindingSource, report: BaseModel, repository: str
) -> list[NormalizedFinding]:
    if source is FindingSource.DEPENDABOT and isinstance(report, DependabotReport):
        return normalize_dependabot(report, repository)
    if source is FindingSource.TRIVY and isinstance(report, TrivyReport):
        return normalize_trivy(report, repository)
    raise ValueError("collector_report_type_mismatch")


__all__ = ["NormalizedFinding", "normalize_report"]
