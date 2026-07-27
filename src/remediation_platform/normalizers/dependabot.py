import hashlib

from remediation_platform.collectors.dependabot import DependabotReport
from remediation_platform.models import (
    ExploitabilityMetadata,
    FindingSource,
    NormalizedFinding,
)


def _finding_id(repository: str, component: str, vulnerability: str) -> str:
    value = f"dependabot:{repository}:{component}:{vulnerability}".encode()
    return f"f-{hashlib.sha256(value).hexdigest()[:20]}"


def normalize_dependabot(report: DependabotReport, repository: str) -> list[NormalizedFinding]:
    if report.repository != repository:
        raise ValueError("repository_mismatch")
    return [
        NormalizedFinding(
            finding_id=_finding_id(repository, item.package, item.identifiers[0]),
            source=FindingSource.DEPENDABOT,
            repository=repository,
            artifact=item.artifact,
            component=item.package,
            installed_version=item.installed_version,
            fixed_version=item.fixed_version,
            severity=item.severity,
            vulnerability_identifiers=item.identifiers,
            evidence=[item.summary, f"ecosystem={item.ecosystem}"],
            references=item.references,
            remediation_available=item.fixed_version is not None,
            exploitability=ExploitabilityMetadata(
                known_exploited=item.known_exploited,
                epss_score=item.epss_score,
            ),
        )
        for item in report.findings
    ]
