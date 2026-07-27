import hashlib

from remediation_platform.collectors.trivy import TrivyCvss, TrivyReport
from remediation_platform.models import (
    ExploitabilityMetadata,
    FindingSource,
    NormalizedFinding,
)


def _finding_id(repository: str, component: str, vulnerability: str) -> str:
    value = f"trivy:{repository}:{component}:{vulnerability}".encode()
    return f"f-{hashlib.sha256(value).hexdigest()[:20]}"


def _cvss_score(values: dict[str, TrivyCvss]) -> float | None:
    scores = [
        score
        for value in values.values()
        for score in (value.V3Score, value.V2Score)
        if score is not None
    ]
    return max(scores, default=None)


def normalize_trivy(report: TrivyReport, repository: str) -> list[NormalizedFinding]:
    findings: list[NormalizedFinding] = []
    for result in report.Results:
        for item in result.Vulnerabilities:
            references = list(item.References)
            if item.PrimaryURL and item.PrimaryURL not in references:
                references.insert(0, item.PrimaryURL)
            evidence = [
                value
                for value in (
                    item.Title,
                    item.Description,
                    f"class={result.Class}; type={result.Type}",
                )
                if value
            ]
            findings.append(
                NormalizedFinding(
                    finding_id=_finding_id(repository, item.PkgName, item.VulnerabilityID),
                    source=FindingSource.TRIVY,
                    repository=repository,
                    artifact=result.Target,
                    component=item.PkgName,
                    installed_version=item.InstalledVersion,
                    fixed_version=item.FixedVersion,
                    severity=item.Severity,
                    vulnerability_identifiers=[item.VulnerabilityID],
                    evidence=evidence,
                    references=references,
                    remediation_available=item.FixedVersion is not None,
                    exploitability=ExploitabilityMetadata(
                        known_exploited=item.KnownExploited,
                        epss_score=item.EPSS,
                        cvss_score=_cvss_score(item.CVSS),
                    ),
                )
            )
    return findings
