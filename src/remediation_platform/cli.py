from __future__ import annotations

import argparse
import json
from pathlib import Path

from remediation_platform.audit import AuditLog
from remediation_platform.collectors import collector_for
from remediation_platform.models import FindingSource
from remediation_platform.normalizers import normalize_report
from remediation_platform.pipeline import RemediationPipeline, read_limited
from remediation_platform.settings import DEFAULT_LIMITS


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="remediation-platform",
        description="Generate safe, auditable remediation proposals in dry-run mode.",
    )
    subcommands = parser.add_subparsers(dest="command", required=True)

    ingest = subcommands.add_parser("ingest", help="Validate and normalize a report.")
    ingest.add_argument("--source", choices=[item.value for item in FindingSource], required=True)
    ingest.add_argument("--report", type=Path, required=True)
    ingest.add_argument("--repository", required=True)

    dry_run = subcommands.add_parser("dry-run", help="Create a local draft PR preview.")
    dry_run.add_argument("--source", choices=[item.value for item in FindingSource], required=True)
    dry_run.add_argument("--report", type=Path, required=True)
    dry_run.add_argument("--repository", required=True)
    dry_run.add_argument("--allow-file", action="append", required=True)
    dry_run.add_argument("--audit", type=Path, default=Path(".artifacts/audit.jsonl"))

    verify = subcommands.add_parser("verify-audit", help="Verify the append-only audit chain.")
    verify.add_argument("path", type=Path)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if args.command == "ingest":
        raw = read_limited(args.report, DEFAULT_LIMITS.max_input_bytes)
        source = FindingSource(args.source)
        report = collector_for(source).parse(raw)
        findings = normalize_report(source, report, args.repository)
        print(json.dumps([item.model_dump(mode="json") for item in findings], indent=2))
        return 0
    if args.command == "verify-audit":
        count = AuditLog(args.path, DEFAULT_LIMITS).verify()
        print(json.dumps({"valid": True, "records": count}))
        return 0

    outcome = RemediationPipeline(args.audit).run(
        source=FindingSource(args.source),
        report_path=args.report,
        repository=args.repository,
        editable_files=frozenset(args.allow_file),
    )
    print(outcome.model_dump_json(indent=2))
    return 0 if outcome.pull_request_preview is not None else 2


if __name__ == "__main__":
    raise SystemExit(main())
