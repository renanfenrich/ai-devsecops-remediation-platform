from __future__ import annotations

import argparse
import json
from pathlib import Path

from remediation_platform.models import NormalizedFinding

SCHEMA_PATH = Path("schemas/normalized-finding-v1.schema.json")


def rendered_schema() -> str:
    return json.dumps(NormalizedFinding.model_json_schema(), indent=2, sort_keys=True) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--write", action="store_true")
    args = parser.parse_args()
    rendered = rendered_schema()
    if args.write:
        SCHEMA_PATH.parent.mkdir(parents=True, exist_ok=True)
        SCHEMA_PATH.write_text(rendered)
        return 0
    if not SCHEMA_PATH.exists() or SCHEMA_PATH.read_text() != rendered:
        raise SystemExit("normalized schema is stale; run make schema")
    print(f"validated {SCHEMA_PATH}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
