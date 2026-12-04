"""Collect serial Python quality evidence for the full production package."""

import argparse
import importlib.metadata
import json
import platform
import re
import sqlite3
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from coverage import Coverage
from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[1]
BRANCH_TARGET = 75.0


def offline_schemas():
    files = sorted((ROOT / "schemas").glob("*.json")) + [ROOT / "fixtures/manifest.schema.json"]
    for schema in files:
        Draft202012Validator.check_schema(json.loads(schema.read_bytes()))
    return [path.relative_to(ROOT).as_posix() for path in files]


def _rates(stats):
    def ratio(covered, total):
        return round(100 * covered / total, 4) if total else None

    return {"line_percent": ratio(stats["covered_lines"], stats["num_statements"]),
            "branch_percent": ratio(stats["covered_branches"], stats["num_branches"])}


def quality(output):
    output.mkdir(mode=0o700, parents=True, exist_ok=True)
    checked = offline_schemas()
    with TemporaryDirectory(prefix="coverage-", dir=output) as directory:
        config = Path(directory).absolute() / "coverage.ini"
        config.write_text(f"[run]\nbranch = true\nparallel = true\npatch = subprocess\n"
                          f"source = {ROOT / 'src/binarylab'}\ndata_file = {config.with_name('.coverage')}\n")
        coverage = Coverage(config_file=str(config))
        coverage.start()
        try:
            tests = unittest.defaultTestLoader.discover("tests/contracts")
            result = unittest.TextTestRunner(verbosity=2).run(tests)
        finally:
            coverage.stop()
            coverage.save()
        coverage.combine()
        coverage.json_report(outfile=str(output / "coverage.json"))
    raw = json.loads((output / "coverage.json").read_bytes())
    totals = _rates(raw["totals"])
    modules = {name: _rates(file["summary"]) | {"missing_branches": file["missing_branches"]}
               for name, file in raw["files"].items()}
    statuses = (ROOT / "docs/acceptance.md").read_text()
    blocked = re.findall(r"^\| (A\d\d) \| [^\n]* \| BLOCKED \|$", statuses, re.MULTILINE)
    summary = {
        "schema_version": "1.0.0",
        "environment": {"python": platform.python_version(), "sqlite": sqlite3.sqlite_version,
                        **{name: importlib.metadata.version(name) for name in
                           ("coverage", "ruff", "lief", "capstone", "jinja2", "fastapi", "uvicorn", "networkx")}},
        "tests": {"run": result.testsRun, "failed": sorted(t.id() for t, _ in result.failures),
                  "errors": sorted(t.id() for t, _ in result.errors),
                  "skipped": sorted(t.id() for t, _ in result.skipped)},
        "blocked": blocked, "offline_schemas": checked,
        "coverage": {"scope": "all production Python under src/binarylab; test interpreter and supported Python subprocesses",
                     "branch_target": BRANCH_TARGET, "totals": totals, "modules": modules,
                     "target_met": totals["branch_percent"] is not None
                     and 100 * raw["totals"]["covered_branches"] >= BRANCH_TARGET * raw["totals"]["num_branches"]},
    }
    schema = json.loads((ROOT / "schemas/quality-v1.json").read_bytes())
    Draft202012Validator(schema).validate(summary)
    (output / "quality.json").write_text(json.dumps(summary, indent=2, sort_keys=True, allow_nan=False) + "\n")
    print(f"Python tests {result.testsRun}, line {totals['line_percent']}%, branch {totals['branch_percent']}%.")
    return 0 if result.wasSuccessful() and summary["coverage"]["target_met"] else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", default=ROOT / "workspace/quality", type=Path)
    args = parser.parse_args()
    return quality(args.output)


if __name__ == "__main__":
    sys.exit(main())
