"""
run_tests.py
------------
Execute the full test suite and write a human-readable report to
logs/test_results.txt while also printing results to stdout.

Usage:
    python run_tests.py
"""

import os
import sys
from datetime import datetime, timezone

import pytest


LOG_PATH = os.path.join(os.path.dirname(__file__), "logs", "test_results.txt")

# Ensure the project root is on sys.path so `app` is importable.
_PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)
# Run pytest from the project root so pytest.ini is picked up.
os.chdir(_PROJECT_ROOT)


class _ResultCollector:
    """pytest plugin that accumulates per-test outcomes."""

    def __init__(self):
        self.outcomes: list[dict] = []

    def pytest_runtest_logreport(self, report):
        if report.when == "call":
            outcome = report.outcome.upper()  # PASSED / FAILED
            self.outcomes.append(
                {
                    "nodeid": report.nodeid,
                    "outcome": outcome,
                    "longrepr": str(report.longrepr) if report.failed else "",
                }
            )
        elif report.when == "setup" and report.outcome == "error":
            self.outcomes.append(
                {
                    "nodeid": report.nodeid,
                    "outcome": "ERROR",
                    "longrepr": str(report.longrepr),
                }
            )


def run():
    os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)

    collector = _ResultCollector()
    exit_code = pytest.main(
        [
            "tests/",
            "--tb=short",
            "-q",
        ],
        plugins=[collector],
    )

    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    passed = [r for r in collector.outcomes if r["outcome"] == "PASSED"]
    failed = [r for r in collector.outcomes if r["outcome"] == "FAILED"]
    errors = [r for r in collector.outcomes if r["outcome"] == "ERROR"]
    total = len(collector.outcomes)

    lines: list[str] = []
    lines.append("=" * 72)
    lines.append("SecureVault Test Results")
    lines.append(f"Run at : {timestamp}")
    lines.append(f"Total  : {total}  |  Passed: {len(passed)}  |  "
                 f"Failed: {len(failed)}  |  Errors: {len(errors)}")
    lines.append("=" * 72)
    lines.append("")

    for outcome_label, group in (
        ("PASSED", passed),
        ("FAILED", failed),
        ("ERROR", errors),
    ):
        if not group:
            continue
        lines.append(f"--- {outcome_label} ({len(group)}) " + "-" * (60 - len(outcome_label)))
        for r in group:
            lines.append(f"  [{r['outcome']}]  {r['nodeid']}")
            if r["longrepr"]:
                for detail_line in r["longrepr"].splitlines()[:6]:
                    lines.append(f"           {detail_line}")
        lines.append("")

    lines.append("=" * 72)
    lines.append(f"SUMMARY: {len(passed)}/{total} tests passed.")
    lines.append("=" * 72)

    report = "\n".join(lines)

    with open(LOG_PATH, "w", encoding="utf-8") as fh:
        fh.write(report + "\n")

    print(report)
    return exit_code


if __name__ == "__main__":
    sys.exit(run())
