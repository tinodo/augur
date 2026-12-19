#!/usr/bin/env python3
"""Run one public-repository hygiene gate."""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path


SCRIPT = Path(__file__).resolve()
ROOT = SCRIPT.parents[2]


def run(command: list[str]) -> bool:
    completed = subprocess.run(
        [sys.executable, "-B", *command],
        cwd=ROOT,
        check=False,
    )
    return completed.returncode == 0


def has_outgoing_commits() -> bool:
    completed = subprocess.run(
        ["git", "rev-list", "--count", "origin/main..HEAD"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    return completed.returncode == 0 and completed.stdout.strip() != "0"


def has_ci_event() -> bool:
    return bool(
        os.environ.get("GITHUB_EVENT_PATH")
        and os.environ.get("GITHUB_EVENT_NAME")
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--ci",
        action="store_true",
        help="Use GitHub event range and pattern-only scanning.",
    )
    parser.add_argument(
        "--verify-only",
        action="store_true",
        help="Do not execute package restore commands.",
    )
    arguments = parser.parse_args()
    checks = [
        ["tools/github/scan.py", "--self-test"],
        [
            "tools/github/scan.py",
            "--workspace",
            *(["--ci"] if arguments.ci else []),
        ],
        ["tools/github/configure.py", "self-test"],
        ["tools/github/verify.py", "--self-test"],
        ["tools/hygiene/lint_workflows.py"],
    ]
    if has_outgoing_commits() or (arguments.ci and has_ci_event()):
        scanner = ["tools/github/scan.py"]
        if arguments.ci:
            scanner.append("--ci")
        checks.append(scanner)
    checks.extend(
        [
            [
                "-m",
                "unittest",
                "discover",
                "-q",
                "-s",
                "tests/hygiene",
                "-p",
                "test_*.py",
            ],
            [
                "-m",
                "unittest",
                "discover",
                "-q",
                "-s",
                "tests/workflows",
                "-p",
                "test_*.py",
            ],
            [
                "-m",
                "unittest",
                "discover",
                "-q",
                "-s",
                "tests/docs",
                "-p",
                "test_*.py",
            ],
            [
                "-m",
                "unittest",
                "discover",
                "-q",
                "-s",
                "tests/github",
                "-p",
                "test_*.py",
            ],
            [
                "tools/hygiene/restore_parity.py",
                *(
                    []
                    if arguments.verify_only or arguments.ci
                    else ["--execute"]
                ),
            ],
        ]
    )
    failed = [command for command in checks if not run(command)]
    if failed:
        print(
            "Repository hygiene: fail "
            f"({len(failed)} command"
            f"{'s' if len(failed) != 1 else ''}).",
            file=sys.stderr,
        )
        return 1
    print("Repository hygiene: pass.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
