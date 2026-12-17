#!/usr/bin/env python3
"""Verify locked restore and optional tool restore without changing pins."""

from __future__ import annotations

import argparse
import hashlib
import os
import subprocess
import sys
from pathlib import Path


SCRIPT = Path(__file__).resolve()
ROOT = SCRIPT.parents[2]
FEED_CONFIGURATION_NAMES = {
    "NuGet.Config",
    "nuget.config",
    ".npmrc",
    ".pypirc",
}


def repository_solutions(root: Path) -> list[Path]:
    return sorted(
        path
        for path in root.glob("*.slnx")
        if path.is_file()
    )


def tracked_restore_inputs(root: Path) -> list[Path]:
    paths = [
        *root.rglob("packages.lock.json"),
        root / ".config/dotnet-tools.json",
        root / "global.json",
    ]
    return sorted(path for path in paths if path.is_file())


def restore_input_hashes(root: Path) -> dict[str, str]:
    return {
        str(path.relative_to(root)): hashlib.sha256(
            path.read_bytes()
        ).hexdigest()
        for path in tracked_restore_inputs(root)
    }


def forbidden_feed_configuration(root: Path) -> list[str]:
    return sorted(
        str(path.relative_to(root))
        for path in root.rglob("*")
        if path.is_file() and path.name in FEED_CONFIGURATION_NAMES
    )


def command_result(command: list[str], root: Path) -> str | None:
    completed = subprocess.run(
        command,
        cwd=root,
        capture_output=True,
        text=True,
        env=os.environ.copy(),
        check=False,
    )
    if completed.returncode == 0:
        return None
    return " ".join(command[:3])


def verify_restore(root: Path, *, execute: bool) -> list[str]:
    problems: list[str] = []
    feed_files = forbidden_feed_configuration(root)
    if feed_files:
        problems.extend(
            f"{path}: committed package feed configuration is forbidden"
            for path in feed_files
        )
    solutions = repository_solutions(root)
    if len(solutions) != 1:
        problems.append("expected exactly one top-level solution")
        return problems
    before = restore_input_hashes(root)
    if execute:
        failed = command_result(
            ["dotnet", "restore", solutions[0].name, "--locked-mode"],
            root,
        )
        if failed:
            problems.append("locked package restore failed")
        manifest = root / ".config/dotnet-tools.json"
        if manifest.is_file():
            failed = command_result(["dotnet", "tool", "restore"], root)
            if failed:
                problems.append("pinned tool restore failed")
    after = restore_input_hashes(root)
    if before != after:
        problems.append("restore changed a lock or pin")
    return problems


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--root",
        type=Path,
        default=ROOT,
        help="Repository root to verify.",
    )
    parser.add_argument(
        "--execute",
        action="store_true",
        help="Run restore commands, otherwise verify tracked inputs only.",
    )
    arguments = parser.parse_args()
    problems = verify_restore(
        arguments.root.resolve(),
        execute=arguments.execute,
    )
    if problems:
        for problem in problems:
            print(f"FAIL: {problem}", file=sys.stderr)
        return 1
    print("Restore parity: pass.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
