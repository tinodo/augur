from __future__ import annotations

import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from tools.hygiene import check  # noqa: E402


class HygieneCommandTests(unittest.TestCase):
    def commands(
        self,
        *arguments: str,
        outgoing: bool = False,
        ci_event: bool = False,
    ) -> list[list[str]]:
        with (
            patch.object(check, "has_outgoing_commits", return_value=outgoing),
            patch.object(check, "has_ci_event", return_value=ci_event),
            patch.object(check, "run", return_value=True) as run,
            patch.object(sys, "argv", ["check.py", *arguments]),
            redirect_stdout(StringIO()),
            redirect_stderr(StringIO()),
        ):
            self.assertEqual(check.main(), 0)
        return [call.args[0] for call in run.call_args_list]

    def test_ci_gate_runs_all_read_only_checks(self) -> None:
        commands = self.commands(
            "--ci",
            "--verify-only",
            ci_event=True,
        )
        self.assertIn(
            ["tools/github/scan.py", "--ci"],
            commands,
        )
        self.assertIn(
            ["tools/github/configure.py", "self-test"],
            commands,
        )
        self.assertIn(
            ["tools/github/verify.py", "--self-test"],
            commands,
        )
        self.assertIn(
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
            commands,
        )
        self.assertIn(
            ["tools/hygiene/restore_parity.py"],
            commands,
        )
        self.assertNotIn(
            ["tools/hygiene/restore_parity.py", "--execute"],
            commands,
        )

    def test_local_gate_scans_only_outgoing_commits(self) -> None:
        without_commits = self.commands("--verify-only")
        self.assertNotIn(
            ["tools/github/scan.py"],
            without_commits,
        )
        with_commits = self.commands("--verify-only", outgoing=True)
        self.assertIn(
            ["tools/github/scan.py"],
            with_commits,
        )
        local_ci = self.commands("--ci", "--verify-only")
        self.assertNotIn(
            ["tools/github/scan.py", "--ci"],
            local_ci,
        )

    def test_any_failed_check_fails_the_gate(self) -> None:
        with (
            patch.object(check, "has_outgoing_commits", return_value=False),
            patch.object(check, "has_ci_event", return_value=False),
            patch.object(check, "run", return_value=False),
            patch.object(sys, "argv", ["check.py", "--verify-only"]),
            redirect_stdout(StringIO()),
            redirect_stderr(StringIO()),
        ):
            self.assertEqual(check.main(), 1)


if __name__ == "__main__":
    unittest.main()
