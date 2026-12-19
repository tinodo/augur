from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from tools.github.scan import (  # noqa: E402
    RUNTIME_SECRET_NAMES,
    changed_paths,
    forbidden_public_path,
    is_runtime_workflow_location,
    private_literals,
    repository_owner_literal_variants,
    scan_commit,
    scan_message,
    scan_text,
    scan_workspace,
    self_test,
)


OWNER_EMAIL = "owner" + chr(64) + "example.invalid"


def run(repository: Path, *arguments: str) -> str:
    completed = subprocess.run(
        ["git", *arguments],
        cwd=repository,
        check=True,
        capture_output=True,
        text=True,
        env=os.environ.copy(),
    )
    return completed.stdout.strip()


class HygieneScannerTests(unittest.TestCase):
    def test_owner_prefixed_storage_name_is_scanned(self) -> None:
        owner = "sample" + "owner"
        literals = repository_owner_literal_variants(owner)
        self.assertIn("s" + owner, literals)
        self.assertTrue(
            scan_text(
                "s" + owner + "workload01",
                "storage-name",
                literals,
            )
        )

    def test_seeded_private_patterns_fail_and_public_text_passes(
        self,
    ) -> None:
        self.assertEqual(
            scan_text("A normal public product sentence.", "test", []),
            [],
        )
        public_role_ids = (
            "b7e6dc6d" + "-f1e8-" + "4753-8033-0f276bb0955b",
            "974c5e8b" + "-45b9-" + "4653-ba55-5f855dd0fb88",
            "3913510d" + "-42f4-" + "4e42-8a64-420c390055eb",
        )
        self.assertTrue(
            all(
                scan_text(role_id, "public-role-definition", []) == []
                for role_id in public_role_ids
            )
        )
        backslash = chr(92)
        seeded = [
            "C:" + backslash + "Users" + backslash + "person",
            backslash + backslash + "server" + backslash + "share",
            "12345678-"
            + "1234-"
            + "1234-"
            + "1234-"
            + "123456789abc",
            "person" + chr(64) + "example.invalid",
            "/subscriptions/" + "12345678/resourceGroups/private",
            "service." + "azurewebsites.net",
            "evaluation" + "-only marker",
            "owner" + " said this privately",
            "gh"
            + "p_abcdefghijklmnopqrstuvwxyz",
            "private-example-word",
        ]
        for value in seeded:
            with self.subTest(value=value):
                self.assertTrue(scan_text(value, "test", ["private-example-word"]))
        public_dns_zones = (
            "privatelink.blob.core.windows.net",
            "privatelink.queue.core.windows.net",
        )
        self.assertTrue(
            all(
                scan_text(value, "public-dns-zone", []) == []
                for value in public_dns_zones
            )
        )
        self.assertTrue(
            scan_text(
                "account." + "blob.core.windows.net",
                "resource-hostname",
                [],
            )
        )
        self.assertTrue(
            scan_text(
                "account." + "blob.core.windows.net",
                "commit: production.txt",
                [],
            )
        )
        self.assertEqual(
            scan_text(
                "account." + "blob.core.windows.net",
                "commit: tests/hygiene/test_scan.py",
                [],
            ),
            [],
        )
        owner_handle = "@" + "tin" + "odo"
        owner_literal = "tin" + "odo"
        self.assertEqual(
            scan_text(
                "* " + owner_handle,
                "commit: .github/CODEOWNERS",
                [owner_literal],
            ),
            [],
        )
        self.assertTrue(
            scan_text(
                "* " + owner_handle,
                "commit: SECURITY.md",
                [owner_literal],
            )
        )

    def test_runtime_secret_boundary_is_exact_and_non_leaky(
        self,
    ) -> None:
        runtime_path = ".github/workflows/runtime.yml"
        cloud_login = "azure/" + "login@" + "0123456789"
        secret_references = [
            "${{" + " secrets." + name + " }}"
            for name in RUNTIME_SECRET_NAMES
        ]
        runtime_text = "\n".join([cloud_login, *secret_references])
        workspace_location = "workspace: " + runtime_path
        commit_location = "a" * 40 + ": " + runtime_path

        self.assertTrue(
            is_runtime_workflow_location(workspace_location)
        )
        self.assertTrue(
            is_runtime_workflow_location(commit_location)
        )
        self.assertEqual(
            scan_text(runtime_text, workspace_location, []),
            [],
        )
        self.assertEqual(
            scan_text(runtime_text, commit_location, []),
            [],
        )
        for other_location in (
            "workspace: .github/workflows/runtime-copy.yml",
            "workspace: nested/" + runtime_path,
            "test: " + runtime_path,
            "workspace: .github/workflows/preview.yml",
        ):
            with self.subTest(other_location=other_location):
                self.assertFalse(
                    is_runtime_workflow_location(other_location)
                )
                findings = scan_text(
                    runtime_text,
                    other_location,
                    [],
                )
                self.assertIn(
                    other_location + ": public cloud login action",
                    findings,
                )
                self.assertIn(
                    other_location + ": runtime secret reference",
                    findings,
                )

        identifier = (
            "12345678-"
            "1234-"
            "1234-"
            "1234-"
            "123456789abc"
        )
        self.assertIn(
            workspace_location + ": GUID-like identifier",
            scan_text(runtime_text + "\n" + identifier, workspace_location, []),
        )
        self.assertIn(
            workspace_location + ": Azure resource hostname",
            scan_text(
                runtime_text + "\naccount."
                + "blob.core.windows.net",
                workspace_location,
                [],
            ),
        )

    def test_private_word_lists_are_local_and_case_insensitive(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            repository = Path(temporary)
            local = repository / "local"
            local.mkdir()
            (local / "estate-patterns.txt").write_text(
                "# comment\nPrivateEstate\n",
                encoding="utf-8",
            )
            (local / "other-projects.txt").write_text(
                "OtherProject\n",
                encoding="utf-8",
            )
            literals = private_literals(root=repository)
            self.assertTrue(
                scan_text(
                    "privateestate and otherproject",
                    "test",
                    literals,
                )
            )
            (local / "other-projects.txt").unlink()
            with self.assertRaises(Exception):
                private_literals(root=repository)
            self.assertEqual(
                private_literals(required=False, root=repository),
                ["PrivateEstate"],
            )

    def test_forbidden_public_paths_and_workspace_are_scanned(
        self,
    ) -> None:
        self.assertTrue(
            forbidden_public_path(
                "iac/" + ("pro" + "of") + "/template.bicep"
            )
        )
        with tempfile.TemporaryDirectory() as temporary:
            repository = Path(temporary)
            run(repository, "init", "-q")
            target = (
                repository
                / ".github"
                / "workflows"
                / "deployment.fixture.yml"
            )
            target.parent.mkdir(parents=True)
            target.write_text("name: safe\n", encoding="utf-8")
            self.assertEqual(scan_workspace(literals=[], root=repository), [])
            forbidden = target.with_name("deploy.yml")
            target.rename(forbidden)
            findings = scan_workspace(literals=[], root=repository)
            self.assertTrue(
                any("forbidden public path" in item for item in findings)
            )

    def test_only_github_no_reply_trailers_are_normalized(
        self,
    ) -> None:
        public = (
            "Co-authored-by: Copilot App <223556219+Copilot"
            + chr(64)
            + "users.noreply.github.com>"
        )
        self.assertEqual(scan_message(public, "test", [], set()), [])
        personal = (
            "Co-authored-by: Person <person"
            + chr(64)
            + "example.invalid>"
        )
        self.assertTrue(scan_message(personal, "test", [], set()))
        mixed = (
            "Co-authored-by: private-example-word <1+reviewer"
            + chr(64)
            + "users.noreply.github.com>"
        )
        self.assertTrue(
            scan_message(mixed, "test", ["private-example-word"], set())
        )
        dependabot_mailbox = "support" + chr(64) + "github.com"
        dependabot = (
            "Signed-off-by: dependabot[bot] <"
            + dependabot_mailbox
            + ">"
        )
        self.assertEqual(scan_message(dependabot, "test", [], set()), [])
        self.assertTrue(
            scan_message(
                dependabot.replace("dependabot[bot]", "contributor"),
                "test",
                [],
                set(),
            )
        )

    def test_outgoing_commit_scans_changed_blobs_and_identity(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            repository = Path(temporary)
            run(repository, "init", "-q")
            run(repository, "config", "user.name", "Maintainer")
            run(repository, "config", "user.email", OWNER_EMAIL)
            unchanged = repository / "unchanged.txt"
            unchanged.write_text(
                "C:" + chr(92) + "Users" + chr(92) + "private",
                encoding="utf-8",
            )
            changed = repository / "public.txt"
            changed.write_text("A public sentence.\n", encoding="utf-8")
            run(repository, "add", ".")
            run(repository, "commit", "-q", "-m", "Initial test fixture")
            changed.write_text("A changed public sentence.\n", encoding="utf-8")
            run(repository, "add", "public.txt")
            run(repository, "commit", "-q", "-m", "Clean outgoing commit")
            commit = run(repository, "rev-parse", "HEAD")
            self.assertEqual(
                scan_commit(
                    commit,
                    owner_name="Maintainer",
                    owner_email=OWNER_EMAIL,
                    literals=[],
                    root=repository,
                ),
                [],
            )
            changed.write_text(
                "C:" + chr(92) + "Users" + chr(92) + "secret",
                encoding="utf-8",
            )
            run(repository, "add", "public.txt")
            run(repository, "commit", "-q", "-m", "Seeded outgoing commit")
            seeded_commit = run(repository, "rev-parse", "HEAD")
            findings = scan_commit(
                seeded_commit,
                owner_name="Maintainer",
                owner_email=OWNER_EMAIL,
                literals=[],
                root=repository,
            )
            self.assertTrue(
                any("absolute Windows path" in item for item in findings)
            )
            identity_findings = scan_commit(
                seeded_commit,
                owner_name="Other Maintainer",
                owner_email="other" + chr(64) + "example.invalid",
                literals=[],
                root=repository,
            )
            self.assertTrue(
                any("identity" in item for item in identity_findings)
            )

    def test_merge_commit_scans_content_introduced_by_any_parent(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            repository = Path(temporary)
            run(repository, "init", "-q")
            run(repository, "config", "user.name", "Maintainer")
            run(repository, "config", "user.email", OWNER_EMAIL)
            main = run(repository, "branch", "--show-current")
            (repository / "initial.txt").write_text(
                "A public initial file.\n",
                encoding="utf-8",
            )
            run(repository, "add", ".")
            run(repository, "commit", "-q", "-m", "Initial test fixture")
            run(repository, "switch", "-q", "-c", "side")
            side = repository / "side.txt"
            side.write_text(
                "C:"
                + chr(92)
                + "Users"
                + chr(92)
                + "private",
                encoding="utf-8",
            )
            run(repository, "add", "side.txt")
            run(repository, "commit", "-q", "-m", "Add side content")
            run(repository, "switch", "-q", main)
            run(repository, "merge", "--no-ff", "side", "--no-commit")
            merge_only = repository / "merge-only.txt"
            merge_only.write_text("A public merge resolution.\n", encoding="utf-8")
            run(repository, "add", "merge-only.txt")
            run(repository, "commit", "-q", "-m", "Merge side branch")
            merge = run(repository, "rev-parse", "HEAD")
            self.assertEqual(
                changed_paths(merge, repository),
                ["merge-only.txt", "side.txt"],
            )
            findings = scan_commit(
                merge,
                owner_name="Maintainer",
                owner_email=OWNER_EMAIL,
                literals=[],
                root=repository,
            )
            self.assertTrue(
                any(
                    "absolute Windows path" in item
                    for item in findings
                )
            )

    def test_fixed_scanner_self_test_passes(self) -> None:
        self_test()


if __name__ == "__main__":
    unittest.main()
