#!/usr/bin/env python3
"""Focused startup, binding, and materialization tests for the poller."""

from __future__ import annotations

import os
import http.client
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import check_open_prs
import check_preview
import check_build


def process(
    *,
    output: str | bytes = "",
) -> SimpleNamespace:
    return SimpleNamespace(
        returncode=0,
        stdout=output,
        stderr="" if isinstance(output, str) else b"",
    )


def pull(
    number: int,
    *,
    base_sha: str = "b" * 40,
    head_sha: str = "c" * 40,
) -> dict[str, object]:
    return {
        "number": number,
        "state": "open",
        "base": {
            "ref": "main",
            "sha": base_sha,
            "repo": {"full_name": "owner/repository"},
        },
        "head": {
            "sha": head_sha,
            "repo": {"full_name": "contributor/repository"},
        },
    }


class OpenPrPollerTests(unittest.TestCase):
    def environment(self, expected: str) -> dict[str, str]:
        return {
            "GITHUB_TOKEN": "token",
            "GITHUB_REPOSITORY": "owner/repository",
            "POLICY_SHA": expected,
        }

    def test_main_accepts_exact_policy_sha_and_empty_pull_list(
        self,
    ) -> None:
        expected = "a" * 40
        with (
            patch.dict(
                os.environ,
                self.environment(expected),
                clear=False,
            ),
            patch.object(
                check_open_prs,
                "run_git",
                return_value=(
                    process(output=expected + "\n"),
                    None,
                ),
            ),
            patch.object(
                check_open_prs,
                "open_pulls",
                return_value=[],
            ),
        ):
            self.assertEqual(check_open_prs.main(), 0)

    def test_main_rejects_a_different_policy_sha(self) -> None:
        with (
            patch.dict(
                os.environ,
                self.environment("a" * 40),
                clear=False,
            ),
            patch.object(
                check_open_prs,
                "run_git",
                return_value=(
                    process(output="b" * 40 + "\n"),
                    None,
                ),
            ),
            patch.object(
                check_open_prs,
                "open_pulls",
                return_value=[],
            ),
        ):
            self.assertEqual(check_open_prs.main(), 1)

    def test_child_checker_keeps_the_pinned_runner_user_site(
        self,
    ) -> None:
        with patch.dict(
            os.environ,
            {
                "GITHUB_TOKEN": "token",
                "PYTHONNOUSERSITE": "inherited",
            },
            clear=False,
        ):
            environment = (
                check_open_prs.credential_free_environment()
            )
        self.assertNotIn("GITHUB_TOKEN", environment)
        self.assertNotIn("PYTHONNOUSERSITE", environment)

    def test_api_reads_normalize_incomplete_responses(
        self,
    ) -> None:
        with (
            patch.object(
                check_open_prs.urllib.request,
                "urlopen",
            ) as request,
        ):
            request.return_value.__enter__.return_value.read.side_effect = (
                http.client.IncompleteRead(b"partial", 10)
            )
            with self.assertRaisesRegex(
                RuntimeError,
                "GitHub API read failed",
            ):
                check_open_prs.api_get(
                    "token",
                    "https://example.invalid/api",
                )
        with (
            patch.object(
                check_preview.urllib.request,
                "urlopen",
            ) as request,
        ):
            request.return_value.__enter__.return_value.read.side_effect = (
                http.client.IncompleteRead(b"partial", 10)
            )
            with self.assertRaisesRegex(
                RuntimeError,
                "GitHub status write failed",
            ):
                check_preview.set_status(
                    "token",
                    "owner/repository",
                    "a" * 40,
                    "success",
                    "https://example.invalid/run",
                )

    def test_preview_requires_exact_pull_association(
        self,
    ) -> None:
        response = {
            "workflow_runs": [
                {
                    "path": ".github/workflows/preview.yml",
                    "event": "pull_request",
                    "head_sha": "c" * 40,
                    "run_number": 1,
                    "run_attempt": 1,
                    "status": "completed",
                    "conclusion": "success",
                    "jobs_url": "https://example.invalid/jobs",
                    "head_repository": {
                        "full_name": "contributor/repository"
                    },
                    "pull_requests": [
                        {
                            "number": 13,
                            "base": {
                                "sha": "b" * 40,
                                "repo": {
                                    "url": (
                                        "https://api.github.com/repos/"
                                        "owner/repository"
                                    )
                                },
                            },
                            "head": {
                                "sha": "c" * 40,
                                "repo": {
                                    "url": (
                                        "https://api.github.com/repos/"
                                        "contributor/repository"
                                    )
                                },
                            },
                        }
                    ],
                }
            ]
        }
        with patch.object(
            check_preview,
            "api_get",
            side_effect=[
                response,
                {
                    "jobs": [
                        {
                            "name": "preview",
                            "status": "completed",
                            "conclusion": "success",
                        }
                    ]
                },
            ],
        ):
            self.assertEqual(
                check_preview.preview_status(
                    "token",
                    "owner/repository",
                    13,
                    "b" * 40,
                    "c" * 40,
                    "contributor/repository",
                ),
                "success",
            )
        with patch.object(
            check_preview,
            "api_get",
            return_value=response,
        ):
            self.assertEqual(
                check_preview.preview_status(
                    "token",
                    "owner/repository",
                    12,
                    "b" * 40,
                    "c" * 40,
                    "contributor/repository",
                ),
                "pending",
            )

    def test_policy_scope_blocks_new_ci_modules_and_preserves_names(
        self,
    ) -> None:
        with patch.object(
            check_build.subprocess,
            "run",
            return_value=process(
                output="tools/ci/urllib/__init__.py\0"
            ),
        ) as git_diff:
            self.assertTrue(
                check_build.validate_policy_scope(
                    "a" * 40,
                    "b" * 40,
                )
            )
            self.assertIn(
                "--no-renames",
                git_diff.call_args.args[0],
            )

    def test_main_never_publishes_success_after_main_changes(
        self,
    ) -> None:
        expected = "b" * 40
        with (
            patch.dict(
                os.environ,
                self.environment(expected),
                clear=False,
            ),
            patch.object(
                check_open_prs,
                "run_git",
                return_value=(
                    process(output=expected + "\n"),
                    None,
                ),
            ),
            patch.object(
                check_open_prs,
                "open_pulls",
                return_value=[pull(9)],
            ),
            patch.object(
                check_open_prs,
                "current_binding_problems",
                side_effect=[
                    [],
                    [],
                    ["main advanced during validation"],
                ],
            ),
            patch.object(
                check_open_prs,
                "preview_status",
                return_value="success",
            ),
            patch.object(
                check_open_prs,
                "validate_pr",
                return_value=[],
            ),
            patch.object(
                check_open_prs,
                "set_status",
            ) as publish,
        ):
            self.assertEqual(check_open_prs.main(), 1)
        states = [
            invocation.args[3]
            for invocation in publish.call_args_list
        ]
        self.assertEqual(states, ["pending"])

    def test_main_keeps_stale_base_pending_without_failing_job(
        self,
    ) -> None:
        expected = "b" * 40
        with (
            patch.dict(
                os.environ,
                self.environment(expected),
                clear=False,
            ),
            patch.object(
                check_open_prs,
                "run_git",
                return_value=(
                    process(output=expected + "\n"),
                    None,
                ),
            ),
            patch.object(
                check_open_prs,
                "open_pulls",
                return_value=[pull(15)],
            ),
            patch.object(
                check_open_prs,
                "current_binding_problems",
                side_effect=[
                    [],
                    [check_open_prs.STALE_BASE_MESSAGE],
                ],
            ),
            patch.object(
                check_open_prs,
                "preview_status",
            ) as preview,
            patch.object(
                check_open_prs,
                "set_status",
            ) as publish,
        ):
            self.assertEqual(check_open_prs.main(), 0)
        self.assertEqual(preview.call_count, 0)
        self.assertEqual(
            [
                invocation.args[3]
                for invocation in publish.call_args_list
            ],
            ["pending"],
        )

    def test_main_blocks_one_commit_shared_by_open_pull_requests(
        self,
    ) -> None:
        expected = "b" * 40
        shared = pull(10)
        second = pull(11)
        with (
            patch.dict(
                os.environ,
                self.environment(expected),
                clear=False,
            ),
            patch.object(
                check_open_prs,
                "run_git",
                return_value=(
                    process(output=expected + "\n"),
                    None,
                ),
            ),
            patch.object(
                check_open_prs,
                "open_pulls",
                return_value=[shared, second],
            ),
            patch.object(
                check_open_prs,
                "current_binding_problems",
                return_value=[],
            ),
            patch.object(
                check_open_prs,
                "preview_status",
            ) as preview,
            patch.object(
                check_open_prs,
                "validate_pr",
            ) as validate,
            patch.object(
                check_open_prs,
                "set_status",
            ) as publish,
        ):
            self.assertEqual(check_open_prs.main(), 0)
        self.assertEqual(preview.call_count, 0)
        self.assertEqual(validate.call_count, 0)
        states = [
            invocation.args[3]
            for invocation in publish.call_args_list
        ]
        self.assertEqual(
            states,
            ["pending", "pending", "failure", "failure"],
        )

    def test_main_republishes_preview_failure_after_validation(
        self,
    ) -> None:
        expected = "b" * 40
        with (
            patch.dict(
                os.environ,
                self.environment(expected),
                clear=False,
            ),
            patch.object(
                check_open_prs,
                "run_git",
                return_value=(
                    process(output=expected + "\n"),
                    None,
                ),
            ),
            patch.object(
                check_open_prs,
                "open_pulls",
                return_value=[pull(14)],
            ),
            patch.object(
                check_open_prs,
                "current_binding_problems",
                return_value=[],
            ),
            patch.object(
                check_open_prs,
                "preview_status",
                side_effect=["success", "failure"],
            ),
            patch.object(
                check_open_prs,
                "validate_pr",
                return_value=[],
            ),
            patch.object(
                check_open_prs,
                "set_status",
            ) as publish,
        ):
            self.assertEqual(check_open_prs.main(), 0)
        states = [
            invocation.args[3]
            for invocation in publish.call_args_list
        ]
        self.assertEqual(states, ["pending", "failure"])

    def test_success_publication_rechecks_shared_open_heads(
        self,
    ) -> None:
        identity = check_open_prs.pull_identity(
            pull(12),
            "owner/repository",
        )
        with (
            patch.object(
                check_open_prs,
                "current_binding_problems",
                return_value=[],
            ),
            patch.object(
                check_open_prs,
                "open_pulls",
                return_value=[pull(12), pull(13)],
            ),
            patch.object(
                check_open_prs,
                "set_status",
            ) as publish,
        ):
            problems = check_open_prs.publish_if_current(
                "token",
                "owner/repository",
                identity,
                "b" * 40,
                "success",
                "https://example.invalid/run",
            )
        self.assertTrue(problems)
        self.assertEqual(publish.call_count, 0)

    def test_success_is_reverted_if_preview_changes_after_post(
        self,
    ) -> None:
        identity = check_open_prs.pull_identity(
            pull(12),
            "owner/repository",
        )
        with (
            patch.object(
                check_open_prs,
                "current_binding_problems",
                return_value=[],
            ),
            patch.object(
                check_open_prs,
                "open_pulls",
                return_value=[pull(12)],
            ),
            patch.object(
                check_open_prs,
                "preview_status",
                side_effect=["success", "pending"],
            ),
            patch.object(
                check_open_prs,
                "set_status",
            ) as publish,
        ):
            problems = check_open_prs.publish_if_current(
                "token",
                "owner/repository",
                identity,
                "b" * 40,
                "success",
                "https://example.invalid/run",
            )
        self.assertEqual(
            problems,
            ["Preview is no longer successful"],
        )
        self.assertEqual(
            [
                invocation.args[3]
                for invocation in publish.call_args_list
            ],
            ["success", "pending"],
        )

    def test_success_ambiguity_rolls_status_back_to_pending(
        self,
    ) -> None:
        identity = check_open_prs.pull_identity(
            pull(12),
            "owner/repository",
        )
        with (
            patch.object(
                check_open_prs,
                "current_binding_problems",
                return_value=[],
            ),
            patch.object(
                check_open_prs,
                "open_pulls",
                return_value=[pull(12)],
            ),
            patch.object(
                check_open_prs,
                "preview_status",
                return_value="success",
            ),
            patch.object(
                check_open_prs,
                "set_status",
                side_effect=[
                    RuntimeError("success response timed out"),
                    None,
                ],
            ) as publish,
        ):
            with self.assertRaisesRegex(
                RuntimeError,
                "success response timed out",
            ):
                check_open_prs.publish_if_current(
                    "token",
                    "owner/repository",
                    identity,
                    "b" * 40,
                    "success",
                    "https://example.invalid/run",
                )
        self.assertEqual(
            [
                invocation.args[3]
                for invocation in publish.call_args_list
            ],
            ["success", "pending"],
        )

    def test_post_publication_read_error_rolls_status_back(
        self,
    ) -> None:
        identity = check_open_prs.pull_identity(
            pull(12),
            "owner/repository",
        )
        with (
            patch.object(
                check_open_prs,
                "current_binding_problems",
                side_effect=[
                    [],
                    RuntimeError("post-publication read timed out"),
                ],
            ),
            patch.object(
                check_open_prs,
                "open_pulls",
                return_value=[pull(12)],
            ),
            patch.object(
                check_open_prs,
                "preview_status",
                return_value="success",
            ),
            patch.object(
                check_open_prs,
                "set_status",
            ) as publish,
        ):
            with self.assertRaisesRegex(
                RuntimeError,
                "post-publication read timed out",
            ):
                check_open_prs.publish_if_current(
                    "token",
                    "owner/repository",
                    identity,
                    "b" * 40,
                    "success",
                    "https://example.invalid/run",
                )
        self.assertEqual(
            [
                invocation.args[3]
                for invocation in publish.call_args_list
            ],
            ["success", "pending"],
        )

    def test_incomplete_postcheck_rolls_status_back(
        self,
    ) -> None:
        identity = check_open_prs.pull_identity(
            pull(12),
            "owner/repository",
        )
        with (
            patch.object(
                check_open_prs,
                "current_binding_problems",
                side_effect=[
                    [],
                    http.client.IncompleteRead(b"partial", 10),
                ],
            ),
            patch.object(
                check_open_prs,
                "open_pulls",
                return_value=[pull(12)],
            ),
            patch.object(
                check_open_prs,
                "preview_status",
                return_value="success",
            ),
            patch.object(
                check_open_prs,
                "set_status",
            ) as publish,
        ):
            with self.assertRaises(http.client.IncompleteRead):
                check_open_prs.publish_if_current(
                    "token",
                    "owner/repository",
                    identity,
                    "b" * 40,
                    "success",
                    "https://example.invalid/run",
                )
        self.assertEqual(
            [
                invocation.args[3]
                for invocation in publish.call_args_list
            ],
            ["success", "pending"],
        )

    def test_clone_materializes_raw_blobs_without_checkout(
        self,
    ) -> None:
        oid = "d" * 40
        responses = [
            process(),
            process(),
            process(),
            process(
                output=(
                    f"100644 blob {oid}\tREADME.md\0"
                ).encode("utf-8")
            ),
            process(output=b"raw content\n"),
        ]
        with (
            tempfile.TemporaryDirectory() as temporary,
            patch.object(
                check_open_prs.shutil,
                "which",
                return_value="C:" + chr(92) + "git.exe",
            ),
            patch.dict(
                os.environ,
                {"GITHUB_TOKEN": "do-not-leak"},
                clear=False,
            ),
            patch.object(
                check_open_prs.subprocess,
                "run",
                side_effect=responses,
            ) as git,
        ):
            checkout = Path(temporary) / "checkout"
            self.assertEqual(
                check_open_prs.clone_pr_data(
                    "owner/repository",
                    "b" * 40,
                    "c" * 40,
                    checkout,
                ),
                [],
            )
            self.assertEqual(
                (checkout / "README.md").read_text(
                    encoding="utf-8"
                ),
                "raw content\n",
            )
        commands = [
            invocation.args[0]
            for invocation in git.call_args_list
        ]
        self.assertIn("--no-checkout", commands[0])
        self.assertFalse(
            any("checkout" in command for command in commands)
        )
        for invocation in git.call_args_list:
            self.assertNotIn(
                "GITHUB_TOKEN",
                invocation.kwargs["env"],
            )

    def test_clone_rejects_a_symlink_before_materialization(
        self,
    ) -> None:
        oid = "d" * 40
        responses = [
            process(),
            process(),
            process(),
            process(
                output=(
                    f"120000 blob {oid}\tlink\0"
                ).encode("utf-8")
            ),
        ]
        with (
            tempfile.TemporaryDirectory() as temporary,
            patch.object(
                check_open_prs.shutil,
                "which",
                return_value="C:" + chr(92) + "git.exe",
            ),
            patch.object(
                check_open_prs.subprocess,
                "run",
                side_effect=responses,
            ) as git,
        ):
            problems = check_open_prs.clone_pr_data(
                "owner/repository",
                "b" * 40,
                "c" * 40,
                Path(temporary) / "checkout",
            )
        self.assertTrue(
            any("symbolic link" in item for item in problems)
        )
        self.assertEqual(git.call_count, 4)


if __name__ == "__main__":
    unittest.main()
