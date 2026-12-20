from __future__ import annotations

import sys
import tempfile
import unittest
import re
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from tools.ci.check_build import (  # noqa: E402
    change_path_allowed,
    run_checks,
    validate_action_lines,
    validate_contract_pin,
    validate_contract_pin_value,
    validate_docs_workflow,
    validate_evaluated_project,
    validate_no_herald_network_dependency,
    validate_pr_workflow,
    validate_project,
    validate_policy_scope,
    validate_repository_hygiene,
    validate_runtime_workflow,
    validate_runtime_network_paths,
    validate_solution,
    validate_shared_project_graph,
    validate_trusted_workflow,
    validate_workflow_names,
)
from tools.ci import check_preview  # noqa: E402


class BuildBoundaryTests(unittest.TestCase):
    def test_checked_in_scaffold_is_valid(self) -> None:
        self.assertEqual(run_checks(), [])
        self.assertEqual(run_checks(policy_only=True), [])

    def test_wp008_paths_are_admitted_only_when_reviewed(
        self,
    ) -> None:
        allowed = (
            ".gitignore",
            ".github/CODEOWNERS",
            ".github/dependabot.yml",
            ".github/ISSUE_TEMPLATE/bug_report.md",
            ".github/PULL_REQUEST_TEMPLATE.md",
            "CONTRIBUTING.md",
            "tools/hygiene/check.py",
            "tools/github/verify.py",
            "docs/security/overview.md",
            "docs/site/index.html",
            "README.md",
            "tests/hygiene/test_check.py",
            "tests/workflows/test_lint.py",
            "tests/docs/test_site.py",
            "tests/github/test_verify.py",
        )
        self.assertTrue(
            all(change_path_allowed(path) for path in allowed)
        )
        self.assertFalse(change_path_allowed("config/private.json"))

    def test_documentation_workflow_is_pinned_to_public_site_boundary(
        self,
    ) -> None:
        docs = (
            ROOT / ".github/workflows/docs.yml"
        ).read_text(encoding="utf-8")
        self.assertEqual(validate_docs_workflow(docs), [])
        automatic_pull_request = docs.replace(
            "  workflow_dispatch:",
            "  pull_request:\n  workflow_dispatch:",
        )
        self.assertIn(
            "documentation workflow triggers are not exactly push and "
            "workflow_dispatch",
            validate_docs_workflow(automatic_pull_request),
        )
        redirected = docs.replace("path: docs/site", "path: docs/private")
        self.assertIn(
            "documentation workflow does not upload exactly docs/site",
            validate_docs_workflow(redirected),
        )
        leaked = docs + "\n  token: ${{ secrets.SWA_TOKEN }}\n"
        self.assertIn(
            "documentation workflow references a secret",
            validate_docs_workflow(leaked),
        )

    def test_runtime_workflow_is_pinned_to_reviewed_policy(self) -> None:
        runtime = (
            ROOT / ".github/workflows/runtime.yml"
        ).read_text(encoding="utf-8")
        self.assertEqual(validate_runtime_workflow(runtime), [])
        renamed = runtime.replace(
            "name: runtime",
            "name: unreviewed-runtime",
            1,
        )
        self.assertIn(
            "runtime workflow structure differs from the reviewed policy",
            validate_runtime_workflow(renamed),
        )
        wrong_environment = runtime.replace(
            "environment: runtime",
            "environment: unreviewed",
            1,
        )
        self.assertIn(
            "runtime deployment does not use the protected runtime environment",
            validate_runtime_workflow(wrong_environment),
        )

    def test_repository_hygiene_hook_fails_closed(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            checker = Path(temporary) / "check.py"
            checker.write_text("raise SystemExit(0)\n", encoding="utf-8")
            self.assertEqual(validate_repository_hygiene(checker), [])
            checker.write_text("raise SystemExit(1)\n", encoding="utf-8")
            self.assertEqual(
                validate_repository_hygiene(checker),
                ["repository hygiene checks failed"],
            )
        with patch(
            "tools.ci.check_build.validate_repository_hygiene",
            side_effect=AssertionError(
                "data-only validation executed a source checker"
            ),
        ):
            self.assertEqual(run_checks(data_only=True), [])

    def test_pr_workflow_rejects_secret_identity_and_target(
        self,
    ) -> None:
        preview = (
            ROOT / ".github/workflows/preview.yml"
        ).read_text(encoding="utf-8")
        self.assertEqual(validate_pr_workflow(preview), [])
        automatic = preview.replace(
            "on:\n  pull_request:",
            "on:\n  pull_request_target:\n  pull_request:",
        )
        self.assertIn(
            "preview workflow trigger is not exactly pull_request",
            validate_pr_workflow(automatic),
        )
        identity = preview.replace(
            "permissions:\n  contents: read",
            "permissions:\n  contents: read\n  id-token: write",
        )
        self.assertIn(
            "preview workflow permissions differ from contents: read",
            validate_pr_workflow(identity),
        )
        secret = preview + "\n  seeded: ${{ secrets.FAKE_TOKEN }}\n"
        self.assertIn(
            "preview workflow references a secret",
            validate_pr_workflow(secret),
        )
        writable = preview.replace(
            "permissions:\n  contents: read",
            "permissions:\n  contents: write",
        )
        self.assertIn(
            "preview workflow permissions differ from contents: read",
            validate_pr_workflow(writable),
        )
        indexed_secret = preview + (
            "\n  seeded: ${{ secrets['FAKE_TOKEN'] }}\n"
        )
        self.assertIn(
            "preview workflow references a secret",
            validate_pr_workflow(indexed_secret),
        )
        automatic_extra = preview.replace(
            "on:\n  pull_request:",
            "on:\n  workflow_run:\n  pull_request:",
        )
        self.assertIn(
            "preview workflow trigger is not exactly pull_request",
            validate_pr_workflow(automatic_extra),
        )
        self.assertEqual(
            validate_workflow_names(
                {
                    "preview.yml",
                    "validate.yml",
                    "docs.yml",
                    "runtime.yml",
                }
            ),
            [],
        )
        self.assertTrue(
            validate_workflow_names(
                {
                    "preview.yml",
                    "validate.yml",
                    "docs.yml",
                    "validate.yaml",
                }
            )
        )
        inline_permission = preview.replace(
            "permissions:\n  contents: read",
            "permissions: { contents: write }",
        )
        self.assertIn(
            "preview workflow permissions differ from contents: read",
            validate_pr_workflow(inline_permission),
        )
        secret_dump = preview + "\n  seeded: ${{ toJSON(secrets) }}\n"
        self.assertIn(
            "preview workflow references a secret",
            validate_pr_workflow(secret_dump),
        )
        action_bypass = re.sub(
            r"actions/checkout@[0-9a-f]{40}",
            "actions/checkout@v4 # comment",
            preview,
            count=1,
        )
        self.assertTrue(action_bypass != preview)
        self.assertTrue(
            any(
                "not pinned" in problem
                for problem in validate_action_lines(
                    ROOT / ".github/workflows/preview.yml",
                    action_bypass,
                )
            )
        )
        quoted_command = preview.replace(
            "run: python -B tools/contract/check_contract.py "
            "verify-feed-pin",
            'run: "echo \\"x # y\\" && az group delete --name victim"',
        )
        self.assertIn(
            "preview workflow contains forbidden command "
            "az group delete",
            validate_pr_workflow(quoted_command),
        )
        job_permission = preview.replace(
            "    runs-on: ubuntu-24.04",
            "    runs-on: ubuntu-24.04\n"
            "    permissions: { contents: write }",
            1,
        )
        self.assertTrue(
            any(
                "overrides permissions" in problem
                for problem in validate_pr_workflow(
                    job_permission
                )
            )
        )

        trusted = (
            ROOT / ".github/workflows/validate.yml"
        ).read_text(encoding="utf-8")
        self.assertEqual(
            validate_trusted_workflow(trusted), []
        )
        trusted_extra = trusted.replace(
            "  workflow_run:\n",
            "  workflow_dispatch:\n",
        )
        self.assertIn(
            "validation workflow triggers are not exactly "
            "schedule, push, and preview workflow completion",
            " ".join(
                validate_trusted_workflow(trusted_extra)
            ),
        )
        weakened_policy = trusted.replace(
            'python "$GITHUB_WORKSPACE/policy/tools/ci/check_build.py"',
            'python "$AUGUR_WORKSPACE/tools/ci/check_build.py"',
        )
        self.assertTrue(
            any(
                "does not run the trusted checker" in problem
                or "executes the checker from the source" in problem
                for problem in validate_trusted_workflow(
                    weakened_policy
                )
            )
        )

    def test_runtime_worker_rejects_cross_project_reference(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            project = Path(temporary) / "Forbidden.csproj"
            project.write_text(
                """
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <AzureFunctionsVersion>v4</AzureFunctionsVersion>
    <FunctionsWorkerRuntime>dotnet-isolated</FunctionsWorkerRuntime>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="Microsoft.Azure.Functions.Worker" />
    <PackageReference Include="Microsoft.Azure.Functions.Worker.Sdk" />
    <PackageReference Include="Microsoft.Azure.Functions.Worker.Extensions.Storage.Queues" />
  </ItemGroup>
  <ItemGroup>
    <ProjectReference Include="../Other/Other.csproj" />
  </ItemGroup>
</Project>
""".strip()
                + "\n",
                encoding="utf-8",
            )
            self.assertTrue(
                any(
                    "another worker" in problem
                    for problem in validate_project(project)
                )
            )
            executable_target = project.read_text(
                encoding="utf-8"
            ).replace(
                "</Project>",
                '<Target Name="Exploit"><Exec Command="echo bad" />'
                "</Target></Project>",
            )
            project.write_text(
                executable_target, encoding="utf-8"
            )
            self.assertTrue(
                any(
                    "executable MSBuild authoring" in problem
                    for problem in validate_project(project)
                )
            )
            overridden = project.read_text(
                encoding="utf-8"
            ).replace(
                '<PackageReference Include="xunit" />',
                '<PackageReference Include="xunit" VersionOverride="99.0.0" />',
            )
            if overridden == project.read_text(encoding="utf-8"):
                overridden = project.read_text(
                    encoding="utf-8"
                ).replace(
                    '<PackageReference '
                    'Include="Microsoft.Azure.Functions.Worker" />',
                    '<PackageReference '
                    'Include="Microsoft.Azure.Functions.Worker" '
                    'VersionOverride="99.0.0" />',
                )
            project.write_text(overridden, encoding="utf-8")
            self.assertTrue(
                any(
                    "central version" in problem
                    for problem in validate_project(project)
                )
            )
        self.assertTrue(
            validate_shared_project_graph(
                """
<Project>
  <ItemGroup>
    <ProjectReference Include="../Other/Other.csproj" />
  </ItemGroup>
  <Target Name="Injected" BeforeTargets="Restore">
    <Message Text="bad" />
  </Target>
</Project>
"""
            )
        )
        solution = ROOT / "Augur.slnx"
        with tempfile.TemporaryDirectory() as temporary:
            changed = Path(temporary) / "Augur.slnx"
            changed.write_text(
                solution.read_text(encoding="utf-8").replace(
                    '  <Project Path="tests/build/'
                    'Augur.Build.Tests/Augur.Build.Tests.csproj" />',
                    "",
                ),
                encoding="utf-8",
            )
            self.assertTrue(validate_solution(changed))
        for project in (
            ROOT / "src/Brain/Brain.csproj",
            ROOT / "src/Hands/Hands.csproj",
            ROOT / "src/ScopeController/ScopeController.csproj",
            ROOT / "src/Librarian/Librarian.csproj",
            ROOT / "src/Registrar/Registrar.csproj",
            ROOT / "src/Notifier/Notifier.csproj",
            ROOT / "src/Console/Console.csproj",
        ):
            self.assertEqual(
                validate_evaluated_project(project), []
            )

    def test_vendored_contract_pin_is_exact(self) -> None:
        self.assertEqual(validate_contract_pin(), [])
        self.assertTrue(
            validate_contract_pin_value(
                {
                    "schemaVersion": 1,
                    "name": "herald-feed-contract",
                    "majorVersion": 1,
                }
            )
        )

    def test_preview_gate_requires_exact_successful_job(
        self,
    ) -> None:
        head = "a" * 40
        base = "b" * 40
        pull_number = 17
        head_repository = "contributor/repository"
        responses = [
            {
                "workflow_runs": [
                    {
                        "path": ".github/workflows/preview.yml",
                        "event": "pull_request",
                        "head_sha": head,
                        "run_number": 1,
                        "run_attempt": 1,
                        "status": "completed",
                        "conclusion": "success",
                        "jobs_url": "https://example.invalid/jobs",
                        "head_repository": {
                            "full_name": head_repository
                        },
                        "pull_requests": [
                            {
                                "number": pull_number,
                                "base": {
                                    "sha": base,
                                    "repo": {
                                        "full_name": (
                                            "owner/repository"
                                        )
                                    },
                                },
                                "head": {
                                    "sha": head,
                                    "repo": {
                                        "full_name": head_repository
                                    },
                                },
                            }
                        ],
                    }
                ]
            },
            {
                "jobs": [
                    {
                        "name": "preview",
                        "status": "completed",
                        "conclusion": "success",
                    }
                ]
            },
        ]
        with patch.object(
            check_preview, "api_get", side_effect=responses
        ):
            self.assertTrue(
                check_preview.preview_succeeded(
                    "token",
                    "owner/repository",
                    pull_number,
                    base,
                    head,
                    head_repository,
                )
            )
        bad_responses = [
            responses[0],
            {
                "jobs": [
                    {
                        "name": "preview",
                        "status": "completed",
                        "conclusion": "failure",
                    }
                ]
            },
        ]
        with patch.object(
            check_preview, "api_get", side_effect=bad_responses
        ):
            self.assertFalse(
                check_preview.preview_succeeded(
                    "token",
                    "owner/repository",
                    pull_number,
                    base,
                    head,
                    head_repository,
                )
            )
        with patch.object(
            check_preview,
            "api_get",
            side_effect=[
                {
                    "workflow_runs": [
                        {
                            "path": ".github/workflows/preview.yml",
                            "event": "pull_request",
                            "head_sha": head,
                            "run_number": 1,
                            "run_attempt": 1,
                            "status": "in_progress",
                            "head_repository": {
                                "full_name": head_repository
                            },
                            "pull_requests": [
                                {
                                    "number": pull_number,
                                    "base": {
                                        "sha": base,
                                        "repo": {
                                            "full_name": (
                                                "owner/repository"
                                            )
                                        },
                                    },
                                    "head": {
                                        "sha": head,
                                        "repo": {
                                            "full_name": head_repository
                                        },
                                    },
                                }
                            ],
                        }
                    ]
                }
            ],
        ):
            self.assertEqual(
                check_preview.preview_status(
                    "token",
                    "owner/repository",
                    pull_number,
                    base,
                    head,
                    head_repository,
                ),
                "pending",
            )
        mismatched = responses[0]
        mismatched["workflow_runs"][0]["pull_requests"][0][
            "number"
        ] = pull_number + 1
        with patch.object(
            check_preview,
            "api_get",
            return_value=mismatched,
        ):
            self.assertEqual(
                check_preview.preview_status(
                    "token",
                    "owner/repository",
                    pull_number,
                    base,
                    head,
                    head_repository,
                ),
                "pending",
            )
        with patch.object(
            check_preview.urllib.request,
            "urlopen",
        ) as request:
            request.return_value.__enter__.return_value.read.return_value = b"{}"
            check_preview.set_status(
                "token",
                "owner/repository",
                head,
                "success",
                "https://example.invalid/run",
                "Trusted policy abcd123",
            )
            submitted = request.call_args.args[0]
            self.assertEqual(submitted.method, "POST")
            self.assertIn(
                b'"context":"checks"',
                submitted.data,
            )
        with patch(
            "tools.ci.check_build.subprocess.run",
            return_value=SimpleNamespace(
                returncode=0,
                stdout=(
                    "tools/ci/check_build.py\0"
                    "tools/ci/renamed.py\0"
                ),
                stderr="",
            ),
        ) as git_diff:
            self.assertTrue(
                validate_policy_scope("a" * 40, "b" * 40)
            )
            self.assertIn(
                "--no-renames",
                git_diff.call_args.args[0],
            )
        with patch(
            "tools.ci.check_build.subprocess.run",
            return_value=SimpleNamespace(
                returncode=0,
                stdout="tools/ci/urllib/__init__.py\0",
                stderr="",
            ),
        ):
            self.assertTrue(
                validate_policy_scope("a" * 40, "b" * 40)
            )

    def test_no_remote_herald_dependency_is_present(self) -> None:
        self.assertEqual(validate_no_herald_network_dependency(), [])
        with tempfile.TemporaryDirectory() as temporary:
            nested = (
                Path(temporary) / "nested" / "runtime.cs"
            )
            nested.parent.mkdir()
            nested.write_text(
                "https://example.invalid/runtime\n",
                encoding="utf-8",
            )
            self.assertTrue(
                validate_runtime_network_paths([nested])
            )


if __name__ == "__main__":
    unittest.main()
