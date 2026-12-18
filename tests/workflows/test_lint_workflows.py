from __future__ import annotations

import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from tools.hygiene.lint_workflows import (  # noqa: E402
    lint_repository,
    lint_workflow,
)


PIN = "a" * 40
PREVIEW = f"""name: preview
on:
  pull_request:

permissions:
  contents: read

jobs:
  build:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@{PIN}
        with:
          persist-credentials: false
"""


class WorkflowLinterTests(unittest.TestCase):
    def lint(self, text: str, name: str = "preview.yml") -> list[str]:
        return lint_workflow(Path(name), text)

    def test_checked_in_workflows_pass(self) -> None:
        self.assertEqual(lint_repository(ROOT), [])

    def test_pull_request_target_and_secrets_fail(self) -> None:
        target = PREVIEW.replace("pull_request:", "pull_request_target:")
        self.assertIn(
            "workflow uses pull_request_target",
            self.lint(target),
        )
        secret = PREVIEW + "\n      - run: echo \"${{ secrets.FAKE }}\"\n"
        self.assertTrue(
            any("secret" in item for item in self.lint(secret))
        )

    def test_privileged_workflow_run_checkout_fails(self) -> None:
        workflow = f"""name: validate
on:
  workflow_run:

permissions:
  contents: write

jobs:
  poll:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@{PIN}
        with:
          ref: ${{{{ github.event.workflow_run.head_sha }}}}
"""
        self.assertIn(
            "workflow_run checks out or executes untrusted PR code",
            self.lint(workflow, "validate.yml"),
        )

    def test_action_runner_and_identity_pins_fail(self) -> None:
        action = PREVIEW.replace(
            f"actions/checkout@{PIN}",
            "actions/checkout@v4",
        )
        self.assertTrue(
            any("full commit SHA" in item for item in self.lint(action))
        )
        runner = PREVIEW.replace("ubuntu-24.04", "self-hosted")
        self.assertTrue(
            any("standard public runner" in item for item in self.lint(runner))
        )
        identity = PREVIEW.replace(
            "  contents: read",
            "  contents: read\n  id-token: write",
        )
        self.assertTrue(
            any("id-token" in item for item in self.lint(identity))
        )

    def test_deploy_trigger_legacy_prefix_and_leaks_fail(
        self,
    ) -> None:
        deploy = (
            ROOT / ".github/workflows/deploy.yml"
        ).read_text(encoding="utf-8")
        automatic = deploy.replace(
            "  workflow_dispatch:",
            "  workflow_dispatch:\n  push:",
        )
        self.assertTrue(
            any(
                "not exactly workflow_dispatch" in item
                for item in self.lint(automatic, "deploy.yml")
            )
        )
        legacy = PREVIEW + "\n      - run: echo ap-legacy\n"
        self.assertIn(
            "legacy ap- prefix is present",
            self.lint(legacy),
        )
        leaked = PREVIEW + (
            "\n      - run: echo \"$AZURE_SUBSCRIPTION_ID\"\n"
        )
        self.assertTrue(
            any("identifier" in item for item in self.lint(leaked))
        )
        artifact = PREVIEW + f"""
      - uses: actions/upload-artifact@{PIN}
        with:
          name: evidence
          path: ${{{{ env.AZURE_CLIENT_ID }}}}
"""
        self.assertTrue(
            any("artifact path" in item for item in self.lint(artifact))
        )

    def test_deploy_binding_requires_inputs_and_exact_commit(
        self,
    ) -> None:
        deploy = (
            ROOT / ".github/workflows/deploy.yml"
        ).read_text(encoding="utf-8")
        self.assertEqual(self.lint(deploy, "deploy.yml"), [])
        without_sha = deploy.replace(
            "          printf '%s\\n' \"$EXPECTED_COMMIT\" | "
            "grep -Eq '^[0-9a-f]{40}$'\n",
            "",
        )
        self.assertIn(
            "deploy workflow accepts a non-canonical commit",
            self.lint(without_sha, "deploy.yml"),
        )
        without_compiled_digest = deploy.replace(
            "compiled_template_sha256",
            "unreviewed_compiled_digest",
        )
        self.assertIn(
            "deploy workflow is missing binding: "
            "compiled_template_sha256",
            self.lint(without_compiled_digest, "deploy.yml"),
        )
        without_log_extension = deploy.replace(
            "az extension add --name log-analytics --version 1.0.0b3",
            "az extension add --name log-analytics",
            1,
        )
        self.assertIn(
            "deploy workflow is missing binding: "
            "az extension add --name log-analytics --version 1.0.0b3",
            self.lint(without_log_extension, "deploy.yml"),
        )
        without_queue_sender = deploy.replace(
            "Storage Queue Data Message Sender",
            "Storage Queue Data Reader",
            1,
        )
        self.assertIn(
            "deploy workflow is missing binding: "
            "Storage Queue Data Message Sender",
            self.lint(without_queue_sender, "deploy.yml"),
        )
        without_runtime_role_binding = deploy.replace(
            'storageBlobDataOwnerRoleId="$STORAGE_BLOB_DATA_OWNER_ROLE_ID"',
            'unboundRoleId="$STORAGE_BLOB_DATA_OWNER_ROLE_ID"',
            1,
        )
        self.assertIn(
            'deploy workflow is missing binding: '
            'storageBlobDataOwnerRoleId="$STORAGE_BLOB_DATA_OWNER_ROLE_ID"',
            self.lint(without_runtime_role_binding, "deploy.yml"),
        )
        direct_bicep = deploy.replace(
            "--template-file artifacts/flex-proof/flex-proof-template.json",
            "--template-file iac/proof/flex/main.bicep",
            1,
        )
        self.assertIn(
            "deploy OIDC job executes build input: "
            "--template-file iac/proof/flex/main.bicep",
            self.lint(direct_bicep, "deploy.yml"),
        )
        client_lookup = deploy.replace(
            '--assignee-object-id "$IDENTITY_PRINCIPAL_ID"',
            '--assignee "$AZURE_CLIENT_ID"',
            1,
        )
        self.assertIn(
            "deploy workflow resolves RBAC through Microsoft Graph",
            self.lint(client_lookup, "deploy.yml"),
        )
        unchecked_collision = deploy.replace(
            'test "$(jq \'length\' <<<"$matches")" -le 1',
            "true # collision count skipped",
            1,
        )
        self.assertIn(
            "deploy workflow does not preflight exact proof identity "
            "and resource collisions",
            self.lint(unchecked_collision, "deploy.yml"),
        )
        case_sensitive_type = deploy.replace(
            'test "${actual_type,,}" = "${resource_type,,}"',
            'test "$actual_type" = "$resource_type"',
            1,
        )
        self.assertIn(
            "deploy workflow does not preflight exact proof identity "
            "and resource collisions",
            self.lint(case_sensitive_type, "deploy.yml"),
        )


if __name__ == "__main__":
    unittest.main()
