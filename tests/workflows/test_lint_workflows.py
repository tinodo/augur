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
RUNTIME = (ROOT / ".github/workflows/runtime.yml").read_text(
    encoding="utf-8"
)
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

    def test_runtime_privilege_is_limited_to_its_deploy_job(self) -> None:
        self.assertEqual(self.lint(RUNTIME, "runtime.yml"), [])
        copied = self.lint(RUNTIME, "copied-runtime.yml")
        self.assertIn(
            "cloud login is outside the reviewed runtime workflow",
            copied,
        )
        self.assertTrue(
            any("id-token" in item for item in copied)
        )

        build_identity = RUNTIME.replace(
            "  build:\n",
            "  build:\n"
            "    permissions:\n"
            "      id-token: write\n",
            1,
        )
        self.assertTrue(
            any(
                "id-token" in item
                for item in self.lint(build_identity, "runtime.yml")
            )
        )
        secret = (
            "${{"
            + " secrets."
            + "AZURE_"
            + "CLIENT_ID"
            + " }}"
        )
        build_secret = RUNTIME.replace(
            "\n  deploy:",
            '\n      - run: echo "' + secret + '"\n  deploy:',
            1,
        )
        self.assertIn(
            "runtime build job references a secret",
            self.lint(build_secret, "runtime.yml"),
        )

    def test_public_deployment_workflow_and_leaks_fail(
        self,
    ) -> None:
        deployment = PREVIEW.replace(
            "name: preview", "name: deployment"
        )
        self.assertIn(
            "public cloud deployment workflows are forbidden",
            self.lint(deployment, "deploy.yml"),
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


if __name__ == "__main__":
    unittest.main()
