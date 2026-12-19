from __future__ import annotations

import copy
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from tools.github.verify import (  # noqa: E402
    ReadOnlyGitHub,
    load_baseline,
    verify_snapshot,
)


def passing_snapshot(baseline: dict, slug: str) -> dict:
    user_id = 7
    repository = copy.deepcopy(baseline["repository"])
    repository.update(
        {
            "full_name": slug,
            "visibility": "public",
            "private": False,
            "default_branch": "main",
            "license": {"spdx_id": "MIT"},
            "security_and_analysis": {
                "secret_scanning": {"status": "enabled"},
                "secret_scanning_push_protection": {"status": "enabled"},
            },
        }
    )
    rulesets = copy.deepcopy(baseline["rulesets"])
    for ruleset in rulesets:
        ruleset.update({"source_type": "Repository", "source": slug})
    environments = []
    for wanted in baseline["environments"]:
        protection_rules = [{"type": "branch_policy"}]
        if wanted["reviewers"]:
            protection_rules.append(
                {
                    "type": "required_reviewers",
                    "reviewers": [{"reviewer": {"id": user_id}}],
                    "prevent_self_review": False,
                }
            )
        detail = {
            "name": wanted["name"],
            "deployment_branch_policy": {
                "protected_branches": False,
                "custom_branch_policies": True,
            },
            "protection_rules": protection_rules,
        }
        if "can_admins_bypass" in wanted:
            detail["can_admins_bypass"] = wanted["can_admins_bypass"]
        environments.append(
            {
                "detail": detail,
                "policies": {
                    "branch_policies": copy.deepcopy(wanted["branches"])
                },
                "secrets": {
                    "total_count": len(wanted["secret_names"]),
                    "secrets": [
                        {"name": name}
                        for name in wanted["secret_names"]
                    ],
                },
                "variables": {
                    "total_count": len(wanted["variable_names"]),
                    "variables": [
                        {"name": name}
                        for name in wanted["variable_names"]
                    ],
                },
                "custom_rules": {
                    "custom_deployment_protection_rules": []
                },
            }
        )
    return {
        "repository": repository,
        "user": {"id": user_id},
        "rulesets": rulesets,
        "effective_main": copy.deepcopy(
            next(
                item["rules"]
                for item in rulesets
                if item["name"] == "main"
            )
        ),
        "actions": copy.deepcopy(baseline["actions"]),
        "security": {
            "reporting": {"enabled": True},
            "alerts": True,
            "fixes": {"enabled": True, "paused": False},
        },
        "environments": environments,
        "pages": copy.deepcopy(baseline["pages"]),
        "repository_secrets": {"total_count": 0},
        "repository_variables": {"total_count": 0},
        "slug": slug,
    }


class SettingsVerifierTests(unittest.TestCase):
    def setUp(self) -> None:
        self.baseline = load_baseline()
        self.slug = "owner/repository"

    def test_readers_issue_only_get_requests(self) -> None:
        api = ReadOnlyGitHub()
        response = subprocess.CompletedProcess([], 0, '{"ok": true}', "")
        with patch.object(api, "run", return_value=response) as run:
            self.assertEqual(api.json("repos/owner/repository"), {"ok": True})
        arguments = run.call_args.args[0]
        self.assertEqual(
            arguments[arguments.index("--method") + 1],
            "GET",
        )
        with patch("tools.github.verify.subprocess.run", return_value=response) as run:
            self.assertTrue(api.status("repos/owner/repository/vulnerability-alerts"))
        arguments = run.call_args.args[0]
        self.assertEqual(
            arguments[arguments.index("--method") + 1],
            "GET",
        )

    def test_synthetic_live_snapshot_matches_baseline(self) -> None:
        findings = verify_snapshot(
            self.baseline,
            passing_snapshot(self.baseline, self.slug),
        )
        self.assertTrue(
            all(not items for items in findings.values()),
            findings,
        )

    def test_required_status_check_drift_is_reported(self) -> None:
        snapshot = passing_snapshot(self.baseline, self.slug)
        main = next(
            item for item in snapshot["rulesets"] if item["name"] == "main"
        )
        required = next(
            rule
            for rule in main["rules"]
            if rule["type"] == "required_status_checks"
        )
        required["parameters"]["required_status_checks"][0][
            "integration_id"
        ] = 1
        findings = verify_snapshot(self.baseline, snapshot)
        self.assertIn("main rules", findings["rulesets"])

    def test_actions_and_environment_drift_are_reported(self) -> None:
        snapshot = passing_snapshot(self.baseline, self.slug)
        snapshot["actions"]["permissions"]["sha_pinning_required"] = False
        snapshot["actions"]["selected"]["patterns_allowed"] = []
        runtime = next(
            item
            for item in snapshot["environments"]
            if item["detail"]["name"] == "runtime"
        )
        runtime["secrets"]["secrets"].pop()
        runtime["secrets"]["total_count"] -= 1
        release = next(
            item
            for item in snapshot["environments"]
            if item["detail"]["name"] == "release"
        )
        release["policies"]["branch_policies"].append(
            {"name": "unexpected", "type": "branch"}
        )
        findings = verify_snapshot(self.baseline, snapshot)
        self.assertIn(
            "permissions sha_pinning_required",
            findings["actions"],
        )
        self.assertIn("selected patterns_allowed", findings["actions"])
        self.assertIn("runtime secrets", findings["environments"])
        self.assertIn("release branch policy", findings["environments"])


if __name__ == "__main__":
    unittest.main()
