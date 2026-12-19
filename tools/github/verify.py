#!/usr/bin/env python3
"""Read-only verification of the pinned public repository settings."""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any


SCRIPT = Path(__file__).resolve()
ROOT = SCRIPT.parents[2]
BASELINE = SCRIPT.with_name("baseline.json")
API_VERSION = "2026-03-10"


class VerificationError(RuntimeError):
    pass


def selected_action_patterns(actions: dict[str, Any]) -> list[str]:
    selected = actions.get("selected")
    pins = actions.get("selected_action_pins")
    if (
        not isinstance(selected, dict)
        or selected.get("patterns_allowed") != []
        or not isinstance(pins, list)
        or not pins
    ):
        raise VerificationError("The selected-action baseline is incomplete.")
    patterns: list[str] = []
    for pin in pins:
        if (
            not isinstance(pin, dict)
            or set(pin) != {"owner", "name", "commit"}
            or not isinstance(pin["owner"], str)
            or not isinstance(pin["name"], str)
            or not isinstance(pin["commit"], str)
            or re.fullmatch(
                r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?",
                pin["owner"],
            )
            is None
            or re.fullmatch(r"[A-Za-z0-9_.-]+", pin["name"]) is None
            or re.fullmatch(r"[0-9a-f]{40}", pin["commit"]) is None
        ):
            raise VerificationError("The selected-action pin is invalid.")
        patterns.append(
            pin["owner"] + "/" + pin["name"] + "@" + pin["commit"]
        )
    if len(patterns) != len(set(patterns)):
        raise VerificationError("The selected-action baseline is duplicated.")
    return sorted(patterns)


class ReadOnlyGitHub:
    def run(self, arguments: list[str]) -> subprocess.CompletedProcess[str]:
        completed = subprocess.run(
            ["gh", *arguments],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        if completed.returncode != 0:
            raise VerificationError("A required GitHub read failed.")
        return completed

    def json(self, endpoint: str) -> Any:
        completed = self.run(
            [
                "api",
                endpoint,
                "--method",
                "GET",
                "-H",
                "Accept: application/vnd.github+json",
                "-H",
                f"X-GitHub-Api-Version: {API_VERSION}",
            ]
        )
        try:
            return json.loads(completed.stdout)
        except json.JSONDecodeError as error:
            raise VerificationError(
                "GitHub returned invalid JSON for a settings read."
            ) from error

    def status(self, endpoint: str) -> bool:
        completed = subprocess.run(
            [
                "gh",
                "api",
                endpoint,
                "--method",
                "GET",
                "--silent",
                "-H",
                "Accept: application/vnd.github+json",
                "-H",
                f"X-GitHub-Api-Version: {API_VERSION}",
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        return completed.returncode == 0

    def repository_slug(self) -> str:
        completed = self.run(
            [
                "repo",
                "view",
                "--json",
                "nameWithOwner",
                "--jq",
                ".nameWithOwner",
            ]
        )
        slug = completed.stdout.strip()
        if re.fullmatch(r"[^/\s]+/[^/\s]+", slug) is None:
            raise VerificationError("The current repository identity is invalid.")
        return slug


def load_baseline(path: Path = BASELINE) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise VerificationError("The settings baseline is unavailable.") from error
    if value.get("schema_version") != 1:
        raise VerificationError("The settings baseline schema is unsupported.")
    actions = value.get("actions")
    if not isinstance(actions, dict):
        raise VerificationError("The settings baseline has no Actions policy.")
    actions["selected"]["patterns_allowed"] = selected_action_patterns(actions)
    return value


def collect_snapshot(
    api: ReadOnlyGitHub,
    slug: str,
) -> dict[str, Any]:
    repository = api.json(f"repos/{slug}")
    user = api.json("user")
    ruleset_summaries = api.json(
        f"repos/{slug}/rulesets?includes_parents=false"
    )
    if not isinstance(ruleset_summaries, list):
        raise VerificationError("GitHub returned an invalid ruleset inventory.")
    rulesets = [
        api.json(f"repos/{slug}/rulesets/{summary['id']}")
        for summary in ruleset_summaries
    ]
    environment_inventory = api.json(
        f"repos/{slug}/environments?per_page=100"
    )
    if not isinstance(
        environment_inventory.get("environments"),
        list,
    ):
        raise VerificationError("GitHub returned an invalid environment inventory.")
    environments: list[dict[str, Any]] = []
    for item in environment_inventory["environments"]:
        name = item.get("name")
        if not isinstance(name, str):
            raise VerificationError("GitHub returned an invalid environment.")
        environments.append(
            {
                "detail": api.json(f"repos/{slug}/environments/{name}"),
                "policies": api.json(
                    f"repos/{slug}/environments/{name}/"
                    "deployment-branch-policies?per_page=100"
                ),
                "secrets": api.json(
                    f"repos/{slug}/environments/{name}/secrets"
                ),
                "variables": api.json(
                    f"repos/{slug}/environments/{name}/variables"
                ),
                "custom_rules": api.json(
                    f"repos/{slug}/environments/{name}/"
                    "deployment_protection_rules?per_page=100"
                ),
            }
        )
    permissions = f"repos/{slug}/actions/permissions"
    return {
        "repository": repository,
        "user": user,
        "rulesets": rulesets,
        "effective_main": api.json(
            f"repos/{slug}/rules/branches/main?per_page=100"
        ),
        "actions": {
            "permissions": api.json(permissions),
            "selected": api.json(f"{permissions}/selected-actions"),
            "workflow": api.json(f"{permissions}/workflow"),
            "fork_approval": api.json(
                f"{permissions}/fork-pr-contributor-approval"
            ),
        },
        "security": {
            "reporting": api.json(
                f"repos/{slug}/private-vulnerability-reporting"
            ),
            "alerts": api.status(f"repos/{slug}/vulnerability-alerts"),
            "fixes": api.json(
                f"repos/{slug}/automated-security-fixes"
            ),
        },
        "environments": environments,
        "pages": api.json(f"repos/{slug}/pages"),
        "repository_secrets": api.json(
            f"repos/{slug}/actions/secrets"
        ),
        "repository_variables": api.json(
            f"repos/{slug}/actions/variables"
        ),
        "slug": slug,
    }


def compare_rule(actual: dict[str, Any], wanted: dict[str, Any]) -> bool:
    if actual.get("type") != wanted.get("type"):
        return False
    for key, expected in wanted.get("parameters", {}).items():
        if actual.get("parameters", {}).get(key) != expected:
            return False
    return True


def compare_rule_set(
    actual_rules: list[dict[str, Any]],
    wanted_rules: list[dict[str, Any]],
) -> bool:
    if len(actual_rules) != len(wanted_rules):
        return False
    actual_by_type = {
        rule.get("type"): rule for rule in actual_rules
    }
    return all(
        rule.get("type") in actual_by_type
        and compare_rule(actual_by_type[rule["type"]], rule)
        for rule in wanted_rules
    )


def verify_snapshot(
    baseline: dict[str, Any],
    snapshot: dict[str, Any],
) -> dict[str, list[str]]:
    findings = {
        name: []
        for name in (
            "repository",
            "rulesets",
            "actions",
            "security",
            "environments",
            "pages",
        )
    }
    repository = snapshot.get("repository", {})
    if (
        repository.get("full_name") != snapshot.get("slug")
        or repository.get("visibility") != "public"
        or repository.get("private") is not False
        or repository.get("default_branch") != "main"
        or repository.get("license", {}).get("spdx_id") != "MIT"
    ):
        findings["repository"].append("identity or default branch")
    for key, expected in baseline["repository"].items():
        if repository.get(key) is not expected:
            findings["repository"].append(key)
    actual_rulesets = snapshot.get("rulesets", [])
    actual_by_name = {
        item.get("name"): item for item in actual_rulesets
    }
    expected_names = {
        item["name"] for item in baseline["rulesets"]
    }
    if set(actual_by_name) != expected_names:
        findings["rulesets"].append("inventory")
    for wanted in baseline["rulesets"]:
        actual = actual_by_name.get(wanted["name"])
        if not isinstance(actual, dict):
            continue
        if (
            actual.get("source_type") != "Repository"
            or actual.get("source") != snapshot.get("slug")
        ):
            findings["rulesets"].append(f"{wanted['name']} scope")
        for key in ("target", "enforcement", "conditions"):
            if actual.get(key) != wanted[key]:
                findings["rulesets"].append(f"{wanted['name']} {key}")
        if actual.get("bypass_actors") != []:
            findings["rulesets"].append(f"{wanted['name']} bypass")
        if not compare_rule_set(
            actual.get("rules") or [],
            wanted["rules"],
        ):
            findings["rulesets"].append(f"{wanted['name']} rules")
    main = next(
        item for item in baseline["rulesets"] if item["name"] == "main"
    )
    if not compare_rule_set(
        snapshot.get("effective_main") or [],
        main["rules"],
    ):
        findings["rulesets"].append("effective main")
    actions = snapshot.get("actions", {})
    for group in ("permissions", "selected", "workflow"):
        actual_group = actions.get(group, {})
        for key, expected in baseline["actions"][group].items():
            actual = actual_group.get(key)
            if key == "patterns_allowed":
                actual = sorted(actual or [])
                expected = sorted(expected)
            if actual != expected:
                findings["actions"].append(f"{group} {key}")
    if (
        actions.get("fork_approval", {}).get("approval_policy")
        != baseline["actions"]["fork_approval"]["approval_policy"]
    ):
        findings["actions"].append("fork approval")
    security = snapshot.get("security", {})
    analysis = snapshot.get("repository", {}).get(
        "security_and_analysis",
        {},
    )
    for key in (
        "secret_scanning",
        "secret_scanning_push_protection",
    ):
        if analysis.get(key, {}).get("status") != "enabled":
            findings["security"].append(key)
    if security.get("reporting", {}).get("enabled") is not True:
        findings["security"].append("private vulnerability reporting")
    if security.get("alerts") is not True:
        findings["security"].append("Dependabot vulnerability alerts")
    if (
        security.get("fixes", {}).get("enabled") is not True
        or security.get("fixes", {}).get("paused") is not False
    ):
        findings["security"].append("Dependabot security fixes")
    if snapshot.get("repository_secrets", {}).get("total_count") != 0:
        findings["security"].append("repository secrets")
    if snapshot.get("repository_variables", {}).get("total_count") != 0:
        findings["security"].append("repository variables")
    actual_environments = snapshot.get("environments", [])
    actual_environment_by_name = {
        item["detail"].get("name").casefold(): item
        for item in actual_environments
        if isinstance(item.get("detail"), dict)
        and isinstance(item["detail"].get("name"), str)
    }
    expected_environment_names = {
        item["name"].casefold() for item in baseline["environments"]
    }
    if set(actual_environment_by_name) != expected_environment_names:
        findings["environments"].append("inventory")
    user_id = snapshot.get("user", {}).get("id")
    for wanted in baseline["environments"]:
        actual = actual_environment_by_name.get(wanted["name"].casefold())
        if actual is None:
            continue
        detail = actual.get("detail", {})
        if detail.get("deployment_branch_policy") != {
            "protected_branches": False,
            "custom_branch_policies": True,
        }:
            findings["environments"].append(
                f"{wanted['name']} deployment policy"
            )
        if "can_admins_bypass" in wanted and (
            detail.get("can_admins_bypass")
            is not wanted["can_admins_bypass"]
        ):
            findings["environments"].append(
                f"{wanted['name']} administrator bypass"
            )
        policies = actual.get("policies", {}).get(
            "branch_policies",
            [],
        )
        policy_pairs = sorted(
            [
                {"name": item.get("name"), "type": item.get("type")}
                for item in policies
                if isinstance(item, dict)
            ],
            key=lambda item: (item["type"], item["name"]),
        )
        wanted_pairs = sorted(
            wanted["branches"],
            key=lambda item: (item["type"], item["name"]),
        )
        if policy_pairs != wanted_pairs:
            findings["environments"].append(
                f"{wanted['name']} branch policy"
            )
        expected_types = {"branch_policy"}
        if wanted["reviewers"]:
            expected_types.add("required_reviewers")
        protection = detail.get("protection_rules") or []
        if (
            len(protection) != len(expected_types)
            or {item.get("type") for item in protection}
            != expected_types
        ):
            findings["environments"].append(
                f"{wanted['name']} protection types"
            )
        reviewers = [
            item
            for item in protection
            if item.get("type") == "required_reviewers"
        ]
        if wanted["reviewers"]:
            reviewer_ids = [
                item.get("reviewer", {}).get("id")
                for rule in reviewers
                for item in rule.get("reviewers", [])
            ]
            if reviewer_ids != [user_id] or any(
                rule.get("prevent_self_review") is not False
                for rule in reviewers
            ):
                findings["environments"].append(
                    f"{wanted['name']} reviewer"
                )
        elif reviewers:
            findings["environments"].append(
                f"{wanted['name']} unexpected reviewer"
            )
        if collection_names(actual.get("secrets"), "secrets") != set(
            wanted["secret_names"]
        ):
            findings["environments"].append(
                f"{wanted['name']} secrets"
            )
        if collection_names(actual.get("variables"), "variables") != set(
            wanted["variable_names"]
        ):
            findings["environments"].append(
                f"{wanted['name']} variables"
            )
        custom = actual.get("custom_rules", {}).get(
            "custom_deployment_protection_rules",
            [],
        )
        if custom:
            findings["environments"].append(
                f"{wanted['name']} custom rules"
            )
    for key in ("build_type", "https_enforced", "public"):
        if snapshot.get("pages", {}).get(key) != baseline["pages"][key]:
            findings["pages"].append(key)
    return {
        category: list(dict.fromkeys(items))
        for category, items in findings.items()
    }


def self_test() -> None:
    baseline = load_baseline()
    main = next(
        item for item in baseline["rulesets"] if item["name"] == "main"
    )
    required = [
        rule
        for rule in main["rules"]
        if rule["type"] == "required_status_checks"
    ]
    if (
        len(required) != 1
        or required[0]["parameters"]["required_status_checks"]
        != [{"context": "checks", "integration_id": 15368}]
    ):
        raise VerificationError(
            "The baseline does not bind the checks context to GitHub Actions."
        )
    environments = {
        item["name"]: item for item in baseline["environments"]
    }
    if set(environments) != {"github-pages", "release", "runtime"}:
        raise VerificationError("The environment baseline is incomplete.")
    runtime = environments["runtime"]
    if (
        runtime["reviewers"]
        or runtime.get("can_admins_bypass") is not False
        or runtime["variable_names"]
        or set(runtime["secret_names"])
        != {
            "AZURE_" + "CLIENT_ID",
            "AZURE_" + "RESOURCE_GROUP",
            "AZURE_" + "SUBSCRIPTION_ID",
            "AZURE_" + "TENANT_ID",
        }
    ):
        raise VerificationError("The runtime environment baseline differs.")
    print("Read-only settings verifier self-test: pass.")


def collection_names(payload: Any, key: str) -> set[str] | None:
    if not isinstance(payload, dict):
        return None
    rows = payload.get(key)
    count = payload.get("total_count")
    if type(count) is not int or not isinstance(rows, list):
        return None
    names = [row.get("name") for row in rows if isinstance(row, dict)]
    if (
        len(names) != len(rows)
        or count != len(names)
        or any(not isinstance(name, str) or not name for name in names)
        or len(set(names)) != len(names)
    ):
        return None
    return set(names)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--repository",
        help="owner/name; defaults to the current checkout.",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Validate the checked-in baseline without network access.",
    )
    arguments = parser.parse_args()
    try:
        if arguments.self_test:
            self_test()
            return 0
        api = ReadOnlyGitHub()
        slug = arguments.repository or api.repository_slug()
        baseline = load_baseline()
        findings = verify_snapshot(
            baseline,
            collect_snapshot(api, slug),
        )
        failed = False
        for category, items in findings.items():
            if items:
                failed = True
                print(
                    f"{category}: fail ({len(items)} setting"
                    f"{'s' if len(items) != 1 else ''}).",
                    file=sys.stderr,
                )
            else:
                print(f"{category}: pass")
        if failed:
            print("Settings verification: fail.", file=sys.stderr)
            return 1
        print("Settings verification: pass.")
        return 0
    except (VerificationError, KeyError, TypeError, AttributeError) as error:
        print(f"Settings verification failed: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
