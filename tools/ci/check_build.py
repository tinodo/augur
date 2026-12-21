#!/usr/bin/env python3
"""Verify the Augur WP-006 build and workflow trust boundaries."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Iterable

import yaml
from yaml.constructor import ConstructorError
from yaml.resolver import BaseResolver


DEFAULT_ROOT = Path(__file__).resolve().parents[2]
ROOT = Path(os.environ.get("AUGUR_WORKSPACE", DEFAULT_ROOT)).resolve()
PROJECTS = (
    ROOT / "src/Brain/Brain.csproj",
    ROOT / "src/Hands/Hands.csproj",
    ROOT / "src/ScopeController/ScopeController.csproj",
    ROOT / "src/Librarian/Librarian.csproj",
    ROOT / "src/Registrar/Registrar.csproj",
    ROOT / "src/Notifier/Notifier.csproj",
    ROOT / "src/Console/Console.csproj",
)
LOCKS = (
    ROOT / "src/Brain/packages.lock.json",
    ROOT / "src/Hands/packages.lock.json",
    ROOT / "src/ScopeController/packages.lock.json",
    ROOT / "src/Librarian/packages.lock.json",
    ROOT / "src/Registrar/packages.lock.json",
    ROOT / "src/Notifier/packages.lock.json",
    ROOT / "src/Console/packages.lock.json",
    ROOT / "tests/build/Augur.Build.Tests/packages.lock.json",
)
EXPECTED_SOLUTION_PROJECTS = {
    "src/Brain/Brain.csproj",
    "src/Hands/Hands.csproj",
    "src/ScopeController/ScopeController.csproj",
    "src/Librarian/Librarian.csproj",
    "src/Registrar/Registrar.csproj",
    "src/Notifier/Notifier.csproj",
    "src/Console/Console.csproj",
    "tests/build/Augur.Build.Tests/Augur.Build.Tests.csproj",
}
EXPECTED_CONTRACT_SHA256 = (
    "b0ddb57dde8d3eb0888cdd0b2029e28e2788"
    "fa06c201f13643d08d1489a75c24"
)
EXPECTED_CONTRACT_FILES = {
    "contracts/feed/resource-changed-v2.schema.json",
    "contracts/feed/resource-deleted-v2.schema.json",
    "contracts/feed/subscription-connected-v2.schema.json",
    "contracts/feed/verify_bundle.py",
    "registry/schema/replay-command.schema.json",
    "registry/schema/subscriber-registry.schema.json",
    "docs/contracts/README.md",
}
EXPECTED_PACKAGES = {
    "Microsoft.Azure.Functions.Worker": "2.52.0",
    "Microsoft.Azure.Functions.Worker.Extensions.Storage.Queues": "5.5.6",
    "Microsoft.Azure.Functions.Worker.Sdk": "2.1.0",
    "Microsoft.Extensions.Hosting": "11.0.1",
    "Microsoft.NET.Test.Sdk": "18.13.0",
    "coverlet.collector": "10.1.1",
    "xunit": "2.9.3",
    "xunit.runner.visualstudio": "4.0.2",
}
EXPECTED_WORKFLOWS = {
    "preview.yml",
    "validate.yml",
    "docs.yml",
    "runtime.yml",
}
ALLOWED_ACTIONS = {
    "actions/checkout",
    "actions/configure-pages",
    "actions/download-artifact",
    "actions/deploy-pages",
    "actions/setup-dotnet",
    "actions/upload-artifact",
    "actions/upload-pages-artifact",
    "azure/login",
}
EXPECTED_PYYAML_VERSION = "6.0.3"
EXPECTED_VALIDATE_WORKFLOW_SHA256 = (
    "f2ade89125ed210374117579b878eff91d38fbd"
    "1cc768a0fc4fda1c5daebda45"
)
EXPECTED_PREVIEW_WORKFLOW_SHA256 = (
    "eede06fc2fc0620c032f5891ae2ee3f0233728c"
    "1b6f30818837d00b93088972d"
)
EXPECTED_DOCS_WORKFLOW_SHA256 = (
    "43286812d17a3921c149c4ebed990e5283a7359"
    "fc6c772b49ab7fd63d0d1ca95"
)
EXPECTED_RUNTIME_WORKFLOW_SHA256 = (
    "c9cc16fd03397e02b7f8dd1ec0e2614b2478b7d"
    "15b5fcb613c973110fd9e26ef"
)
FORBIDDEN_CLOUD_LOGIN = re.compile(r"(?i)azure/" + r"login@")
RUNTIME_LOGIN_ACTION = (
    "azure/" + "login@" + "a641126d1b8aa4d1fa005f4f92df94a3a4c4c906"
)
RUNTIME_SECRET_NAMES = {
    "AZURE_" + "CLIENT_ID",
    "AZURE_" + "TENANT_ID",
    "AZURE_" + "SUBSCRIPTION_ID",
    "AZURE_" + "RESOURCE_GROUP",
}
FORBIDDEN_TEXT = (
    re.compile(
        r"(?i)(?:accountkey|sharedaccesssignature|"
        r"clientsecret|clientcertificate|connectionstring)"
    ),
    re.compile(
        r"(?<![0-9a-f])"
        r"[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-"
        r"[89ab][0-9a-f]{3}-[0-9a-f]{12}"
        r"(?![0-9a-f])"
    ),
    re.compile(r"/subscriptions/[0-9a-f]{8,}", re.IGNORECASE),
    FORBIDDEN_CLOUD_LOGIN,
)
FORBIDDEN_PUBLIC_PATHS = (
    ".azure",
    ".github/workflows/deploy.yml",
    "iac/" + "pro" + "of",
    "tools/" + "pro" + "of",
    "tests/" + "pro" + "of",
    "tests/build/test_flex_" + "pro" + "of.py",
)
ALLOWED_CHANGE_PREFIXES = (
    "src/Brain/",
    "src/Hands/",
    "src/ScopeController/",
    "src/Librarian/",
    "src/Registrar/",
    "src/Notifier/",
    "src/Console/",
    "iac/runtime/",
    ".github/workflows/",
    "tools/ci/",
    ".github/ISSUE_TEMPLATE/",
    "tools/hygiene/",
    "tools/github/",
    "docs/security/",
    "docs/site/",
    "tools/docs/",
    "tests/hygiene/",
    "tests/workflows/",
    "tests/docs/",
    "tests/github/",
    "tests/build/",
)
ALLOWED_CHANGE_FILES = {
    ".gitignore",
    ".github/CODEOWNERS",
    ".github/dependabot.yml",
    ".github/PULL_REQUEST_TEMPLATE.md",
    "CONTRIBUTING.md",
    "contracts/feed/herald-v2.pin.json",
    "global.json",
    "Directory.Build.props",
    "Directory.Packages.props",
    "Augur.sln",
    "Augur.slnx",
    "packages.lock.json",
    "README.md",
}
PROTECTED_POLICY_PATHS = {
    ".github/workflows/preview.yml",
    ".github/workflows/validate.yml",
    ".github/workflows/docs.yml",
    ".github/workflows/runtime.yml",
    "tools/ci/check_build.py",
    "tools/ci/check_preview.py",
    "tools/ci/test_check_open_prs.py",
    "tools/ci/check_open_prs.py",
    "tools/ci/requirements.txt",
}
PROTECTED_POLICY_PREFIXES = (
    "tools/ci/",
)


def github_secret_reference(name: str) -> str:
    return "${{" + " secrets." + name + " }}"


def public_text_problems(path: Path, text: str) -> list[str]:
    return [
        f"{path}: prohibited pattern {pattern.pattern}"
        for pattern in FORBIDDEN_TEXT
        if pattern.search(text) is not None
        and not (
            path.name == "runtime.yml"
            and pattern is FORBIDDEN_CLOUD_LOGIN
        )
    ]


def validate_public_surface() -> list[str]:
    completed = subprocess.run(
        [
            "git",
            "ls-files",
            "--cached",
            "--others",
            "--exclude-standard",
            "-z",
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    if completed.returncode != 0:
        return ["public repository surface cannot be inspected"]
    workspace_paths = {
        path
        for path in completed.stdout.split("\0")
        if path
    }
    return [
        f"{relative}: forbidden public repository path"
        for relative in FORBIDDEN_PUBLIC_PATHS
        if any(
            path == relative or path.startswith(relative + "/")
            for path in workspace_paths
        )
    ]


def validate_project(path: Path) -> list[str]:
    problems: list[str] = []
    try:
        project = ET.parse(path).getroot()
    except ET.ParseError as error:
        return [f"{path}: invalid project XML: {error}"]
    values = {
        element.tag: (element.text or "").strip()
        for element in project.iter()
        if element.tag
        not in {
            "Project",
            "PropertyGroup",
            "ItemGroup",
            "PackageReference",
        }
    }
    shared = ET.parse(ROOT / "Directory.Build.props").getroot()
    shared_values = {
        element.tag: (element.text or "").strip()
        for element in shared.iter()
    }
    if (
        values.get("TargetFramework")
        or shared_values.get("TargetFramework")
    ) != "net10.0":
        problems.append(f"{path}: target framework is not net10.0")
    if values.get("AzureFunctionsVersion") != "v4":
        problems.append(f"{path}: Azure Functions version is not v4")
    if values.get("FunctionsWorkerRuntime") != "dotnet-isolated":
        problems.append(f"{path}: worker is not dotnet-isolated")
    if (
        shared.findall(".//ProjectReference")
        or shared.findall(".//Import")
    ):
        problems.append(
            f"{path}: shared MSBuild authoring injects project graph state"
        )
    packages = {
        reference.attrib.get("Include")
        for reference in project.iter("PackageReference")
    }
    for reference in project.iter("PackageReference"):
        if (
            "Version" in reference.attrib
            or "VersionOverride" in reference.attrib
        ):
            problems.append(
                f"{path}: package reference overrides the central version"
            )
    required = {
        "Microsoft.Azure.Functions.Worker",
        "Microsoft.Azure.Functions.Worker.Sdk",
        "Microsoft.Azure.Functions.Worker.Extensions.Storage.Queues",
    }
    if not required.issubset(packages):
        problems.append(f"{path}: required worker package is missing")
    if project.findall(".//ProjectReference"):
        problems.append(f"{path}: runtime worker depends on another worker")
    if any(
        project.findall(f".//{tag}")
        for tag in ("Target", "UsingTask", "Import", "ImportGroup", "Sdk")
    ):
        problems.append(
            f"{path}: runtime worker contains executable MSBuild authoring"
        )
    problems.extend(
        public_text_problems(path, path.read_text(encoding="utf-8"))
    )
    return problems


def validate_evaluated_project(path: Path) -> list[str]:
    completed = subprocess.run(
        [
            "dotnet",
            "msbuild",
            str(path),
            "-nologo",
            "-getItem:ProjectReference",
            "-getProperty:TargetFramework",
            "-getProperty:AzureFunctionsVersion",
            "-getProperty:FunctionsWorkerRuntime",
        ],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
    )
    if completed.returncode != 0:
        return [
            f"{path}: MSBuild graph evaluation failed: "
            + (completed.stderr or completed.stdout).strip()
        ]
    try:
        evaluated = json.loads(completed.stdout)
    except json.JSONDecodeError as error:
        return [f"{path}: MSBuild graph output is invalid JSON: {error}"]
    properties = evaluated.get("Properties", {})
    expected = {
        "TargetFramework": "net10.0",
        "AzureFunctionsVersion": "v4",
        "FunctionsWorkerRuntime": "dotnet-isolated",
    }
    if not isinstance(properties, dict) or properties != expected:
        return [
            f"{path}: evaluated worker properties differ from the public policy"
        ]
    items = evaluated.get("Items", {})
    references = (
        items.get("ProjectReference")
        if isinstance(items, dict)
        else None
    )
    if references != []:
        return [
            f"{path}: evaluated runtime project has project references"
        ]
    return []


def validate_solution(path: Path) -> list[str]:
    try:
        root = ET.parse(path).getroot()
    except ET.ParseError as error:
        return [f"{path}: invalid solution XML: {error}"]
    projects = {
        project.attrib.get("Path", "").replace("\\", "/")
        for project in root.findall(".//Project")
    }
    if projects != EXPECTED_SOLUTION_PROJECTS:
        return [
            f"{path}: solution project set differs from the reviewed set"
        ]
    return []


def validate_shared_project_graph(text: str) -> list[str]:
    try:
        root = ET.fromstring(text)
    except ET.ParseError as error:
        return [f"shared MSBuild graph is invalid: {error}"]
    if (
        root.findall(".//ProjectReference")
        or root.findall(".//Import")
        or root.findall(".//Target")
        or root.findall(".//UsingTask")
        or root.findall(".//Sdk")
    ):
        return ["shared MSBuild graph injects project or target state"]
    return []


def validate_package_pins() -> list[str]:
    problems: list[str] = []
    path = ROOT / "Directory.Packages.props"
    try:
        root = ET.parse(path).getroot()
    except ET.ParseError as error:
        return [f"{path}: invalid package XML: {error}"]
    versions = {
        item.attrib["Include"]: item.attrib["Version"]
        for item in root.iter("PackageVersion")
        if "Include" in item.attrib and "Version" in item.attrib
    }
    if versions != EXPECTED_PACKAGES:
        problems.append(
            f"{path}: central package versions differ from the reviewed set"
        )
    override = root.findtext(
        "./PropertyGroup/CentralPackageVersionOverrideEnabled"
    )
    if override != "false":
        problems.append(
            f"{path}: central package version overrides are enabled"
        )
    for lock_path in LOCKS:
        if not lock_path.is_file():
            problems.append(f"{lock_path}: package lock is missing")
            continue
        try:
            lock = json.loads(lock_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
            problems.append(f"{lock_path}: invalid lock JSON: {error}")
            continue
        for framework in lock.get("dependencies", {}).values():
            for package, details in framework.items():
                if not isinstance(details, dict):
                    problems.append(
                        f"{lock_path}: {package} is not an object"
                    )
                    continue
                if (
                    details.get("type") != "Project"
                    and not details.get("contentHash")
                ):
                    problems.append(
                        f"{lock_path}: {package} has no contentHash"
                    )
                if (
                    details.get("type") == "Direct"
                    and package in EXPECTED_PACKAGES
                    and details.get("resolved")
                    != EXPECTED_PACKAGES[package]
                ):
                    problems.append(
                        f"{lock_path}: {package} resolved version differs"
                    )
    return problems


class WorkflowLoader(yaml.BaseLoader):
    pass


def construct_unique_mapping(
    loader: WorkflowLoader,
    node: yaml.MappingNode,
    deep: bool = False,
) -> dict[Any, Any]:
    mapping: dict[Any, Any] = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in mapping:
            raise ConstructorError(
                "while constructing a mapping",
                node.start_mark,
                f"found duplicate key {key!r}",
                key_node.start_mark,
            )
        mapping[key] = loader.construct_object(
            value_node, deep=deep
        )
    return mapping


WorkflowLoader.add_constructor(
    BaseResolver.DEFAULT_MAPPING_TAG,
    construct_unique_mapping,
)


def load_workflow(text: str) -> tuple[dict[str, Any] | None, list[str]]:
    if yaml.__version__ != EXPECTED_PYYAML_VERSION:
        return None, [
            "workflow YAML parser version differs from the pinned version"
        ]
    try:
        document = yaml.load(text, Loader=WorkflowLoader)
    except yaml.YAMLError as error:
        return None, [f"workflow YAML is invalid: {error}"]
    if not isinstance(document, dict):
        return None, ["workflow document is not an object"]
    return document, []


def workflow_jobs(
    document: dict[str, Any],
) -> dict[str, dict[str, Any]]:
    jobs = document.get("jobs")
    if not isinstance(jobs, dict):
        return {}
    return {
        str(name): value
        for name, value in jobs.items()
        if isinstance(value, dict)
    }


def workflow_steps(
    document: dict[str, Any],
) -> list[tuple[str, dict[str, Any]]]:
    result: list[tuple[str, dict[str, Any]]] = []
    for job_name, job in workflow_jobs(document).items():
        steps = job.get("steps")
        if not isinstance(steps, list):
            continue
        for step in steps:
            if isinstance(step, dict):
                result.append((job_name, step))
    return result


def workflow_run_scripts(
    document: dict[str, Any],
) -> list[str]:
    return [
        step["run"]
        for _, step in workflow_steps(document)
        if isinstance(step.get("run"), str)
    ]


def all_strings(value: Any) -> Iterable[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, child in value.items():
            if isinstance(key, str):
                yield key
            yield from all_strings(child)
    elif isinstance(value, list):
        for child in value:
            yield from all_strings(child)


def workflow_secret_refs(
    document: dict[str, Any],
) -> list[str]:
    return [
        value
        for value in all_strings(document)
        if re.search(
            r"\$\{\{[^}]*\bsecrets\b[^}]*\}\}",
            value,
            flags=re.IGNORECASE,
        )
        or re.search(
            r"\btoJSON\(\s*secrets\s*\)",
            value,
            flags=re.IGNORECASE,
        )
    ]


def workflow_triggers(
    document: dict[str, Any],
) -> set[str]:
    triggers = document.get("on")
    if not isinstance(triggers, dict):
        return set()
    return {str(value) for value in triggers}


def validate_preview_workflow(text: str) -> list[str]:
    document, problems = load_workflow(text)
    if document is None:
        return problems
    if canonical_sha256(document) != EXPECTED_PREVIEW_WORKFLOW_SHA256:
        problems.append(
            "preview workflow structure differs from the reviewed policy"
        )
    jobs = workflow_jobs(document)
    if workflow_triggers(document) != {"pull_request"}:
        problems.append(
            "preview workflow trigger is not exactly pull_request"
        )
    triggers = document.get("on")
    if (
        not isinstance(triggers, dict)
        or triggers.get("pull_request") != {
            "types": [
                "opened",
                "reopened",
                "synchronize",
                "edited",
            ],
            "branches": ["main"],
        }
    ):
        problems.append(
            "preview workflow pull-request scope differs"
        )
    if set(jobs) != {"preview"}:
        problems.append("preview workflow jobs are not exactly preview")
    if document.get("permissions") != {"contents": "read"}:
        problems.append(
            "preview workflow permissions differ from contents: read"
        )
    preview = jobs.get("preview", {})
    if "permissions" in preview or "environment" in preview:
        problems.append(
            "preview job overrides permissions or enters an environment"
        )
    if workflow_secret_refs(document):
        problems.append("preview workflow references a secret")
    checkouts = [
        step
        for _, step in workflow_steps(document)
        if isinstance(step.get("uses"), str)
        and step["uses"].startswith("actions/checkout@")
    ]
    if not checkouts or any(
        not isinstance(step.get("with"), dict)
        or step["with"].get("persist-credentials") != "false"
        for step in checkouts
    ):
        problems.append(
            "preview workflow persists checkout credentials"
        )
    scripts = workflow_run_scripts(document)
    for command in (
        "terraform apply",
        "terraform destroy",
        "az deployment",
        "az group delete",
        "az rest",
        "az login",
        "gh release",
        "git push",
    ):
        if any(
            command in script.casefold()
            for script in scripts
        ):
            problems.append(
                f"preview workflow contains forbidden command {command}"
            )
    problems.extend(
        validate_action_steps("<preview workflow>", document)
    )
    return problems


def validate_trusted_workflow(text: str) -> list[str]:
    document, problems = load_workflow(text)
    if document is None:
        return problems
    if canonical_sha256(document) != EXPECTED_VALIDATE_WORKFLOW_SHA256:
        problems.append(
            "validation workflow structure differs from the reviewed policy"
        )
    jobs = workflow_jobs(document)
    if "concurrency" in document:
        problems.append(
            "validation workflow has an unsafe workflow-level concurrency"
        )
    if workflow_triggers(document) != {
        "schedule",
        "push",
        "workflow_run",
    }:
        problems.append(
            "validation workflow triggers are not exactly "
            "schedule, push, and preview workflow completion"
        )
    triggers = document.get("on")
    if (
        not isinstance(triggers, dict)
        or triggers.get("push") != {
            "branches": ["main"]
        }
        or triggers.get("schedule") != [
            {"cron": "*/5 * * * *"}
        ]
        or triggers.get("workflow_run") != {
            "workflows": ["preview"],
            "types": ["requested", "completed"],
        }
    ):
        problems.append(
            "validation workflow push or pull-request scope differs"
        )
    if set(jobs) != {
        "trusted_build",
        "trusted_invalidate",
        "trusted_poll",
        "checks",
    }:
        problems.append(
            "validation workflow jobs are not exactly "
            "trusted_build, trusted_invalidate, trusted_poll and checks"
        )
    if document.get("permissions") != {
        "actions": "read",
        "contents": "read",
        "pull-requests": "read",
        "statuses": "write",
    }:
        problems.append(
            "pull-request validation top-level permissions are not "
            "actions: read, contents: read, "
            "pull-requests: read and statuses: write"
        )
    permissions = document.get("permissions")
    if (
        isinstance(permissions, dict)
        and permissions.get("id-token") == "write"
    ):
        problems.append("pull-request validation grants id-token: write")
    if (
        isinstance(permissions, dict)
        and permissions.get("contents") != "read"
    ):
        problems.append(
            "pull-request validation grants contents beyond read"
        )
    if (
        isinstance(permissions, dict)
        and any(
            value == "write"
            and name not in {"contents", "statuses"}
            for name, value in permissions.items()
        )
    ):
        problems.append(
            "pull-request validation grants a write permission"
        )
    for job_name, job in jobs.items():
        if "permissions" in job:
            problems.append(
                f"pull-request validation job {job_name} overrides permissions"
            )
        if "environment" in job:
            problems.append(
                f"pull-request validation job {job_name} enters an environment"
            )
    if workflow_secret_refs(document):
        problems.append(
            "pull-request validation references a secret by expression"
        )
        problems.append("pull-request validation references a secret")
    checkouts = [
        step
        for _, step in workflow_steps(document)
        if isinstance(step.get("uses"), str)
        and step["uses"].startswith("actions/checkout@")
    ]
    if not checkouts or any(
        not isinstance(step.get("with"), dict)
        or step["with"].get("persist-credentials") != "false"
        for step in checkouts
    ):
        problems.append(
            "pull-request validation persists checkout credentials"
        )
    scripts = workflow_run_scripts(document)
    if (
        not any("verify-feed-pin" in script for script in scripts)
        and not any(
            "policy/tools/ci/check_build.py" in script
            for script in scripts
        )
    ):
        problems.append(
            "trusted workflow does not expose contract validation"
        )
    for command in (
        "terraform apply",
        "terraform destroy",
        "az deployment",
        "az group delete",
        "az rest",
        "az login",
        "gh release",
        "git push",
    ):
        if any(
            command in script.casefold()
            for script in scripts
        ):
            problems.append(
                f"pull-request validation contains forbidden command {command}"
            )
    trusted_build = jobs.get("trusted_build", {})
    trusted_invalidate = jobs.get("trusted_invalidate", {})
    trusted_poll = jobs.get("trusted_poll", {})
    for name, job in (
        ("trusted_build", trusted_build),
        ("trusted_invalidate", trusted_invalidate),
        ("trusted_poll", trusted_poll),
    ):
        expected_conditions = {
            "trusted_build": "github.event_name == 'push'",
            "trusted_invalidate": "github.event_name == 'push'",
            "trusted_poll": (
                "always() && (github.event_name == 'schedule' || "
                "(github.event_name == 'workflow_run' && "
                "github.event.workflow_run.path == "
                "'.github/workflows/preview.yml') || "
                "(github.event_name == 'push' && "
                "needs.trusted_build.result == 'success' && "
                "needs.trusted_invalidate.result == 'success'))"
            ),
        }
        expected_condition = expected_conditions[name]
        if job.get("if") != expected_condition:
            problems.append(
                f"{name} is not restricted to its trusted event"
            )
        if "concurrency" in job:
            problems.append(
                f"{name} uses attacker-reproducible concurrency"
            )
        if (
            name == "trusted_poll"
            and job.get("needs")
            != ["trusted_build", "trusted_invalidate"]
        ):
            problems.append(
                "trusted_poll does not require build and early invalidation"
            )
        trusted_steps = [
            step
            for _, step in workflow_steps({"jobs": {name: job}})
        ]
        checkouts = [
            step
            for step in trusted_steps
            if isinstance(step.get("uses"), str)
            and step["uses"].startswith("actions/checkout@")
        ]
        expected_checkouts = 2 if name == "trusted_build" else 1
        if len(checkouts) != expected_checkouts:
            problems.append(
                f"{name} does not have the expected checkout steps"
            )
        checkout_with = {
            str(step.get("with", {}).get("path")): step.get("with", {})
            for step in checkouts
            if isinstance(step.get("with"), dict)
        }
        expected_source_ref = "${{ github.sha }}"
        checkout_bindings_ok = (
            checkout_with.get("policy", {}).get("ref")
            == expected_source_ref
            and (
                name != "trusted_build"
                or checkout_with.get("source", {}).get("ref")
                == expected_source_ref
            )
        )
        if not checkout_bindings_ok:
            problems.append(
                f"{name} is not bound to the exact policy and source SHA"
            )
        if any(
            checkout_with.get(path, {}).get(
                "persist-credentials"
            )
            != "false"
            for path in (
                ("policy", "source")
                if name == "trusted_build"
                else ("policy",)
            )
        ):
            problems.append(
                f"{name} persists policy or source checkout credentials"
            )
        trusted_scripts = [
            step["run"]
            for step in trusted_steps
            if isinstance(step.get("run"), str)
        ]
        if any(
            "source/tools/ci/check_build.py" in script
            for script in trusted_scripts
        ):
            problems.append(
                f"{name} executes the checker from the source under review"
            )
        checker_steps = [
            step
            for step in trusted_steps
            if isinstance(step.get("run"), str)
            and "policy/tools/ci/check_build.py" in step["run"]
        ]
        workspace_bound = any(
            isinstance(step.get("env"), dict)
            and "AUGUR_WORKSPACE" in step["env"]
            for step in checker_steps
        )
        if name == "trusted_build" and not (
            checker_steps and workspace_bound
        ):
            problems.append(
                "trusted_build does not run the trusted checker against source"
            )
        if name == "trusted_build" and not any(
            isinstance(step.get("env"), dict)
            and step["env"].get("SOURCE_SHA")
            == "${{ github.sha }}"
            for step in trusted_steps
        ):
            problems.append(
                "trusted_build does not bind the checker to the PR head SHA"
            )
        if name == "trusted_invalidate":
            invalidation_steps = [
                step
                for step in trusted_steps
                if isinstance(step.get("run"), str)
                and "tools.ci.check_open_prs"
                in step["run"]
            ]
            if (
                len(invalidation_steps) != 1
                or invalidation_steps[0].get("working-directory")
                != "policy"
                or invalidation_steps[0].get("run")
                != "python -B -P -m tools.ci.check_open_prs "
                "--invalidate-only"
            ):
                problems.append(
                    "trusted_invalidate does not preempt stale statuses"
                )
            else:
                environment = invalidation_steps[0].get("env", {})
                if (
                    not isinstance(environment, dict)
                    or environment.get("GITHUB_TOKEN")
                    != "${{ github.token }}"
                    or environment.get("GITHUB_REPOSITORY")
                    != "${{ github.repository }}"
                    or environment.get("POLICY_SHA")
                    != "${{ github.sha }}"
                    or environment.get("POLICY_ROOT")
                    != "${{ github.workspace }}/policy"
                    or environment.get("PYTHONPATH")
                    != "${{ github.workspace }}/policy"
                    or environment.get("STATUS_URL")
                    != "${{ github.server_url }}/${{ github.repository }}/"
                    "actions/runs/${{ github.run_id }}"
                ):
                    problems.append(
                        "trusted_invalidate bindings differ"
                    )
        if name == "trusted_poll" and not any(
            isinstance(step.get("run"), str)
            and "tools.ci.check_open_prs" in step["run"]
            for step in trusted_steps
        ):
            problems.append(
                "trusted_poll does not run the open-PR verifier"
            )
        if name == "trusted_poll":
            open_pr_steps = [
                step
                for step in trusted_steps
                if isinstance(step.get("run"), str)
                and "tools.ci.check_open_prs" in step["run"]
            ]
            if (
                len(open_pr_steps) != 1
                or open_pr_steps[0].get("working-directory")
                != "policy"
                or open_pr_steps[0].get("run")
                != "python -B -P -m tools.ci.check_open_prs"
            ):
                problems.append(
                    "trusted_poll does not have one exact open-PR verifier step"
                )
            else:
                environment = open_pr_steps[0].get("env", {})
                if (
                    not isinstance(environment, dict)
                    or environment.get("GITHUB_TOKEN")
                    != "${{ github.token }}"
                    or environment.get("GITHUB_REPOSITORY")
                    != "${{ github.repository }}"
                    or environment.get("POLICY_SHA")
                    != "${{ github.sha }}"
                    or environment.get("POLICY_ROOT")
                    != "${{ github.workspace }}/policy"
                    or environment.get("PYTHONPATH")
                    != "${{ github.workspace }}/policy"
                    or environment.get("STATUS_URL")
                    != "${{ github.server_url }}/${{ github.repository }}/"
                    "actions/runs/${{ github.run_id }}"
                ):
                    problems.append(
                        "trusted_poll open-PR verifier bindings differ"
                    )
    checks = jobs.get("checks", {})
    if checks.get("if") != (
        "always() && (github.event_name != 'workflow_run' || "
        "github.event.workflow_run.path == "
        "'.github/workflows/preview.yml')"
    ):
        problems.append(
            "trusted aggregate checks job event scope differs"
        )
    if (
        "checks" in jobs
        and checks.get("needs")
        != [
            "trusted_build",
            "trusted_invalidate",
            "trusted_poll",
        ]
    ):
        problems.append(
            "validation aggregate checks job does not require trusted jobs"
        )
    action_problems = validate_action_steps(
        "<validation workflow>", document
    )
    problems.extend(action_problems)
    return problems


def validate_pr_workflow(text: str) -> list[str]:
    return validate_preview_workflow(text)


def validate_docs_workflow(text: str) -> list[str]:
    document, problems = load_workflow(text)
    if document is None:
        return problems
    if canonical_sha256(document) != EXPECTED_DOCS_WORKFLOW_SHA256:
        problems.append(
            "documentation workflow structure differs from the reviewed policy"
        )
    if workflow_triggers(document) != {"push", "workflow_dispatch"}:
        problems.append(
            "documentation workflow triggers are not exactly push and workflow_dispatch"
        )
    triggers = document.get("on")
    if (
        not isinstance(triggers, dict)
        or triggers.get("push") != {"branches": ["main"]}
    ):
        problems.append(
            "documentation workflow push scope is not exactly main"
        )
    if document.get("permissions") != {"contents": "read"}:
        problems.append(
            "documentation workflow top-level permissions differ from contents: read"
        )
    if document.get("concurrency") != {
        "group": "pages",
        "cancel-in-progress": "false",
    }:
        problems.append(
            "documentation workflow concurrency is not serialized for Pages"
        )
    jobs = workflow_jobs(document)
    if set(jobs) != {"build", "deploy"}:
        problems.append(
            "documentation workflow jobs are not exactly build and deploy"
        )
    build = jobs.get("build", {})
    deploy = jobs.get("deploy", {})
    if "permissions" in build or "environment" in build:
        problems.append(
            "documentation build crosses the Pages identity boundary"
        )
    if deploy.get("needs") != "build":
        problems.append("documentation deploy is not gated by the build")
    if deploy.get("environment") != "github-pages":
        problems.append(
            "documentation deploy does not use the github-pages environment"
        )
    if deploy.get("permissions") != {
        "pages": "write",
        "id-token": "write",
    }:
        problems.append(
            "documentation deploy permissions differ from the Pages boundary"
        )
    if workflow_secret_refs(document):
        problems.append("documentation workflow references a secret")
    checkouts = [
        step
        for _, step in workflow_steps(document)
        if isinstance(step.get("uses"), str)
        and step["uses"].startswith("actions/checkout@")
    ]
    if not checkouts or any(
        not isinstance(step.get("with"), dict)
        or step["with"].get("persist-credentials") != "false"
        for step in checkouts
    ):
        problems.append(
            "documentation checkout persists credentials or is missing"
        )
    scripts = workflow_run_scripts(document)
    if scripts != [
        "python -B -m unittest discover -q -s tests/docs -p 'test_*.py'"
    ]:
        problems.append(
            "documentation workflow runs an unexpected script or omits site validation"
        )
    actions = {
        step.get("uses")
        for _, step in workflow_steps(document)
        if isinstance(step.get("uses"), str)
    }
    expected_actions = {
        "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
        "actions/configure-pages@45bfe0192ca1faeb007ade9deae92b16b8254a0d",
        "actions/upload-pages-artifact@184611a949513b20f61dfa428290541c8711cfdf",
        "actions/deploy-pages@368f82528645a54fb793d4d04e342629a3f51346",
    }
    if actions != expected_actions:
        problems.append(
            "documentation workflow action set differs from the reviewed Pages boundary"
        )
    uploads = [
        step
        for _, step in workflow_steps(document)
        if step.get("uses")
        == "actions/upload-pages-artifact@"
        "184611a949513b20f61dfa428290541c8711cfdf"
    ]
    if (
        len(uploads) != 1
        or uploads[0].get("with") != {"path": "docs/site"}
    ):
        problems.append(
            "documentation workflow does not upload exactly docs/site"
        )
    problems.extend(validate_action_steps("<documentation workflow>", document))
    return problems


def validate_runtime_workflow(text: str) -> list[str]:
    document, problems = load_workflow(text)
    if document is None:
        return problems
    if canonical_sha256(document) != EXPECTED_RUNTIME_WORKFLOW_SHA256:
        problems.append(
            "runtime workflow structure differs from the reviewed policy"
        )
    if workflow_triggers(document) != {
        "workflow_run",
        "workflow_dispatch",
    }:
        problems.append(
            "runtime workflow triggers are not exactly validated workflow "
            "completion and manual dispatch"
        )
    triggers = document.get("on")
    if (
        not isinstance(triggers, dict)
        or triggers.get("workflow_run")
        != {
            "workflows": ["validate"],
            "types": ["completed"],
        }
        or triggers.get("workflow_dispatch") != ""
    ):
        problems.append("runtime workflow trigger scope differs")
    if document.get("permissions") != {"contents": "read"}:
        problems.append(
            "runtime workflow top-level permissions differ from contents: read"
        )
    if document.get("concurrency") != {
        "group": "runtime-deployment",
        "cancel-in-progress": "false",
    }:
        problems.append("runtime workflow deployment is not serialized")
    jobs = workflow_jobs(document)
    if set(jobs) != {"build", "deploy"}:
        problems.append(
            "runtime workflow jobs are not exactly build and deploy"
        )
    expected_build_condition = (
        "(github.event_name == 'workflow_dispatch' && "
        "github.ref == 'refs/heads/main') || "
        "(github.event_name == 'workflow_run' && "
        "github.event.workflow_run.event == 'push' && "
        "github.event.workflow_run.head_branch == 'main' && "
        "github.event.workflow_run.head_sha == github.sha && "
        "github.event.workflow_run.conclusion == 'success')"
    )
    build = jobs.get("build", {})
    deploy = jobs.get("deploy", {})
    if build.get("if") != expected_build_condition:
        problems.append(
            "runtime build is not bound to a successful exact-main validation run"
        )
    if "permissions" in build or "environment" in build:
        problems.append(
            "runtime package build crosses the privileged deployment boundary"
        )
    if deploy.get("needs") != "build":
        problems.append("runtime deployment is not gated by package build")
    if deploy.get("environment") != "runtime":
        problems.append(
            "runtime deployment does not use the protected runtime environment"
        )
    if deploy.get("permissions") != {
        "contents": "read",
        "id-token": "write",
    }:
        problems.append(
            "runtime deployment permissions differ from OIDC-only read access"
        )
    expected_secrets = {
        github_secret_reference(name) for name in RUNTIME_SECRET_NAMES
    }
    if set(workflow_secret_refs(document)) != expected_secrets:
        problems.append(
            "runtime workflow secret references differ from the reviewed set"
        )
    checkouts = [
        step
        for _, step in workflow_steps(document)
        if isinstance(step.get("uses"), str)
        and step["uses"].startswith("actions/checkout@")
    ]
    if len(checkouts) != 2 or any(
        step.get("with", {}).get("ref") != "${{ github.sha }}"
        or step.get("with", {}).get("path") != "augur"
        or step.get("with", {}).get("persist-credentials") != "false"
        for step in checkouts
    ):
        problems.append(
            "runtime workflow is not bound to exact Augur main checkouts"
        )
    login_steps = [
        step
        for _, step in workflow_steps(document)
        if step.get("uses") == RUNTIME_LOGIN_ACTION
    ]
    if (
        len(login_steps) != 1
        or login_steps[0].get("with")
        != {
            "client-id": github_secret_reference(
                "AZURE_" + "CLIENT_ID"
            ),
            "tenant-id": github_secret_reference(
                "AZURE_" + "TENANT_ID"
            ),
            "subscription-id": github_secret_reference(
                "AZURE_" + "SUBSCRIPTION_ID"
            ),
            "enable-AzPSSession": "false",
        }
    ):
        problems.append(
            "runtime workflow Azure login differs from the reviewed OIDC binding"
        )
    artifact_steps = [
        (
            step.get("uses"),
            step.get("with"),
        )
        for _, step in workflow_steps(document)
        if isinstance(step.get("uses"), str)
        and (
            step["uses"].startswith("actions/upload-artifact@")
            or step["uses"].startswith("actions/download-artifact@")
        )
    ]
    expected_artifact_name = "runtime-packages-${{ github.sha }}"
    if artifact_steps != [
        (
            "actions/upload-artifact@"
            "cf430e030ddbb5b0abf93d22962f4752f3646cd9",
            {
                "name": expected_artifact_name,
                "path": "runtime-packages",
                "if-no-files-found": "error",
                "retention-days": "1",
            },
        ),
        (
            "actions/download-artifact@"
            "9000827ccba6bdab643e8b6fd33ac0654aef8333",
            {
                "name": expected_artifact_name,
                "path": "runtime-packages",
            },
        ),
    ]:
        problems.append(
            "runtime package artifact boundary differs from the reviewed transfer"
        )
    scripts = workflow_run_scripts(document)
    if (
        sum("runtime_pipeline.py package" in script for script in scripts)
        != 1
        or sum("runtime_pipeline.py deploy" in script for script in scripts)
        != 1
        or any(
            "az deployment" in script.casefold()
            or "az functionapp" in script.casefold()
            for script in scripts
        )
    ):
        problems.append(
            "runtime workflow executes an unreviewed deployment command"
        )
    problems.extend(
        validate_action_steps("<runtime workflow>", document)
    )
    return problems


def workflow_triggers(
    document: dict[str, Any],
) -> set[str]:
    triggers = document.get("on")
    if not isinstance(triggers, dict):
        return set()
    return {str(name) for name in triggers}


def validate_workflows() -> list[str]:
    problems: list[str] = []
    paths = [
        path
        for path in (ROOT / ".github/workflows").iterdir()
        if path.is_file()
        and path.suffix.casefold() in {".yml", ".yaml"}
    ]
    problems.extend(validate_workflow_names({path.name for path in paths}))
    specifications = (
        ("preview.yml", validate_preview_workflow),
        ("validate.yml", validate_trusted_workflow),
        ("docs.yml", validate_docs_workflow),
        ("runtime.yml", validate_runtime_workflow),
    )
    for filename, validator in specifications:
        path = ROOT / ".github/workflows" / filename
        if not path.is_file():
            problems.append(f"{path}: workflow is missing")
            continue
        text = path.read_text(encoding="utf-8")
        problems.extend(validator(text))
        problems.extend(public_text_problems(path, text))
    return problems


def validate_action_steps(
    path: str,
    document: dict[str, Any],
) -> list[str]:
    problems: list[str] = []
    for _, step in workflow_steps(document):
        if "uses" not in step:
            continue
        uses = step.get("uses")
        if not isinstance(uses, str):
            problems.append(f"{path}: action reference is not a string")
            continue
        match = re.fullmatch(
            r"([^@\s]+)@([^ \t#]+)",
            uses,
        )
        if match is None:
            problems.append(f"{path}: action reference cannot be parsed")
            continue
        action, reference = match.group(1), match.group(2)
        if action not in ALLOWED_ACTIONS:
            problems.append(
                f"{path}: action is outside the allowlist: {action}"
            )
        if re.fullmatch(r"[0-9a-f]{40}", reference) is None:
            problems.append(
                f"{path}: action is not pinned to a full commit SHA"
            )
    return problems


def validate_action_lines(path: Path, text: str) -> list[str]:
    document, problems = load_workflow(text)
    if document is None:
        return problems
    return validate_action_steps(str(path), document)


def validate_workflow_names(names: set[str]) -> list[str]:
    unexpected = sorted(names - EXPECTED_WORKFLOWS)
    missing = sorted(EXPECTED_WORKFLOWS - names)
    problems: list[str] = []
    if unexpected:
        problems.append(
            "unexpected workflow files: " + ", ".join(unexpected)
        )
    if missing:
        problems.append(
            "missing workflow files: " + ", ".join(missing)
        )
    return problems


def canonical_sha256(value: Any) -> str:
    encoded = json.dumps(
        value,
        ensure_ascii=True,
        allow_nan=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def validate_contract_pin_value(value: Any) -> list[str]:
    if not isinstance(value, dict):
        return ["feed pin is not an object"]
    expected = {
        "schemaVersion": 1,
        "name": "herald-feed-contract",
        "majorVersion": 2,
        "bundleRoot": "contracts/feed/herald-v2",
        "manifest": "contracts/feed/bundle-manifest.json",
        "bundleSha256": EXPECTED_CONTRACT_SHA256,
        "sourceCommit": "0e697a6baacc7a02f85fe477a9a96fc65981cc1c",
    }
    return (
        []
        if value == expected
        else ["feed pin differs from the reviewed Herald v2 source"]
    )


def validate_contract_pin() -> list[str]:
    path = ROOT / "contracts/feed/herald-v2.pin.json"
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        return [f"{path}: invalid feed pin: {error}"]
    problems = validate_contract_pin_value(value)
    bundle_root = ROOT / "contracts/feed/herald-v2"
    problems.extend(
        validate_contract_bundle(bundle_root)
    )
    return problems


def path_is_link(path: Path) -> bool:
    details = path.lstat()
    attributes = getattr(details, "st_file_attributes", 0)
    return bool(
        stat.S_ISLNK(details.st_mode)
        or (
            os.name == "nt"
            and attributes
            & getattr(
                stat,
                "FILE_ATTRIBUTE_REPARSE_POINT",
                0x400,
            )
        )
    )


def scan_bundle_tree(
    root: Path,
) -> tuple[set[str], set[str], list[str]]:
    files: set[str] = set()
    directories: set[str] = set()
    problems: list[str] = []
    pending = [root]
    if not root.exists() or path_is_link(root):
        return files, directories, [
            f"{root}: feed bundle root is missing or is a link"
        ]
    while pending:
        current = pending.pop()
        try:
            entries = list(os.scandir(current))
        except OSError as error:
            problems.append(
                f"{current}: cannot enumerate feed bundle: {error}"
            )
            continue
        for entry in entries:
            path = Path(entry.path)
            relative = path.relative_to(root).as_posix()
            try:
                if (
                    entry.is_symlink()
                    or path_is_link(path)
                ):
                    problems.append(
                        f"{relative}: feed bundle link is forbidden"
                    )
                    continue
                mode = entry.stat(
                    follow_symlinks=False
                ).st_mode
            except OSError as error:
                problems.append(
                    f"{relative}: cannot inspect feed bundle entry: {error}"
                )
                continue
            if stat.S_ISDIR(mode):
                directories.add(relative)
                pending.append(path)
            elif stat.S_ISREG(mode):
                files.add(relative)
            else:
                problems.append(
                    f"{relative}: feed bundle entry is not regular"
                )
    return files, directories, problems


def load_json_without_duplicates(path: Path) -> Any:
    def reject_duplicates(
        pairs: list[tuple[str, Any]],
    ) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(
                    f"{path}: duplicate JSON key {key!r}"
                )
            result[key] = value
        return result

    return json.loads(
        path.read_text(encoding="utf-8"),
        object_pairs_hook=reject_duplicates,
        parse_constant=lambda value: (_ for _ in ()).throw(
            ValueError(f"{path}: invalid JSON constant {value}")
        ),
    )


def validate_contract_bundle(root: Path) -> list[str]:
    expected_disk_files = EXPECTED_CONTRACT_FILES | {
        "contracts/feed/bundle-manifest.json"
    }
    expected_directories = {
        parent.as_posix()
        for relative in expected_disk_files
        for parent in Path(relative).parents
        if parent != Path(".")
    }
    files, directories, problems = scan_bundle_tree(root)
    if files != expected_disk_files:
        problems.append(
            "feed bundle file set differs from the reviewed pin"
        )
    if directories != expected_directories:
        problems.append(
            "feed bundle directory set differs from the reviewed pin"
        )
    manifest_path = (
        root / "contracts/feed/bundle-manifest.json"
    )
    try:
        manifest = load_json_without_duplicates(manifest_path)
    except (
        OSError,
        UnicodeDecodeError,
        json.JSONDecodeError,
        ValueError,
    ) as error:
        problems.append(f"feed manifest is invalid: {error}")
        return problems
    if (
        not isinstance(manifest, dict)
        or set(manifest)
        != {
            "schemaVersion",
            "bundle",
            "majorVersion",
            "files",
            "bundleSha256",
        }
        or manifest.get("schemaVersion") != 1
        or manifest.get("bundle") != "herald-feed-contract"
        or manifest.get("majorVersion") != 2
        or manifest.get("bundleSha256")
        != EXPECTED_CONTRACT_SHA256
    ):
        problems.append(
            "feed manifest identity differs from the reviewed pin"
        )
        return problems
    entries = manifest.get("files")
    if (
        not isinstance(entries, list)
        or any(
            not isinstance(entry, dict)
            or set(entry) != {"path", "sha256"}
            or not isinstance(entry.get("path"), str)
            or not isinstance(entry.get("sha256"), str)
            for entry in entries
        )
    ):
        problems.append("feed manifest entries are invalid")
        return problems
    if [
        entry["path"] for entry in entries
    ] != sorted(EXPECTED_CONTRACT_FILES):
        problems.append(
            "feed manifest paths are incomplete, duplicated or unsorted"
        )
        return problems
    normalized_entries: list[dict[str, str]] = []
    for entry in entries:
        relative = entry["path"]
        path = root / Path(*relative.split("/"))
        try:
            normalized = (
                path.read_bytes()
                .replace(b"\r\n", b"\n")
                .replace(b"\r", b"\n")
            )
        except OSError as error:
            problems.append(
                f"{relative}: cannot read feed file: {error}"
            )
            continue
        actual = hashlib.sha256(normalized).hexdigest()
        if actual != entry["sha256"]:
            problems.append(
                f"{relative}: feed file digest differs"
            )
        normalized_entries.append(
            {"path": relative, "sha256": entry["sha256"]}
        )
    payload = {
        "bundle": manifest["bundle"],
        "files": normalized_entries,
        "majorVersion": manifest["majorVersion"],
        "schemaVersion": manifest["schemaVersion"],
    }
    if canonical_sha256(payload) != EXPECTED_CONTRACT_SHA256:
        problems.append(
            "feed aggregate digest differs from the reviewed pin"
        )
    return problems


def validate_no_herald_network_dependency() -> list[str]:
    patterns = (
        re.compile(r"https?://", re.IGNORECASE),
        re.compile(r"\bgit\s+clone\b", re.IGNORECASE),
    )
    candidates = [
        path
        for path in (ROOT / ".github/workflows").iterdir()
        if path.is_file()
        and path.suffix.casefold() in {".yml", ".yaml"}
        and path.name != "runtime.yml"
    ]
    for project in PROJECTS:
        candidates.extend(
            path
            for path in project.parent.rglob("*.cs")
            if "bin" not in path.parts and "obj" not in path.parts
        )
        candidates.extend(project.parent.glob("*.csproj"))
        candidates.append(project.parent / "host.json")
    return validate_runtime_network_paths(candidates, patterns)


def validate_runtime_network_paths(
    paths: list[Path],
    patterns: tuple[re.Pattern[str], ...] | None = None,
) -> list[str]:
    problems: list[str] = []
    selected_patterns = patterns or (
        re.compile(r"https?://", re.IGNORECASE),
        re.compile(r"\bgit\s+clone\b", re.IGNORECASE),
    )
    for path in paths:
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            problems.append(f"{path}: cannot inspect runtime input")
            continue
        for pattern in selected_patterns:
            if pattern.search(text):
                problems.append(
                    f"{path}: runtime build contains a remote dependency"
                )
                break
    return problems


def validate_no_runtime_configuration() -> list[str]:
    problems: list[str] = []
    for project in PROJECTS:
        directory = project.parent
        if (directory / "local.settings.json").exists():
            problems.append(
                f"{directory}: committed local settings are forbidden"
            )
        for path in directory.rglob("*.cs"):
            problems.extend(
                public_text_problems(
                    path, path.read_text(encoding="utf-8")
                )
            )
        for path in directory.rglob("*.json"):
            problems.extend(
                public_text_problems(
                    path, path.read_text(encoding="utf-8")
                )
            )
    return problems


def enumerate_changed_paths(
    base: str | None,
    head: str,
) -> tuple[set[str], list[str]]:
    if base is None:
        return set(), []
    completed = subprocess.run(
        [
            "git",
            "-C",
            str(ROOT),
            "diff",
            "--name-only",
            "--no-renames",
            "-z",
            f"{base}..{head}",
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    if completed.returncode != 0:
        return set(), [
            "cannot enumerate changed paths: "
            f"{completed.stderr.strip()}"
        ]
    if "\0" in completed.stdout:
        values = completed.stdout.split("\0")
    else:
        values = completed.stdout.splitlines()
    return {value for value in values if value}, []


def validate_changed_paths(
    base: str | None, head: str
) -> list[str]:
    changed, problems = enumerate_changed_paths(base, head)
    if problems:
        return problems
    problems: list[str] = []
    for relative in sorted(changed):
        if change_path_allowed(relative):
            continue
        problems.append(f"{relative}: outside reviewed allowed paths")
    return problems


def change_path_allowed(relative: str) -> bool:
    return relative in ALLOWED_CHANGE_FILES or any(
        relative.startswith(prefix)
        for prefix in ALLOWED_CHANGE_PREFIXES
    )


def validate_repository_hygiene(
    checker: Path | None = None,
) -> list[str]:
    path = checker or ROOT / "tools/hygiene/check.py"
    if not path.is_file():
        return []
    completed = subprocess.run(
        [sys.executable, "-B", str(path), "--ci"],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
    )
    if completed.returncode != 0:
        return ["repository hygiene checks failed"]
    return []


def validate_policy_scope(
    base: str | None,
    head: str,
) -> list[str]:
    changed, problems = enumerate_changed_paths(base, head)
    if problems:
        return problems
    modified = sorted(
        relative
        for relative in changed
        if relative in PROTECTED_POLICY_PATHS
        or any(
            relative.startswith(prefix)
            for prefix in PROTECTED_POLICY_PREFIXES
        )
    )
    if modified:
        return [
            "PR changes protected trusted policy path(s): "
            + ", ".join(modified)
        ]
    return []


def validate_policy_only() -> list[str]:
    problems = validate_public_surface()
    problems.extend(validate_workflows())
    requirements = ROOT / "tools/ci/requirements.txt"
    try:
        if requirements.read_text(
            encoding="utf-8"
        ).splitlines() != ["PyYAML==6.0.3"]:
            problems.append(
                f"{requirements}: policy parser pin differs"
            )
    except OSError as error:
        problems.append(
            f"{requirements}: cannot read parser pin: {error}"
        )
    for relative in (
        "tools/ci/check_build.py",
        "tools/ci/check_preview.py",
        "tools/ci/check_open_prs.py",
    ):
        path = ROOT / relative
        if not path.is_file() or path_is_link(path):
            problems.append(
                f"{path}: trusted policy file is missing or linked"
            )
        elif relative.endswith(".py"):
            completed = subprocess.run(
                [sys.executable, "-m", "py_compile", str(path)],
                cwd=ROOT,
                check=False,
                capture_output=True,
                text=True,
            )
            if completed.returncode != 0:
                problems.append(
                    f"{path}: trusted policy does not compile"
                )
    tests = subprocess.run(
        [
            sys.executable,
            "-B",
            str(ROOT / "tools/ci/test_check_open_prs.py"),
        ],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
    )
    if tests.returncode != 0:
        problems.append(
            "trusted policy tests failed: "
            + (tests.stderr or tests.stdout).strip()
        )
    return problems


def run_checks(
    *,
    base: str | None = None,
    head: str = "HEAD",
    data_only: bool = False,
    policy_only: bool = False,
) -> list[str]:
    problems: list[str] = []
    if policy_only:
        return validate_policy_only()
    if data_only:
        problems.extend(
            validate_policy_scope(base, head)
        )
    problems.extend(validate_public_surface())
    problems.extend(
        validate_shared_project_graph(
            (ROOT / "Directory.Build.props").read_text(
                encoding="utf-8"
            )
        )
    )
    problems.extend(
        validate_solution(ROOT / "Augur.slnx")
    )
    for project in PROJECTS:
        problems.extend(validate_project(project))
        if not data_only:
            problems.extend(validate_evaluated_project(project))
    problems.extend(validate_package_pins())
    problems.extend(validate_workflows())
    problems.extend(validate_contract_pin())
    problems.extend(validate_no_herald_network_dependency())
    problems.extend(validate_no_runtime_configuration())
    problems.extend(validate_changed_paths(base, head))
    if not data_only:
        problems.extend(validate_repository_hygiene())
    return problems


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base")
    parser.add_argument("--head", default="HEAD")
    parser.add_argument("--data-only", action="store_true")
    parser.add_argument("--policy-only", action="store_true")
    arguments = parser.parse_args()
    problems = run_checks(
        base=arguments.base,
        head=arguments.head,
        data_only=arguments.data_only,
        policy_only=arguments.policy_only,
    )
    if problems:
        for problem in problems:
            print(f"FAIL: {problem}")
        return 1
    print("Augur build boundary: pass")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
