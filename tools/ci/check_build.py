#!/usr/bin/env python3
"""Verify the Augur WP-006 build and workflow trust boundaries."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import shutil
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
)
LOCKS = (
    ROOT / "src/Brain/packages.lock.json",
    ROOT / "src/Hands/packages.lock.json",
    ROOT / "src/ScopeController/packages.lock.json",
    ROOT / "src/Librarian/packages.lock.json",
    ROOT / "src/Registrar/packages.lock.json",
    ROOT / "tests/build/Augur.Build.Tests/packages.lock.json",
)
EXPECTED_SOLUTION_PROJECTS = {
    "src/Brain/Brain.csproj",
    "src/Hands/Hands.csproj",
    "src/ScopeController/ScopeController.csproj",
    "src/Librarian/Librarian.csproj",
    "src/Registrar/Registrar.csproj",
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
EXPECTED_FLEX_PROOF_FILE_SHA256 = {
    "iac/proof/flex/expected-inventory.json": "8b2cf001999c1591a3e4a8224189480212ed773599099ac981e9fb9b6323a077",
    "iac/proof/flex/main.bicep": "d1a08a0737efd4ff81acdc723ed5574ea91f469feadab168dbbd90fc8357f3c5",
    "iac/proof/flex/parameters.proof.json": "1976bd8d11f99b73d4e3bb8dbaf6ac29b29cbea17cee0f4cab35529f42983c12",
    "tests/build/test_flex_proof.py": "79689cb7092d70e3150bd966d9a04ae742929766f07aee665235665f3edb7e39",
    "tests/proof/flex/Augur.FlexProof.Tests/Augur.FlexProof.Tests.csproj": "e02205bf64b24062f646e2a67afd6696b8fd8822f2894700a42da72645a89315",
    "tests/proof/flex/Augur.FlexProof.Tests/ProofInvocationTests.cs": "ab2736aee2297b8ee70677af6c582b9788b50903fa1e3bf0eafdf3c708948dcd",
    "tests/proof/flex/Augur.FlexProof.Tests/packages.lock.json": "82f95feeb277d471372005d70ae22a893a3c6870f6391c0cf383ced2a0a48d02",
    "tools/proof/flex/Augur.FlexProof.csproj": "d0a5e725c260dd5fb7dc04152e6b9f7e74f5ebd25ef05d60877218316337d04f",
    "tools/proof/flex/Directory.Packages.props": "3ff565ea56db39d19fa83ddd4c683aba95175e03dca16a7ff11a75b9eb7d4f92",
    "tools/proof/flex/Program.cs": "1a83b58d3c4eb0e652be01dec5262fb7b84b3fd91d10a2d9ddb42b78d85cc301",
    "tools/proof/flex/ProofInvocation.cs": "e7ae4380b6b918117a3b07342c5062f65bf00d752014d183890c3e53466e5e45",
    "tools/proof/flex/SyntheticInvocationFunction.cs": "896fb7a41983024585343c73d6b7d733ed8661f5fc14225417de293ca5344b0f",
    "tools/proof/flex/cleanup.py": "72e343288c9b4e3776c96f06718b5228e6b5a063568b1db71c3e4bdd7e1ca2ab",
    "tools/proof/flex/host.json": "3d7d9bdda35a1cbf9ef729d304e075cf64cc47cbf45b35610085e1b8fbf1e902",
    "tools/proof/flex/live_probe.py": "eedda203bb207fc168d51308086187eaec6b70c87eb23d00879574d8d3399ec7",
    "tools/proof/flex/owner_setup.ps1": "4ff01896631793c8ab74c7441393038be1fc07fde8960b48e39ec8eff1eff6ee",
    "tools/proof/flex/owner_teardown.ps1": "55890754c9b08c777a2d00601aae84640aa029e7e3617cd5bab7d4e0ae75111e",
    "tools/proof/flex/package.py": "a5b53e5ecda118c3a1174c520063d13d7160150b0fde560e158e11be35cefaaa",
    "tools/proof/flex/packages.lock.json": "e4cda87376a61829a4559544dc7b0cef3c0631b7aa0d240bb0d2a7bc419d8218",
    "tools/proof/flex/validate.py": "262aa53bb59f9a2b7cb6cc66c9f381eb960b0c2115346f5886463e860af63020",
}
ALLOWED_MODULES = (
    "br/public:avm/res/web/site:0.24.1",
    "br/public:avm/res/storage/storage-account:0.33.4",
    "br/public:avm/res/managed-identity/"
    "user-assigned-identity:0.6.0",
)
EXPECTED_WORKFLOWS = {
    "preview.yml",
    "validate.yml",
    "deploy.yml",
    "docs.yml",
}
ALLOWED_ACTIONS = {
    "actions/checkout",
    "actions/configure-pages",
    "actions/deploy-pages",
    "actions/download-artifact",
    "actions/setup-dotnet",
    "actions/upload-artifact",
    "actions/upload-pages-artifact",
    "azure/login",
}
EXPECTED_PYYAML_VERSION = "6.0.3"
EXPECTED_COMPILED_IAC_SHA256 = (
    "54b413ba32f34ec3d7db2fccf13219d81a7e"
    "227f0e5ffb64954bb13789c6577b"
)
EXPECTED_VALIDATE_WORKFLOW_SHA256 = (
    "7f6d6b0a0b5f01bed91ab157a59bb796c1d2559c2"
    "f8d692f3c3cab9e4cc0e8f9"
)
EXPECTED_PREVIEW_WORKFLOW_SHA256 = (
    "99ab93c3128c1e17431daa18830efe1b9b1a7bb"
    "3359a098192ae5edbf54c5b4b"
)
EXPECTED_DEPLOY_WORKFLOW_SHA256 = (
    "54a2585e1b8b44724d1a6d21e1fc2af9e7cdd"
    "055a650f2e5d672a916389fdd4a"
)
EXPECTED_DOCS_WORKFLOW_SHA256 = (
    "43286812d17a3921c149c4ebed990e5283a7359"
    "fc6c772b49ab7fd63d0d1ca95"
)
EXPECTED_BICEP_SOURCE_SHA256 = (
    "e054383c5407a4b42b95656f2eaa3b8292d9d4a"
    "23f7a5b8b8bd20a040d2282ba"
)
EXPECTED_IAC_PARAMETERS_SHA256 = (
    "0716f1036a76afd49bb53165240848100b4f1ffe4"
    "2e499a085e3a6f1ad1eeb01"
)
EXPECTED_IAC_INVENTORY_FILE_SHA256 = (
    "b7036d925b83f36c960d063c44493a911cd780c4"
    "baa9882bd43ddd077f06f527"
)
EXPECTED_IAC_INVENTORY = {
    "schemaVersion": 1,
    "scope": "resourceGroup",
    "workerNames": [
        "brain",
        "hands",
        "scope-controller",
        "librarian",
        "registrar",
    ],
    "modules": {
        "br/public:avm/res/managed-identity/"
        "user-assigned-identity:0.6.0": 1,
        "br/public:avm/res/storage/storage-account:0.33.4": 1,
        "br/public:avm/res/web/site:0.24.1": 1,
    },
    "identityPerWorker": True,
    "rawResourceTypes": {
        "Microsoft.Web/serverfarms": 1,
    },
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
)
ALLOWED_CHANGE_PREFIXES = (
    "src/Brain/",
    "src/Hands/",
    "src/ScopeController/",
    "src/Librarian/",
    "src/Registrar/",
    "iac/runtime/",
    ".github/workflows/",
    "iac/proof/",
    "iac/proof/flex/",
    "tools/proof/flex/",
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
    "tests/proof/flex/",
)
ALLOWED_CHANGE_FILES = {
    ".azure/deployment-plan.md",
    ".github/CODEOWNERS",
    ".github/dependabot.yml",
    ".github/PULL_REQUEST_TEMPLATE.md",
    "CONTRIBUTING.md",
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
    ".github/workflows/deploy.yml",
    ".github/workflows/docs.yml",
    "tools/ci/check_build.py",
    "tools/ci/check_preview.py",
    "tools/ci/test_check_open_prs.py",
    "tools/ci/check_open_prs.py",
    "tools/ci/requirements.txt",
}
PROTECTED_POLICY_PREFIXES = (
    "tools/ci/",
)


def public_text_problems(path: Path, text: str) -> list[str]:
    return [
        f"{path}: prohibited pattern {pattern.pattern}"
        for pattern in FORBIDDEN_TEXT
        if pattern.search(text) is not None
    ]


def validate_flex_proof_files() -> list[str]:
    problems: list[str] = []
    for relative, expected in EXPECTED_FLEX_PROOF_FILE_SHA256.items():
        path = ROOT / relative
        if not path.is_file() or path.is_symlink():
            problems.append(f"{relative}: reviewed Flex proof file is missing or linked")
            continue
        if file_sha256(path) != expected:
            problems.append(f"{relative}: reviewed Flex proof digest differs")
    expected_paths = set(EXPECTED_FLEX_PROOF_FILE_SHA256)
    actual_paths = {
        str(path.relative_to(ROOT)).replace("\\", "/")
        for root in (
            ROOT / "iac/proof/flex",
            ROOT / "tools/proof/flex",
            ROOT / "tests/proof/flex",
        )
        if root.exists()
        for path in root.rglob("*")
        if path.is_file()
        and not any(
            part in {"bin", "obj", "__pycache__"}
            for part in path.parts
        )
        and path.suffix != ".pyc"
    }
    actual_paths.add("tests/build/test_flex_proof.py")
    unexpected = sorted(actual_paths - expected_paths)
    if unexpected:
        problems.append(
            "unexpected reviewed Flex proof files: " + ", ".join(unexpected)
        )
    return problems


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
            f"{path}: evaluated worker properties differ from the proof"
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


def validate_deploy_workflow(text: str) -> list[str]:
    document, problems = load_workflow(text)
    if document is None:
        return problems
    if canonical_sha256(document) != EXPECTED_DEPLOY_WORKFLOW_SHA256:
        problems.append(
            "deploy workflow structure differs from the reviewed policy"
        )
    jobs = workflow_jobs(document)
    if workflow_triggers(document) != {"workflow_dispatch"}:
        problems.append(
            "deploy workflow triggers are not exactly workflow_dispatch"
        )
    if workflow_triggers(document) - {"workflow_dispatch"}:
        problems.append("deploy workflow has an automatic trigger")
    inputs = (
        document.get("on", {})
        .get("workflow_dispatch", {})
        .get("inputs", {})
        if isinstance(document.get("on"), dict)
        and isinstance(document["on"].get("workflow_dispatch"), dict)
        else {}
    )
    if set(inputs) != {
        "commit",
        "template_sha256",
        "compiled_template_sha256",
        "parameters_sha256",
        "package_sha256",
        "operation",
    }:
        problems.append("deploy workflow inputs are not exact")
    if set(jobs) != {"guard", "build_package", "deploy_boundary"}:
        problems.append(
            "deploy workflow jobs are not exactly guard, build_package and deploy_boundary"
        )
    if document.get("permissions") != {"contents": "read"}:
        problems.append(
            "deploy workflow top-level permissions differ from contents: read"
        )
    guard = jobs.get("guard", {})
    build = jobs.get("build_package", {})
    boundary = jobs.get("deploy_boundary", {})
    if guard.get("permissions") is not None:
        problems.append("deploy guard overrides permissions")
    if (
        build.get("permissions") is not None
        or build.get("environment") is not None
        or workflow_secret_refs(build)
    ):
        problems.append("deploy package build crosses the protected boundary")
    if build.get("needs") != "guard" or (
        isinstance(build.get("if"), str)
        and "needs.guard.outputs.authorized == 'true'" not in build["if"]
    ):
        problems.append("deploy package build is not gated by the guard")
    if boundary.get("needs") != ["guard", "build_package"]:
        problems.append("deploy boundary does not require the guard and build")
    boundary_condition = boundary.get("if")
    if (
        not isinstance(boundary_condition, str)
        or "needs.guard.outputs.authorized == 'true'" not in boundary_condition
        or "needs.build_package.result == 'success'" not in boundary_condition
    ):
        problems.append("deploy boundary dependencies are not exact")
    if boundary.get("environment") != "deploy":
        problems.append("deploy workflow has no protected deploy environment")
    if boundary.get("permissions") != {
        "contents": "read",
        "id-token": "write",
    }:
        problems.append(
            "deploy boundary permissions differ from the WP-010 OIDC boundary"
        )
    boundary_environment = boundary.get("env", {})
    expected_secrets = {
        "AZURE_CLIENT_ID": "${{ secrets.AZURE_CLIENT_ID }}",
        "AZURE_TENANT_ID": "${{ secrets.AZURE_TENANT_ID }}",
        "AZURE_SUBSCRIPTION_ID": "${{ secrets.AZURE_SUBSCRIPTION_ID }}",
    }
    if (
        not isinstance(boundary_environment, dict)
        or any(
            boundary_environment.get(name) != value
            for name, value in expected_secrets.items()
        )
    ):
        problems.append(
            "deploy boundary secret bindings differ from the OIDC allowlist"
        )
    all_secret_names: set[str] = set()
    for reference in workflow_secret_refs(document):
        all_secret_names.update(
            re.findall(r"secrets\.([A-Za-z0-9_]+)", reference)
        )
    if (
        all_secret_names != set(expected_secrets)
        or len(workflow_secret_refs(document)) != 3
    ):
        problems.append(
            "deploy workflow references secrets outside the exact OIDC set"
        )
    for step in boundary.get("steps", []):
        if workflow_secret_refs(step):
            problems.append("deploy step reads a secret expression directly")
    boundary_scripts = [
        step["run"]
        for step in boundary.get("steps", [])
        if isinstance(step, dict) and isinstance(step.get("run"), str)
    ]
    for build_input in (
        "dotnet ",
        "az bicep ",
        "tools/proof/flex/package.py",
        "--template-file iac/proof/flex/main.bicep",
    ):
        if any(build_input in script for script in boundary_scripts):
            problems.append(
                f"deploy boundary executes repository build input {build_input.strip()}"
            )
    checkouts = [
        step
        for _, step in workflow_steps(document)
        if isinstance(step.get("uses"), str)
        and step["uses"].startswith("actions/checkout@")
    ]
    if not checkouts or any(
        not isinstance(step.get("with"), dict)
        or step["with"].get("persist-credentials") != "false"
        or step["with"].get("ref") != "main"
        for step in checkouts
    ):
        problems.append(
            "deploy workflow checkout is not pinned to main without persisted credentials"
        )
    scripts = workflow_run_scripts(document)
    active_lines = {
        line.strip()
        for script in scripts
        for line in script.splitlines()
        if line.strip()
        and not line.lstrip().startswith("#")
    }
    required_lines = {
        'test "$GITHUB_REF" = "refs/heads/main"',
        "printf '%s\\n' \"$EXPECTED_COMMIT\" | "
        "grep -Eq '^[0-9a-f]{40}$'",
        'git cat-file -e "$EXPECTED_COMMIT^{commit}"',
        'git merge-base --is-ancestor "$EXPECTED_COMMIT" origin/main',
        'test "$EXPECTED_TEMPLATE" = "$(git show '
        '"$EXPECTED_COMMIT:iac/proof/flex/main.bicep" | '
        'sha256sum | cut -d\' \' -f1)"',
        'test "$EXPECTED_PARAMETERS" = "$(git show '
        '"$EXPECTED_COMMIT:iac/proof/flex/parameters.proof.json" | '
        'sha256sum | cut -d\' \' -f1)"',
        'test "$EXPECTED_PACKAGE" = "$ACTUAL_PACKAGE"',
        'case "$OPERATION" in deploy|cleanup) ;; *) exit 1 ;; esac',
    }
    missing_lines = required_lines - active_lines
    if missing_lines:
        problems.append(
            "deploy workflow is missing active exact ancestry or digest checks"
        )
        for missing in sorted(missing_lines):
            if "sha256sum" in missing:
                problems.append(
                    f"deploy workflow is missing exact digest check {missing}"
                )
    if (
        "printf '%s\\n' \"$EXPECTED_COMMIT\" | "
        "grep -Eq '^[0-9a-f]{40}$'"
        not in active_lines
    ):
        problems.append(
            "deploy workflow does not require a canonical commit SHA"
        )
    for command in (
        "terraform apply",
        "terraform destroy",
        "az group delete",
        "az rest",
        "az identity create",
        "az identity delete",
        "az role assignment create",
        "az role assignment delete",
        "gh release",
        "git push",
    ):
        if any(
            command in script.casefold()
            for script in scripts
        ):
            problems.append(
                f"deploy workflow contains forbidden command {command}"
            )
    required_markers = (
        "azure/login@a641126d1b8aa4d1fa005f4f92df94a3a4c4c906",
        "az extension add --name log-analytics --version 1.0.0b3",
        "Storage Queue Data Message Sender",
        "az role definition list",
        "Storage Blob Data Owner",
        'storageBlobDataOwnerRoleId="$STORAGE_BLOB_DATA_OWNER_ROLE_ID"',
        'storageQueueDataContributorRoleId="$STORAGE_QUEUE_DATA_CONTRIBUTOR_ROLE_ID"',
        'monitoringMetricsPublisherRoleId="$MONITORING_METRICS_PUBLISHER_ROLE_ID"',
        "actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093",
        "for attempt in $(seq 1 21)",
        "sleep 30",
        "compiled_template_sha256",
        "Verify downloaded package before login",
        "flex-proof-template.json.sha256",
        "--template-file artifacts/flex-proof/flex-proof-template.json",
        "az deployment group create",
        "az functionapp deployment source config-zip",
        "tools/proof/flex/live_probe.py",
        "tools/proof/flex/cleanup.py",
        'git checkout --detach "$EXPECTED_COMMIT"',
    )
    if any(marker not in text for marker in required_markers):
        problems.append("deploy workflow is missing exact WP-010 execution")
    if text.find("Build the exact deployment package") > text.find(
        "Log in with GitHub OIDC"
    ):
        problems.append("deploy workflow authenticates before package verification")
    if text.find("Verify downloaded package before login") > text.find(
        "Log in with GitHub OIDC"
    ):
        problems.append("deploy workflow authenticates before artifact verification")
    if document.get("concurrency") != {
        "group": "wp010-flex-proof-deploy",
        "cancel-in-progress": "false",
    }:
        problems.append("deploy workflow concurrency is not serialized")
    if re.search(
        r"az role assignment list[^\n]*--assignee(?:\s+|=)",
        text,
    ):
        problems.append("deploy workflow resolves RBAC through Microsoft Graph")
    collision_markers = (
        "Refuse resource collisions before deployment",
        'required="${4:-optional}"',
        'test "$(jq \'length\' <<<"$matches")" -le 1',
        'test "${actual_type,,}" = "${resource_type,,}"',
        'preflight "log-tinodo-monitoring-proof-010" '
        '"Microsoft.OperationalInsights/workspaces" "herald" required',
        "vnet-tinodo-monitoring-flex-proof-010",
        "nsg-tinodo-monitoring-flex-proof-010",
        "Microsoft.Network/networkSecurityGroups",
        "Microsoft.Network/privateEndpoints",
        "Microsoft.ContainerInstance/containerGroups",
        "snet-private-probe",
        'test "$(jq -r \'.[0].tags.role\' <<<"$RUNTIME_IDENTITY")" = "runtime"',
        'test "$(jq -r \'.[0].clientId\' <<<"$RUNTIME_IDENTITY")" '
        '!= "$AZURE_CLIENT_ID"',
    )
    if (
        any(marker not in text for marker in collision_markers)
        or text.find("Refuse resource collisions before deployment")
        > text.find("az deployment group create")
    ):
        problems.append(
            "deploy workflow does not preflight exact proof identity "
            "and resource collisions"
        )
    problems.extend(
        validate_action_steps("<deploy workflow>", document)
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
        ("deploy.yml", validate_deploy_workflow),
        ("docs.yml", validate_docs_workflow),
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


def validate_iac_text(path: Path, text: str) -> list[str]:
    active_text = strip_bicep_comments(text)
    problems = public_text_problems(path, active_text)
    for module in ALLOWED_MODULES:
        if module not in active_text:
            problems.append(f"{path}: missing pinned module {module}")
    module_refs = re.findall(
        r"(?m)^[ \t]*module\s+\w+\s+'([^']+)'",
        active_text,
    )
    if (
        set(module_refs) != set(ALLOWED_MODULES)
        or len(module_refs) != len(ALLOWED_MODULES)
    ):
        problems.append(
            f"{path}: AVM modules differ from the exact allowlist"
        )
    expected = EXPECTED_IAC_INVENTORY
    for module, expected_count in expected.get(
        "modules", {}
    ).items():
        if module_refs.count(module) != expected_count:
            problems.append(
                f"{path}: module count differs for {module}"
            )
    worker_names = expected.get("workerNames", [])
    if len(worker_names) != 5:
        problems.append(f"{path}: expected five workers")
    worker_match = re.search(
        r"var\s+workerNames\s*=\s*\[(?P<body>.*?)\]",
        active_text,
        flags=re.DOTALL,
    )
    declared_workers = (
        re.findall(r"'([^']+)'", worker_match.group("body"))
        if worker_match is not None
        else []
    )
    if declared_workers != worker_names:
        problems.append(
            f"{path}: declared worker set differs from the proof"
        )
    for worker_name in worker_names:
        if worker_name not in declared_workers:
            problems.append(
                f"{path}: worker {worker_name!r} is missing from inventory"
            )
    parameter_names = set(
        re.findall(
            r"(?m)^[ \t]*param\s+([A-Za-z0-9_]+)\s+",
            active_text,
        )
    )
    if parameter_names != {
        "location",
        "namePrefix",
        "storageAccountName",
    }:
        problems.append(
            f"{path}: Bicep parameter declarations differ from the proof"
        )
    if expected.get("identityPerWorker") is True:
        if (
            "module identities " not in active_text
            or "for workerName in workerNames" not in active_text
            or "identities[index].outputs.resourceId"
            not in active_text
            or "identities[0].outputs.resourceId"
            in active_text
        ):
            problems.append(
                f"{path}: each worker does not have its own identity"
            )
    raw_types = set(
        re.findall(
            r"(?m)^\s*resource\s+\w+\s+'([^'@]+)@",
            active_text,
        )
    )
    expected_raw = set(expected.get("rawResourceTypes", {}))
    if raw_types != expected_raw:
        problems.append(
            f"{path}: raw resource types differ from the exact inventory"
        )
    for forbidden in (
        "Microsoft.CognitiveServices/",
        "roleAssignments:",
        "modelEndpoint",
        "modelDeployment",
        "writerIdentity",
    ):
        if forbidden in active_text:
            problems.append(
                f"{path}: observe proof contains forbidden live path {forbidden}"
            )
    for resource_type, expected_count in expected.get(
        "rawResourceTypes", {}
    ).items():
        if active_text.count(
            f"'{resource_type}@"
        ) != expected_count:
            problems.append(
                f"{path}: raw resource inventory differs for {resource_type}"
            )
    return problems


def strip_bicep_comments(text: str) -> str:
    result: list[str] = []
    index = 0
    in_string = False
    block_comment = False
    while index < len(text):
        char = text[index]
        following = text[index + 1] if index + 1 < len(text) else ""
        if block_comment:
            if char == "*" and following == "/":
                block_comment = False
                index += 2
            else:
                if char == "\n":
                    result.append(char)
                index += 1
            continue
        if in_string:
            result.append(char)
            if char == "'" and following == "'":
                result.append(following)
                index += 2
                continue
            if char == "'":
                in_string = False
            index += 1
            continue
        if char == "'":
            in_string = True
            result.append(char)
            index += 1
            continue
        if char == "/" and following == "/":
            newline = text.find("\n", index + 2)
            if newline == -1:
                break
            result.append("\n")
            index = newline + 1
            continue
        if char == "/" and following == "*":
            block_comment = True
            index += 2
            continue
        result.append(char)
        index += 1
    return "".join(result)


def validate_iac_parameters_value(value: Any) -> list[str]:
    if not isinstance(value, dict):
        return ["iac parameters: expected an object"]
    required = {
        "$schema",
        "contentVersion",
        "parameters",
    }
    if set(value) != required:
        return ["iac parameters: fields are not exact"]
    if (
        value["$schema"]
        != "https://schema.management.azure.com/schemas/"
        "2019-04-01/deploymentParameters.json#"
        or value["contentVersion"] != "1.0.0.0"
    ):
        return ["iac parameters: schema or version differs"]
    parameters = value["parameters"]
    if (
        not isinstance(parameters, dict)
        or set(parameters)
        != {"location", "namePrefix", "storageAccountName"}
    ):
        return ["iac parameters: parameter names differ from the proof"]
    for name, item in parameters.items():
        if (
            not isinstance(item, dict)
            or set(item) != {"value"}
            or not isinstance(item["value"], str)
        ):
            return [f"iac parameters: {name} is not a literal string"]
        if public_text_problems(
            Path("iac/proof/parameters.proof.json"),
            item["value"],
        ):
            return [f"iac parameters: {name} contains prohibited data"]
    return []


def compile_bicep(path: Path) -> tuple[dict[str, Any] | None, list[str]]:
    executable = shutil.which("az") or shutil.which("az.cmd")
    if executable is None:
        return None, ["Azure CLI/Bicep is not available for IaC validation"]
    arguments = [
        executable,
        "bicep",
        "build",
        "--file",
        str(path),
        "--stdout",
    ]
    command: list[str] | str = arguments
    shell = False
    if os.name == "nt" and executable.casefold().endswith(".cmd"):
        command = subprocess.list2cmdline(arguments)
        shell = True
    completed = subprocess.run(
        command,
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
        shell=shell,
    )
    if completed.returncode != 0:
        return None, [
            "Bicep compilation failed: "
            + (completed.stderr or completed.stdout).strip()
        ]
    try:
        template = json.loads(completed.stdout)
    except json.JSONDecodeError as error:
        return None, [
            f"Bicep output is invalid JSON: {error}"
        ]
    if not isinstance(template, dict):
        return None, ["Bicep output is not an object"]
    return template, []


def canonical_sha256(value: Any) -> str:
    encoded = json.dumps(
        value,
        ensure_ascii=True,
        allow_nan=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def file_sha256(path: Path) -> str:
    normalized = (
        path.read_bytes()
        .replace(b"\r\n", b"\n")
        .replace(b"\r", b"\n")
    )
    return hashlib.sha256(normalized).hexdigest()


def validate_compiled_iac(
    template: Any,
) -> list[str]:
    if not isinstance(template, dict):
        return ["compiled IaC is not an object"]
    problems: list[str] = []
    if canonical_sha256(template) != EXPECTED_COMPILED_IAC_SHA256:
        problems.append(
            "compiled IaC digest differs from the reviewed template"
        )
    parameters = template.get("parameters")
    if not isinstance(parameters, dict) or set(parameters) != {
        "location",
        "namePrefix",
        "storageAccountName",
    }:
        problems.append(
            "compiled IaC parameter set differs from the proof"
        )
    variables = template.get("variables")
    if not isinstance(variables, dict) or variables.get(
        "workerNames"
    ) != EXPECTED_IAC_INVENTORY["workerNames"]:
        problems.append(
            "compiled IaC worker set differs from the proof"
        )
    resources = template.get("resources")
    if not isinstance(resources, dict):
        problems.append(
            "compiled IaC resources are not a symbolic object"
        )
        return problems
    expected_resources = {
        "flexPlan": "Microsoft.Web/serverfarms",
        "identities": "Microsoft.Resources/deployments",
        "storage": "Microsoft.Resources/deployments",
        "workers": "Microsoft.Resources/deployments",
    }
    if set(resources) != set(expected_resources):
        problems.append(
            "compiled IaC root resource keys differ from the proof"
        )
    for name, resource_type in expected_resources.items():
        resource = resources.get(name)
        if (
            not isinstance(resource, dict)
            or resource.get("type") != resource_type
        ):
            problems.append(
                f"compiled IaC root resource {name!r} differs"
            )
    identities = resources.get("identities")
    workers = resources.get("workers")
    if not isinstance(identities, dict) or identities.get("copy") != {
        "name": "identities",
        "count": "[length(variables('workerNames'))]",
    }:
        problems.append(
            "compiled IaC identities are not one copy per worker"
        )
    if not isinstance(workers, dict) or workers.get("copy") != {
        "name": "workers",
        "count": "[length(variables('workerNames'))]",
    }:
        problems.append(
            "compiled IaC workers are not one copy per worker"
        )
    worker_parameters = (
        workers.get("properties", {}).get("parameters", {})
        if isinstance(workers, dict)
        else {}
    )
    managed = worker_parameters.get("managedIdentities", {}).get(
        "value", {}
    )
    expected_identity = [
        "[reference(format('identities[{0}]', "
        "copyIndex())).outputs.resourceId.value]"
    ]
    if managed.get("userAssignedResourceIds") != expected_identity:
        problems.append(
            "compiled IaC does not bind worker n to identity n"
        )
    module_parameter_sets = {
        "identities": {
            "name",
            "location",
            "enableTelemetry",
            "tags",
        },
        "storage": {
            "name",
            "location",
            "kind",
            "skuName",
            "allowSharedKeyAccess",
            "defaultToOAuthAuthentication",
            "publicNetworkAccess",
            "allowBlobPublicAccess",
            "minimumTlsVersion",
            "requireInfrastructureEncryption",
            "enableTelemetry",
            "tags",
        },
        "workers": {
            "name",
            "location",
            "kind",
            "serverFarmResourceId",
            "managedIdentities",
            "httpsOnly",
            "clientAffinityEnabled",
            "storageAccountRequired",
            "siteConfig",
            "configs",
            "publicNetworkAccess",
            "basicPublishingCredentialsPolicies",
            "enableTelemetry",
            "tags",
        },
    }
    for name, expected_set in module_parameter_sets.items():
        module = resources.get(name)
        actual = (
            module.get("properties", {}).get("parameters", {})
            if isinstance(module, dict)
            else {}
        )
        if set(actual) != expected_set:
            problems.append(
                f"compiled IaC {name} module parameters differ"
            )
    outputs = template.get("outputs")
    if not isinstance(outputs, dict) or set(outputs) != {
        "identityResourceIds",
        "storageResourceId",
        "workerResourceIds",
    }:
        problems.append("compiled IaC output set differs from the proof")
    return problems


def validate_iac(
    *,
    data_only: bool = False,
) -> list[str]:
    path = ROOT / "iac/proof/main.bicep"
    if not path.is_file():
        return [f"{path}: proof template is missing"]
    problems = validate_iac_text(
        path, path.read_text(encoding="utf-8")
    )
    inventory_path = ROOT / "iac/proof/expected-inventory.json"
    try:
        inventory = json.loads(
            inventory_path.read_text(encoding="utf-8")
        )
    except (
        OSError,
        UnicodeDecodeError,
        json.JSONDecodeError,
    ) as error:
        problems.append(f"{inventory_path}: invalid inventory: {error}")
    else:
        if inventory != EXPECTED_IAC_INVENTORY:
            problems.append(
                f"{inventory_path}: inventory differs from the pinned allowlist"
            )
    parameter_path = ROOT / "iac/proof/parameters.proof.json"
    try:
        parameters = json.loads(
            parameter_path.read_text(encoding="utf-8")
        )
    except (
        OSError,
        UnicodeDecodeError,
        json.JSONDecodeError,
    ) as error:
        problems.append(
            f"{parameter_path}: invalid parameters: {error}"
        )
    else:
        problems.extend(validate_iac_parameters_value(parameters))
    expected_hashes = {
        path: EXPECTED_BICEP_SOURCE_SHA256,
        parameter_path: EXPECTED_IAC_PARAMETERS_SHA256,
        inventory_path: EXPECTED_IAC_INVENTORY_FILE_SHA256,
    }
    try:
        source_hashes = {
            current_path: file_sha256(current_path)
            for current_path in expected_hashes
        }
    except OSError as error:
        problems.append(
            f"IaC source digest could not be read: {error}"
        )
        source_hashes = {}
    for current_path, expected_hash in expected_hashes.items():
        if (
            current_path in source_hashes
            and source_hashes[current_path] != expected_hash
        ):
            problems.append(
                f"{current_path}: source digest differs from the reviewed proof"
            )
    if not data_only:
        compiled, compile_problems = compile_bicep(path)
        problems.extend(compile_problems)
        if compiled is not None:
            problems.extend(validate_compiled_iac(compiled))
    return problems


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
        "sourceCommit": "ca68f1376a34be39470e822341cf1bbe2ce7f740",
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
    ]
    candidates.append(ROOT / "iac/proof/main.bicep")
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
    problems: list[str] = []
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
    problems.extend(validate_iac(data_only=data_only))
    problems.extend(validate_flex_proof_files())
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
