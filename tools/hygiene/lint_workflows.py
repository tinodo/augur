#!/usr/bin/env python3
"""Offline GitHub Actions trust-boundary linter."""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path


SCRIPT = Path(__file__).resolve()
ROOT = SCRIPT.parents[2]
PIN = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40}$")
EVENT_LINE = re.compile(r"^  ([A-Za-z][A-Za-z0-9_-]*):\s*(.*)$")
JOB_LINE = re.compile(r"^  ([A-Za-z][A-Za-z0-9_-]*):\s*$")
USES_LINE = re.compile(
    r"(?m)^\s*(?:-\s*)?uses:\s*[\"']?([^\"'\s#]+)"
)
RUNNER_LINE = re.compile(
    r"(?m)^\s*runs-on:\s*([^\n#]+)"
)
OUTPUT_COMMAND = re.compile(
    r"(?is)\b(?:echo|printf|write-output|tee|cat)\b.{0,240}"
    r"(?:secrets(?:\.|\[)|azure_(?:client|tenant|subscription)_id|"
    r"subscription_id|tenant_id|client_id|github_token)"
)
ARTIFACT_LEAK = re.compile(
    r"(?is)(?:upload-artifact|path:).{0,240}"
    r"(?:secrets(?:\.|\[)|azure_(?:client|tenant|subscription)_id|"
    r"subscription_id|tenant_id|client_id)"
)
UNTRUSTED_WORKFLOW_CHECKOUT = re.compile(
    r"(?is)(?:ref:\s*\$\{\{\s*github\.event\.workflow_run\."
    r"(?:head_sha|head_branch)|gh\s+pr\s+checkout|"
    r"git\s+(?:checkout|switch|reset)[^\n]*github\.event\.workflow_run)"
)


def uncommented_lines(text: str) -> list[str]:
    result: list[str] = []
    for line in text.splitlines():
        stripped = line.lstrip()
        if stripped.startswith("#"):
            continue
        result.append(line)
    return result


def block_after(
    lines: list[str],
    marker: str,
    *,
    marker_indent: int,
) -> list[str]:
    start = next(
        (
            index
            for index, line in enumerate(lines)
            if line.strip() == marker + ":"
            and len(line) - len(line.lstrip()) == marker_indent
        ),
        None,
    )
    if start is None:
        return []
    result: list[str] = []
    for line in lines[start + 1 :]:
        if line.strip() and len(line) - len(line.lstrip()) <= marker_indent:
            break
        result.append(line)
    return result


def workflow_events(text: str) -> set[str]:
    lines = uncommented_lines(text)
    on_block = block_after(lines, "on", marker_indent=0)
    events: set[str] = set()
    for line in on_block:
        match = EVENT_LINE.match(line)
        if match:
            events.add(match.group(1))
    return events


def job_blocks(text: str) -> dict[str, str]:
    lines = uncommented_lines(text)
    jobs = block_after(lines, "jobs", marker_indent=0)
    starts: list[tuple[str, int]] = []
    for index, line in enumerate(jobs):
        match = JOB_LINE.match(line)
        if match:
            starts.append((match.group(1), index))
    result: dict[str, str] = {}
    for item_index, (name, start) in enumerate(starts):
        end = starts[item_index + 1][1] if item_index + 1 < len(starts) else len(jobs)
        result[name] = "\n".join(jobs[start : end])
    return result


def allowed_id_token_job(path: Path, job_id: str, block: str) -> bool:
    lowered = job_id.casefold()
    if path.name == "deploy.yml":
        return (
            job_id == "deploy_boundary"
            and "environment: deploy" in block
        )
    if path.name == "docs.yml":
        return (
            "environment: github-pages" in block
            and ("deploy" in lowered or "pages" in lowered)
        )
    if "attest" in lowered and "azure/login" not in block:
        return True
    return False


def lint_workflow(path: Path, text: str) -> list[str]:
    problems: list[str] = []
    events = workflow_events(text)
    if not events:
        problems.append("workflow has no parsed event map")
    if "pull_request_target" in events:
        problems.append("workflow uses pull_request_target")
    if path.name in {"deploy.yml", "release.yml"}:
        if events != {"workflow_dispatch"}:
            problems.append(
                f"{path.name} trigger is not exactly workflow_dispatch"
            )
    for match in USES_LINE.finditer(text):
        action = match.group(1)
        if action.startswith("./"):
            continue
        if PIN.fullmatch(action) is None:
            problems.append(f"action is not pinned to a full commit SHA: {action}")
    for match in RUNNER_LINE.finditer(text):
        runner = match.group(1).strip().strip("\"'")
        if runner != "ubuntu-24.04":
            problems.append(f"runner is not the standard public runner: {runner}")
    if re.search(r"(?m)^\s*id-token:\s*write\s*$", text):
        for job_id, block in job_blocks(text).items():
            if re.search(r"(?m)^\s*id-token:\s*write\s*$", block):
                if not allowed_id_token_job(path, job_id, block):
                    problems.append(
                        f"{job_id}: id-token write is outside an allowed job"
                    )
        top_permissions = "\n".join(
            block_after(uncommented_lines(text), "permissions", marker_indent=0)
        )
        if re.search(r"(?m)^\s*id-token:\s*write\s*$", top_permissions):
            problems.append("workflow-wide id-token write is forbidden")
    if "pull_request" in events:
        if re.search(r"\$\{\{\s*(?:toJSON\()?secrets(?:\.|\[|\s|\))", text):
            problems.append("pull-request workflow references a secret")
        if re.search(r"(?m)^\s*id-token:\s*write\s*$", text):
            problems.append("pull-request workflow grants id-token write")
        if re.search(r"(?m)^\s*environment:\s*", text):
            problems.append("pull-request workflow references an environment")
    if "workflow_run" in events and UNTRUSTED_WORKFLOW_CHECKOUT.search(text):
        problems.append("workflow_run checks out or executes untrusted PR code")
    if re.search(r"(?<![A-Za-z0-9])ap-[A-Za-z0-9_-]+", text):
        problems.append("legacy ap- prefix is present")
    if OUTPUT_COMMAND.search(text):
        problems.append("workflow command prints a secret or identifier")
    if ARTIFACT_LEAK.search(text):
        problems.append("workflow artifact path contains a secret or identifier")
    if path.name == "deploy.yml":
        jobs = job_blocks(text)
        if set(jobs) != {"guard", "build_package", "deploy_boundary"}:
            problems.append(
                "deploy workflow jobs are not exactly guard, build_package and deploy_boundary"
            )
        build = jobs.get("build_package", "")
        if (
            "id-token:" in build
            or "environment:" in build
            or "secrets." in build
        ):
            problems.append("package build crosses the deploy OIDC boundary")
        protected = jobs.get("deploy_boundary", "")
        for command in (
            "dotnet ",
            "az bicep ",
            "tools/proof/flex/package.py",
            "--template-file iac/proof/flex/main.bicep",
        ):
            if command in protected:
                problems.append(
                    f"deploy OIDC job executes build input: {command.strip()}"
                )
        required = (
            "inputs.commit",
            "template_sha256",
            "compiled_template_sha256",
            "parameters_sha256",
            "package_sha256",
            "GITHUB_REF",
            "git merge-base --is-ancestor",
            'git show "$EXPECTED_COMMIT:iac/proof/flex/main.bicep"',
            'git show "$EXPECTED_COMMIT:iac/proof/flex/parameters.proof.json"',
            "azure/login@",
            "az extension add --name log-analytics --version 1.0.0b3",
            "Storage Queue Data Message Sender",
            "az role definition list",
            "Storage Blob Data Owner",
            'storageBlobDataOwnerRoleId="$STORAGE_BLOB_DATA_OWNER_ROLE_ID"',
            'storageQueueDataContributorRoleId="$STORAGE_QUEUE_DATA_CONTRIBUTOR_ROLE_ID"',
            'monitoringMetricsPublisherRoleId="$MONITORING_METRICS_PUBLISHER_ROLE_ID"',
            "tools/proof/flex/live_probe.py",
            "tools/proof/flex/cleanup.py",
            "flex-proof-template.json.sha256",
        )
        for marker in required:
            if marker not in text:
                problems.append(f"deploy workflow is missing binding: {marker}")
        if "^[0-9a-f]{40}$" not in text:
            problems.append("deploy workflow accepts a non-canonical commit")
        if "^[0-9a-f]{64}$" not in text:
            problems.append("deploy workflow accepts a non-canonical digest")
        if re.search(
            r"az role assignment list[^\n]*--assignee(?:\s+|=)",
            text,
        ):
            problems.append(
                "deploy workflow resolves RBAC through Microsoft Graph"
            )
        collision_markers = (
            "Refuse resource collisions before deployment",
            'required="${4:-optional}"',
            'test "$(jq \'length\' <<<"$matches")" -le 1',
            'test "${actual_type,,}" = "${resource_type,,}"',
            'log-tinodo-monitoring-proof-010',
            "vnet-tinodo-monitoring-flex-proof-010",
            "nsg-tinodo-monitoring-flex-proof-010",
            "Microsoft.Network/networkSecurityGroups",
            "Microsoft.Network/privateEndpoints",
            "Microsoft.ContainerInstance/containerGroups",
            "snet-private-probe",
            'test "$(jq -r \'.[0].tags.role\' <<<"$RUNTIME_IDENTITY")" '
            '= "runtime"',
            'test "$(jq -r \'.[0].clientId\' <<<"$RUNTIME_IDENTITY")" '
            '!= "$AZURE_CLIENT_ID"',
        )
        if (
            any(marker not in protected for marker in collision_markers)
            or protected.find("Refuse resource collisions before deployment")
            > protected.find("az deployment group create")
        ):
            problems.append(
                "deploy workflow does not preflight exact proof identity "
                "and resource collisions"
            )
    return list(dict.fromkeys(problems))


def lint_repository(root: Path) -> list[str]:
    workflow_root = root / ".github/workflows"
    paths = sorted([*workflow_root.glob("*.yml"), *workflow_root.glob("*.yaml")])
    if not paths:
        return [".github/workflows: no workflows found"]
    problems: list[str] = []
    for path in paths:
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as error:
            problems.append(f"{path.relative_to(root)}: cannot read: {error}")
            continue
        problems.extend(
            f"{path.relative_to(root)}: {problem}"
            for problem in lint_workflow(path, text)
        )
    return problems


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--root",
        type=Path,
        default=ROOT,
        help="Repository root to inspect.",
    )
    arguments = parser.parse_args()
    problems = lint_repository(arguments.root.resolve())
    if problems:
        for problem in problems:
            print(f"FAIL: {problem}", file=sys.stderr)
        return 1
    print("Workflow lint: pass.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
