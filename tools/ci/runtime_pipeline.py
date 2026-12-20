#!/usr/bin/env python3
"""Build, deploy, and verify the integrated public runtime."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import time
import zipfile
from pathlib import Path
from typing import Any, Sequence


DEFAULT_ROOT = Path(__file__).resolve().parents[2]
PIN_PATH = Path("contracts/feed/herald-v2.pin.json")
MAIN_TEMPLATE = Path("iac/runtime/main.bicep")
EVENT_GRID_TEMPLATE = Path("iac/runtime/event-grid.bicep")
HERALD_WORKERS = (
    ("FeedController", Path("src/FeedController/FeedController.csproj")),
    ("Sanitizer", Path("src/Sanitizer/Sanitizer.csproj")),
    ("Archive", Path("src/Archive/Archive.csproj")),
    ("Console", Path("src/Console/Console.csproj")),
)
AUGUR_WORKERS = (
    ("Brain", Path("src/Brain/Brain.csproj")),
    ("Hands", Path("src/Hands/Hands.csproj")),
    ("ScopeController", Path("src/ScopeController/ScopeController.csproj")),
    ("Librarian", Path("src/Librarian/Librarian.csproj")),
    ("Registrar", Path("src/Registrar/Registrar.csproj")),
    ("Notifier", Path("src/Notifier/Notifier.csproj")),
    ("Console", Path("src/Console/Console.csproj")),
)
ROLE_PARAMETERS = {
    "storageBlobDataOwnerRoleId": "Storage Blob Data Owner",
    "storageQueueDataContributorRoleId": "Storage Queue Data Contributor",
    "storageQueueDataMessageSenderRoleId": "Storage Queue Data Message Sender",
    "storageTableDataContributorRoleId": "Storage Table Data Contributor",
    "monitoringMetricsPublisherRoleId": "Monitoring Metrics Publisher",
}
ALLOWED_CHANGE_TYPES = {"Ignore", "Modify", "NoChange"}
EVENT_SUBSCRIPTION_NAME = "runtime-resource-changes"
SHA_PATTERN = re.compile(r"[0-9a-f]{40}")


class RuntimePipelineError(RuntimeError):
    pass


def run(
    command: Sequence[str],
    *,
    cwd: Path,
    label: str,
    capture: bool = True,
) -> str:
    result = subprocess.run(
        list(command),
        cwd=cwd,
        capture_output=capture,
        text=True,
        check=False,
        env={
            **os.environ,
            "AZURE_CORE_COLLECT_TELEMETRY": "no",
            "AZURE_CORE_ONLY_SHOW_ERRORS": "true",
        },
    )
    if result.returncode != 0:
        raise RuntimePipelineError(
            f"{label} failed with exit code {result.returncode}; "
            "command output was redacted."
        )
    return result.stdout if capture else ""


def read_herald_commit(augur_root: Path) -> str:
    path = augur_root / PIN_PATH
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise RuntimePipelineError("The Herald feed pin is unavailable.") from error
    commit = value.get("sourceCommit") if isinstance(value, dict) else None
    if not isinstance(commit, str) or SHA_PATTERN.fullmatch(commit) is None:
        raise RuntimePipelineError("The Herald source commit pin is invalid.")
    return commit


def emit_herald_commit(augur_root: Path, output: Path) -> None:
    commit = read_herald_commit(augur_root)
    with output.open("a", encoding="utf-8", newline="\n") as handle:
        handle.write(f"herald_sha={commit}\n")


def create_zip(source: Path, destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(
        destination,
        mode="w",
        compression=zipfile.ZIP_DEFLATED,
        compresslevel=9,
    ) as archive:
        for path in sorted(source.rglob("*")):
            if not path.is_file() or path.is_symlink():
                continue
            archive.write(path, path.relative_to(source).as_posix())


def package_product(
    *,
    product: str,
    root: Path,
    workers: Sequence[tuple[str, Path]],
    output: Path,
) -> list[dict[str, str]]:
    solution = root / ("Herald.slnx" if product == "herald" else "Augur.slnx")
    run(
        ["dotnet", "restore", str(solution), "--locked-mode"],
        cwd=root,
        label=f"{product} restore",
    )
    manifest: list[dict[str, str]] = []
    publish_root = output / ".publish" / product
    publish_root.mkdir(parents=True, exist_ok=True)
    for worker, project in workers:
        publish_directory = publish_root / worker
        publish_directory.mkdir(parents=True, exist_ok=True)
        run(
            [
                "dotnet",
                "publish",
                str(root / project),
                "-c",
                "Release",
                "--no-restore",
                "--output",
                str(publish_directory),
            ],
            cwd=root,
            label=f"{product} {worker} publish",
        )
        if not (publish_directory / "host.json").is_file():
            raise RuntimePipelineError(
                f"{product} {worker} publish omitted host.json."
            )
        package = output / f"{product}-{worker}.zip"
        create_zip(publish_directory, package)
        manifest.append(
            {
                "product": product,
                "worker": worker,
                "path": package.name,
                "sha256": hashlib.sha256(package.read_bytes()).hexdigest(),
            }
        )
    return manifest


def package_runtime(herald_root: Path, augur_root: Path, output: Path) -> None:
    output.mkdir(parents=True, exist_ok=True)
    if any(output.iterdir()):
        raise RuntimePipelineError("The package output directory is not empty.")
    manifest = [
        *package_product(
            product="herald",
            root=herald_root,
            workers=HERALD_WORKERS,
            output=output,
        ),
        *package_product(
            product="augur",
            root=augur_root,
            workers=AUGUR_WORKERS,
            output=output,
        ),
    ]
    (output / "manifest.json").write_text(
        json.dumps({"packages": manifest}, indent=2) + "\n",
        encoding="utf-8",
    )
    print(f"Packaged {len(manifest)} runtime workers.")


def read_package_manifest(packages: Path) -> list[dict[str, str]]:
    try:
        document = json.loads(
            (packages / "manifest.json").read_text(encoding="utf-8")
        )
    except (OSError, json.JSONDecodeError) as error:
        raise RuntimePipelineError("The runtime package manifest is invalid.") from error
    entries = document.get("packages") if isinstance(document, dict) else None
    if not isinstance(entries, list) or len(entries) != (
        len(HERALD_WORKERS) + len(AUGUR_WORKERS)
    ):
        raise RuntimePipelineError("The runtime package inventory is incomplete.")
    expected = [
        ("herald", worker) for worker, _ in HERALD_WORKERS
    ] + [
        ("augur", worker) for worker, _ in AUGUR_WORKERS
    ]
    result: list[dict[str, str]] = []
    for entry, (product, worker) in zip(entries, expected):
        if (
            not isinstance(entry, dict)
            or set(entry) != {"product", "worker", "path", "sha256"}
            or entry.get("product") != product
            or entry.get("worker") != worker
            or not isinstance(entry.get("path"), str)
            or not isinstance(entry.get("sha256"), str)
        ):
            raise RuntimePipelineError("A runtime package entry is not reviewed.")
        path = packages / entry["path"]
        if (
            path.parent != packages
            or not path.is_file()
            or hashlib.sha256(path.read_bytes()).hexdigest() != entry["sha256"]
        ):
            raise RuntimePipelineError("A runtime package failed integrity verification.")
        result.append(entry)
    return result


def azure_json(arguments: Sequence[str], *, label: str) -> Any:
    output = run(["az", *arguments], cwd=Path.cwd(), label=label)
    try:
        return json.loads(output)
    except json.JSONDecodeError as error:
        raise RuntimePipelineError(f"{label} returned invalid JSON.") from error


def azure_value(arguments: Sequence[str], *, label: str) -> str:
    value = run(["az", *arguments], cwd=Path.cwd(), label=label).strip()
    if not value:
        raise RuntimePipelineError(f"{label} returned no value.")
    return value


def role_parameter_values() -> list[str]:
    parameters: list[str] = []
    for parameter, role in ROLE_PARAMETERS.items():
        role_id = azure_value(
            [
                "role",
                "definition",
                "list",
                "--name",
                role,
                "--query",
                "[0].name",
                "--output",
                "tsv",
            ],
            label="resolve Azure role definition",
        )
        parameters.append(f"{parameter}={role_id}")
    return parameters


def validate_what_if(payload: Any) -> dict[str, int]:
    if not isinstance(payload, dict) or not isinstance(
        payload.get("changes"), list
    ):
        raise RuntimePipelineError("Azure what-if returned an invalid change set.")
    counts = {change_type: 0 for change_type in ALLOWED_CHANGE_TYPES}
    for change in payload["changes"]:
        if not isinstance(change, dict):
            raise RuntimePipelineError("Azure what-if returned an invalid change.")
        change_type = change.get("changeType")
        if change_type not in ALLOWED_CHANGE_TYPES:
            raise RuntimePipelineError(
                f"Azure what-if contains forbidden change type {change_type!r}."
            )
        counts[change_type] += 1
    return counts


def preview_template(
    *,
    resource_group: str,
    template: Path,
    parameters: Sequence[str],
) -> dict[str, int]:
    common = [
        "deployment",
        "group",
        "what-if",
        "--resource-group",
        resource_group,
        "--template-file",
        str(template),
        "--parameters",
        *parameters,
        "--no-pretty-print",
        "--output",
        "json",
    ]
    changes = validate_what_if(
        azure_json(common, label="evaluate Azure deployment")
    )
    print(
        "What-if approved: "
        + ", ".join(f"{key.lower()}={value}" for key, value in changes.items())
        + "."
    )
    return changes


def resolve_runtime_inventory(resources: Any) -> tuple[list[str], str]:
    if not isinstance(resources, list):
        raise RuntimePipelineError("The Azure resource inventory is invalid.")
    expected_workers = [
        ("herald", worker) for worker, _ in HERALD_WORKERS
    ] + [
        ("augur", worker) for worker, _ in AUGUR_WORKERS
    ]
    applications: dict[tuple[str, str], str] = {}
    topics: list[str] = []
    for resource in resources:
        if not isinstance(resource, dict):
            raise RuntimePipelineError("The Azure resource inventory is invalid.")
        resource_type = resource.get("type")
        tags = resource.get("tags")
        name = resource.get("name")
        if (
            not isinstance(resource_type, str)
            or not isinstance(name, str)
            or not name
            or not isinstance(tags, dict)
        ):
            continue
        if resource_type.casefold() == "microsoft.web/sites":
            product = tags.get("product")
            worker = tags.get("worker")
            key = (product, worker)
            if key in expected_workers:
                if key in applications:
                    raise RuntimePipelineError(
                        "The runtime has duplicate worker resources."
                    )
                applications[key] = name
        if (
            resource_type.casefold() == "microsoft.eventgrid/systemtopics"
            and tags.get("product") == "monitoring-autopilot"
            and tags.get("purpose") == "runtime"
        ):
            topics.append(name)
    if set(applications) != set(expected_workers) or len(topics) != 1:
        raise RuntimePipelineError(
            "The deployed runtime inventory differs from the reviewed template."
        )
    return [
        applications[key] for key in expected_workers
    ], topics[0]


def read_runtime_inventory(resource_group: str) -> tuple[list[str], str]:
    resources = azure_json(
        [
            "resource",
            "list",
            "--resource-group",
            resource_group,
            "--output",
            "json",
        ],
        label="read Azure runtime inventory",
    )
    return resolve_runtime_inventory(resources)


def deploy_packages(
    *,
    resource_group: str,
    applications: Sequence[str],
    packages: Path,
) -> list[str]:
    manifest = read_package_manifest(packages)
    if (
        len(applications) != len(HERALD_WORKERS) + len(AUGUR_WORKERS)
        or len(set(applications)) != len(applications)
        or not all(isinstance(value, str) and value for value in applications)
    ):
        raise RuntimePipelineError("The Function App inventory is invalid.")
    for application, entry in zip(applications, manifest):
        run(
            [
                "az",
                "functionapp",
                "deployment",
                "source",
                "config-zip",
                "--resource-group",
                resource_group,
                "--name",
                application,
                "--src",
                str(packages / entry["path"]),
                "--timeout",
                "900",
                "--output",
                "none",
            ],
            cwd=Path.cwd(),
            label="deploy function package",
        )
    print(f"Deployed {len(applications)} function packages.")
    return applications


def verify_live_runtime(
    *,
    resource_group: str,
    applications: Sequence[str],
    system_topic: str,
) -> None:
    for application in applications:
        functions: list[Any] = []
        for attempt in range(20):
            state = azure_value(
                [
                    "functionapp",
                    "show",
                    "--resource-group",
                    resource_group,
                    "--name",
                    application,
                    "--query",
                    "properties.state",
                    "--output",
                    "tsv",
                ],
                label="verify Function App state",
            )
            if state != "Running":
                if attempt == 19:
                    raise RuntimePipelineError(
                        "A Function App did not reach Running state."
                    )
                time.sleep(15)
                continue
            functions = azure_json(
                [
                    "functionapp",
                    "function",
                    "list",
                    "--resource-group",
                    resource_group,
                    "--name",
                    application,
                    "--output",
                    "json",
                ],
                label="verify deployed functions",
            )
            if isinstance(functions, list) and functions:
                break
            if attempt == 19:
                raise RuntimePipelineError(
                    "A Function App did not discover any deployed functions."
                )
            time.sleep(15)
    provisioning = azure_value(
        [
            "eventgrid",
            "system-topic",
            "event-subscription",
            "show",
            "--resource-group",
            resource_group,
            "--system-topic-name",
            system_topic,
            "--name",
            EVENT_SUBSCRIPTION_NAME,
            "--query",
            "provisioningState",
            "--output",
            "tsv",
        ],
        label="verify Event Grid subscription",
    )
    if provisioning != "Succeeded":
        raise RuntimePipelineError("The Event Grid subscription is not ready.")
    print(f"Verified {len(applications)} running Function Apps and Event Grid.")


def deploy_runtime(augur_root: Path, packages: Path) -> None:
    resource_group = os.environ.get("AZURE_RESOURCE_GROUP", "").strip()
    source_sha = os.environ.get("GITHUB_SHA", "").strip()
    if not resource_group:
        raise RuntimePipelineError("AZURE_RESOURCE_GROUP is not set.")
    if SHA_PATTERN.fullmatch(source_sha) is None:
        raise RuntimePipelineError("GITHUB_SHA is not an exact commit.")
    main_template = augur_root / MAIN_TEMPLATE
    event_grid_template = augur_root / EVENT_GRID_TEMPLATE
    run(
        ["az", "bicep", "restore", "--file", str(main_template), "--force"],
        cwd=augur_root,
        label="restore Bicep modules",
    )
    role_parameters = role_parameter_values()
    applications, system_topic = read_runtime_inventory(resource_group)
    preview_template(
        resource_group=resource_group,
        template=main_template,
        parameters=role_parameters,
    )
    preview_template(
        resource_group=resource_group,
        template=event_grid_template,
        parameters=[
            f"systemTopicName={system_topic}",
            f"functionAppName={applications[0]}",
        ],
    )
    deploy_packages(
        resource_group=resource_group,
        applications=applications,
        packages=packages,
    )
    verify_live_runtime(
        resource_group=resource_group,
        applications=applications,
        system_topic=system_topic,
    )


def parser() -> argparse.ArgumentParser:
    value = argparse.ArgumentParser(description=__doc__)
    commands = value.add_subparsers(dest="command", required=True)
    pin = commands.add_parser("herald-sha")
    pin.add_argument("--augur-root", type=Path, default=DEFAULT_ROOT)
    pin.add_argument("--github-output", type=Path, required=True)
    package = commands.add_parser("package")
    package.add_argument("--herald-root", type=Path, required=True)
    package.add_argument("--augur-root", type=Path, required=True)
    package.add_argument("--output", type=Path, required=True)
    deploy = commands.add_parser("deploy")
    deploy.add_argument("--augur-root", type=Path, default=DEFAULT_ROOT)
    deploy.add_argument("--packages", type=Path, required=True)
    return value


def main() -> int:
    arguments = parser().parse_args()
    try:
        if arguments.command == "herald-sha":
            emit_herald_commit(
                arguments.augur_root.resolve(),
                arguments.github_output.resolve(),
            )
        elif arguments.command == "package":
            package_runtime(
                arguments.herald_root.resolve(),
                arguments.augur_root.resolve(),
                arguments.output.resolve(),
            )
        else:
            deploy_runtime(
                arguments.augur_root.resolve(),
                arguments.packages.resolve(),
            )
    except RuntimePipelineError as error:
        print(f"Runtime pipeline: fail ({error})", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
