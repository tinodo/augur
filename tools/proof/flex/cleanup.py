#!/usr/bin/env python3
"""Delete only the reviewed Augur Flex proof resources."""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[3]
PARAMETERS = ROOT / "iac/proof/flex/parameters.proof.json"
PRODUCT = "augur"
CLEANUP_RETRY_ATTEMPTS = 21
RETRY_SECONDS = 30
PROBE_CONTAINER_GROUP_NAME = "aci-tinodo-augur-flex-probe-010"
BLOB_PRIVATE_ENDPOINT_NAME = "pep-tinodo-augur-flex-blob-010"
QUEUE_PRIVATE_ENDPOINT_NAME = "pep-tinodo-augur-flex-queue-010"
SMART_DETECTOR_RESOURCE_TYPE = (
    "Microsoft.AlertsManagement/smartDetectorAlertRules"
)
SMART_DETECTOR_API_VERSION = "2021-04-01"


class CleanupError(RuntimeError):
    pass


def parameters() -> dict[str, str]:
    document = json.loads(PARAMETERS.read_text(encoding="utf-8"))
    return {
        name: value["value"]
        for name, value in document["parameters"].items()
    }


def az(arguments: list[str]) -> Any:
    completed = subprocess.run(
        ["az", *arguments, "--only-show-errors", "-o", "json"],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
        timeout=120,
    )
    if completed.returncode != 0:
        raise CleanupError(
            f"Azure CLI command failed: {' '.join(arguments[:3])}: "
            f"{completed.stderr.strip() or completed.stdout.strip()}"
        )
    if not completed.stdout.strip():
        return None
    return json.loads(completed.stdout)


def resources(resource_group: str) -> list[dict[str, Any]]:
    value = az(["resource", "list", "--resource-group", resource_group])
    return value if isinstance(value, list) else []


def exact_resource(
    inventory: list[dict[str, Any]],
    *,
    name: str,
    resource_type: str,
) -> dict[str, Any] | None:
    matches = [
        item
        for item in inventory
        if item.get("name", "").casefold() == name.casefold()
        and item.get("type", "").casefold() == resource_type.casefold()
    ]
    if len(matches) > 1:
        raise CleanupError(
            f"expected one {resource_type} named {name}; found {len(matches)}"
        )
    if not matches:
        return None
    item = matches[0]
    tags = item.get("tags") or {}
    if tags.get("product") != PRODUCT or tags.get("purpose") != "flex-proof":
        raise CleanupError(f"refusing to delete unowned resource {name}")
    if (
        resource_type.casefold()
        == "Microsoft.ContainerInstance/containerGroups".casefold()
        and tags.get("role") != "probe"
    ):
        raise CleanupError(f"refusing to delete an unowned probe resource {name}")
    resource_id = item.get("id")
    if not isinstance(resource_id, str) or not resource_id.startswith(
        "/subscriptions/"
    ):
        raise CleanupError(f"resource {name} has no exact ARM ID")
    return item


def application_insights_smart_detector(
    inventory: list[dict[str, Any]],
    application_insights_id: str,
) -> dict[str, Any] | None:
    name = f"Failure Anomalies - {application_insights_id.rsplit('/', 1)[-1]}"
    matches = [
        item
        for item in inventory
        if item.get("name", "").casefold() == name.casefold()
        and item.get("type", "").casefold()
        == SMART_DETECTOR_RESOURCE_TYPE.casefold()
    ]
    if len(matches) > 1:
        raise CleanupError(
            f"expected one {SMART_DETECTOR_RESOURCE_TYPE} named {name}; "
            f"found {len(matches)}"
        )
    if not matches:
        return None
    item = matches[0]
    detail = az(
        [
            "resource",
            "show",
            "--ids",
            item["id"],
            "--api-version",
            SMART_DETECTOR_API_VERSION,
        ]
    )
    scopes = (detail.get("properties") or {}).get("scope") if detail else None
    if (
        not isinstance(scopes, list)
        or len(scopes) != 1
        or not isinstance(scopes[0], str)
        or scopes[0].casefold() != application_insights_id.casefold()
    ):
        raise CleanupError(f"refusing to delete unrelated alert resource {name}")
    return item


def group_id(resource_group: str) -> str | None:
    exists = az(["group", "exists", "--name", resource_group])
    if exists is False:
        return None
    group = az(["group", "show", "--name", resource_group])
    value = group.get("id") if isinstance(group, dict) else None
    if not isinstance(value, str) or not value.startswith("/subscriptions/"):
        raise CleanupError("resource group has no exact ARM ID")
    return value


def proof_identity(
    resource_group: str,
    runtime_identity_name: str,
) -> dict[str, Any]:
    deployment_client_id = os.environ.get("AZURE_CLIENT_ID", "")
    if not deployment_client_id:
        raise CleanupError("AZURE_CLIENT_ID is required for identity verification")
    identity = az(
        [
            "identity",
            "show",
            "--resource-group",
            resource_group,
            "--name",
            runtime_identity_name,
        ]
    )
    if (
        not isinstance(identity, dict)
        or identity.get("clientId") == deployment_client_id
        or identity.get("tags", {}).get("product") != PRODUCT
        or identity.get("tags", {}).get("purpose") != "flex-proof"
        or identity.get("tags", {}).get("role") != "runtime"
        or not isinstance(identity.get("principalId"), str)
    ):
        raise CleanupError("the exact runtime identity was not found")
    return identity


def proof_role_assignments(
    expected_roles: dict[str, set[str]],
    principal_id: str,
) -> list[dict[str, Any]]:
    assignments = az(
        [
            "role",
            "assignment",
            "list",
            "--assignee-object-id",
            principal_id,
            "--all",
            "--include-inherited",
            "false",
            "--fill-principal-name",
            "false",
        ]
    )
    if not isinstance(assignments, list):
        raise CleanupError("role assignment inventory is not a list")
    selected: list[dict[str, Any]] = []
    expected_scopes = {
        scope.casefold(): roles for scope, roles in expected_roles.items()
    }
    for assignment in assignments:
        scope = assignment.get("scope")
        if not isinstance(scope, str):
            raise CleanupError("role assignment has no exact ARM scope")
        if scope.casefold() not in expected_scopes:
            raise CleanupError(
                f"refusing to remove unexpected role outside proof scopes: {scope}"
            )
        role = assignment.get("roleDefinitionName")
        assignment_id = assignment.get("id")
        if (
            role not in expected_scopes[scope.casefold()]
            or not isinstance(assignment_id, str)
        ):
            raise CleanupError(
                f"refusing to remove unexpected role at proof scope {scope}"
            )
        selected.append(
            {
                "id": assignment_id,
                "roleDefinitionName": role,
                "scope": scope,
            }
        )
    return selected


def cleanup(resource_group: str) -> dict[str, Any]:
    values = parameters()
    current_group_id = group_id(resource_group)
    if current_group_id is None:
        return {
            "schemaVersion": 2,
            "product": PRODUCT,
            "resourceGroup": resource_group,
            "deleted": [],
            "deletedRoleAssignments": [],
            "identityRetained": False,
            "resourceGroupRetained": False,
            "sharedNetworkRetained": False,
            "alreadyAbsent": True,
        }
    runtime_identity = proof_identity(
        resource_group,
        values["runtimeIdentityName"],
    )
    inventory = resources(resource_group)
    application_insights_id = (
        f"{current_group_id}/providers/Microsoft.Insights/components/"
        f"{values['applicationInsightsName']}"
    )
    smart_detector = application_insights_smart_detector(
        inventory,
        application_insights_id,
    )
    desired = (
        ("Microsoft.ContainerInstance/containerGroups", PROBE_CONTAINER_GROUP_NAME),
        ("Microsoft.Network/privateEndpoints", BLOB_PRIVATE_ENDPOINT_NAME),
        ("Microsoft.Network/privateEndpoints", QUEUE_PRIVATE_ENDPOINT_NAME),
        ("Microsoft.Web/sites", values["functionAppName"]),
        ("Microsoft.Web/serverfarms", values["appServicePlanName"]),
        ("Microsoft.Insights/components", values["applicationInsightsName"]),
        ("Microsoft.Storage/storageAccounts", values["storageAccountName"]),
    )
    storage_id = (
        f"{current_group_id}/providers/Microsoft.Storage/storageAccounts/"
        f"{values['storageAccountName']}"
    )
    expected_roles = {
        storage_id: {
            "Storage Blob Data Owner",
            "Storage Queue Data Contributor",
        },
        application_insights_id: {"Monitoring Metrics Publisher"},
    }
    role_deletions = proof_role_assignments(
        expected_roles,
        runtime_identity["principalId"],
    )
    deletions = [smart_detector] if smart_detector is not None else []
    deletions.extend([
        item
        for resource_type, name in desired
        if (
            item := exact_resource(
                inventory,
                name=name,
                resource_type=resource_type,
            )
        )
        is not None
    ])
    for assignment in role_deletions:
        az(["role", "assignment", "delete", "--ids", assignment["id"]])
    deleted = []
    for item in deletions:
        arguments = ["resource", "delete", "--ids", item["id"]]
        if (
            item.get("type", "").casefold()
            == SMART_DETECTOR_RESOURCE_TYPE.casefold()
        ):
            arguments.extend(
                ["--api-version", SMART_DETECTOR_API_VERSION]
            )
        az(arguments)
        deleted.append({"name": item["name"], "resourceId": item["id"]})
    remaining_roles: list[dict[str, Any]] = []
    for attempt in range(CLEANUP_RETRY_ATTEMPTS):
        remaining_names = {
            item.get("name", "").casefold()
            for item in resources(resource_group)
        }
        remaining_roles = proof_role_assignments(
            expected_roles,
            runtime_identity["principalId"],
        )
        if (
            not any(
                name.casefold() in remaining_names
                for _, name in desired
            )
            and (
                smart_detector is None
                or smart_detector["name"].casefold() not in remaining_names
            )
            and not remaining_roles
        ):
            return {
                "schemaVersion": 2,
                "product": PRODUCT,
                "resourceGroup": resource_group,
                "deleted": deleted,
                "deletedRoleAssignments": role_deletions,
                "identityRetained": True,
                "resourceGroupRetained": True,
                "sharedNetworkRetained": True,
                "alreadyAbsent": not deletions and not role_deletions,
            }
        if attempt != CLEANUP_RETRY_ATTEMPTS - 1:
            time.sleep(RETRY_SECONDS)
    raise CleanupError(
        "one or more exact proof resources or roles still exist: "
        f"roles={len(remaining_roles)}"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--resource-group", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    arguments = parser.parse_args()
    if not re.fullmatch(r"[0-9a-f]{40}", arguments.commit):
        parser.error("--commit must be a canonical commit SHA")
    try:
        evidence = cleanup(arguments.resource_group)
    except (CleanupError, subprocess.TimeoutExpired, KeyError) as error:
        print(f"FAIL: {error}", file=sys.stderr)
        return 1
    evidence["commit"] = arguments.commit
    arguments.evidence.parent.mkdir(parents=True, exist_ok=True)
    arguments.evidence.write_text(
        json.dumps(evidence, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    print(json.dumps(evidence, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
