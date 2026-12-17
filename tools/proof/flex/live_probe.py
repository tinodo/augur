#!/usr/bin/env python3
"""Invoke and verify the deployed Augur Flex proof."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[3]
PARAMETERS = ROOT / "iac/proof/flex/parameters.proof.json"
PRODUCT = "augur"
QUEUE_NAME = "flex-proof-invocations"
MESSAGE_PATTERN = re.compile(r"^[A-Za-z0-9_-]{1,96}$")
RBAC_RETRY_ATTEMPTS = 21
RETRY_SECONDS = 30


class ProbeError(RuntimeError):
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
        raise ProbeError(
            f"Azure CLI command failed: {' '.join(arguments[:3])}: "
            f"{completed.stderr.strip() or completed.stdout.strip()}"
        )
    if not completed.stdout.strip():
        return None
    return json.loads(completed.stdout)


def put_message(
    storage_account: str,
    invocation_id: str,
) -> None:
    message = f"{PRODUCT}|{invocation_id}"
    last_error: Exception | None = None
    for attempt in range(RBAC_RETRY_ATTEMPTS):
        try:
            az(
                [
                    "storage",
                    "message",
                    "put",
                    "--account-name",
                    storage_account,
                    "--queue-name",
                    QUEUE_NAME,
                    "--auth-mode",
                    "login",
                    "--content",
                    message,
                ]
            )
            return
        except ProbeError as error:
            last_error = error
            if attempt != RBAC_RETRY_ATTEMPTS - 1:
                time.sleep(RETRY_SECONDS)
    raise ProbeError(
        "synthetic message was not accepted after RBAC propagation"
    ) from last_error


def unauthorized_status(queue_endpoint: str) -> int:
    url = f"{queue_endpoint}{QUEUE_NAME}?comp=metadata&timeout=10"
    request = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status
    except urllib.error.HTTPError as error:
        return error.code
    except urllib.error.URLError as error:
        raise ProbeError(f"unauthorized endpoint probe failed: {error}") from error


def query_rows(workspace_id: str, query: str) -> list[dict[str, Any]]:
    document = az(
        [
            "monitor",
            "log-analytics",
            "query",
            "--workspace",
            workspace_id,
            "--analytics-query",
            query,
        ]
    )
    try:
        table = document["tables"][0]
        columns = [column["name"] for column in table["columns"]]
        return [
            dict(zip(columns, row, strict=True))
            for row in table["rows"]
        ]
    except (KeyError, TypeError, ValueError) as error:
        raise ProbeError(
            f"telemetry query returned an unexpected shape: {document}"
        ) from error


def wait_for_telemetry(
    workspace_id: str,
    invocation_id: str,
    commit: str,
    package_sha256: str,
    probe_started_at: datetime,
) -> tuple[int, int, list[str]]:
    timestamp = probe_started_at.strftime("%Y-%m-%dT%H:%M:%SZ")
    correlation_query = (
        "let worker = AppTraces "
        f"| where TimeGenerated > datetime({timestamp}) "
        f'| where Message contains "FlexProofInvoked" '
        f'and Message contains "InvocationId={invocation_id}" '
        f'and Message contains "ProofCommit={commit}" '
        f'and Message contains "PackageSha256={package_sha256}" '
        "| where isnotempty(OperationId) "
        "| summarize WorkerCount=count() by OperationId; "
        "AppRequests "
        f"| where TimeGenerated > datetime({timestamp}) "
        '| where (Name contains "AugurFlexProof" '
        'or OperationName contains "AugurFlexProof") '
        "| summarize RequestCount=count() by OperationId "
        "| join kind=inner worker on OperationId "
        "| summarize WorkerCount=sum(WorkerCount), "
        "RequestCount=sum(RequestCount), "
        "OperationIds=make_set(OperationId)"
    )
    worker_count = 0
    request_count = 0
    operation_ids: list[str] = []
    for attempt in range(31):
        rows = query_rows(workspace_id, correlation_query)
        if rows:
            try:
                worker_count = int(rows[0]["WorkerCount"])
                request_count = int(rows[0]["RequestCount"])
                raw_operation_ids = rows[0]["OperationIds"]
                if not isinstance(raw_operation_ids, list) or not all(
                    isinstance(value, str) for value in raw_operation_ids
                ):
                    raise TypeError("OperationIds is not a string array")
                operation_ids = raw_operation_ids
            except (KeyError, TypeError, ValueError) as error:
                raise ProbeError(
                    "telemetry correlation returned an unexpected row"
                ) from error
            if worker_count >= 1 and request_count >= 1 and operation_ids:
                return worker_count, request_count, operation_ids
        if attempt != 30:
            time.sleep(RETRY_SECONDS)
    raise ProbeError(
        "telemetry did not contain correlated worker and request evidence: "
        f"worker={worker_count}, request={request_count}, "
        f"operationIds={operation_ids}"
    )


def verify_inventory(resource_group: str) -> dict[str, Any]:
    values = parameters()
    deployment_client_id = os.environ.get("AZURE_CLIENT_ID", "")
    if not deployment_client_id:
        raise ProbeError("AZURE_CLIENT_ID is required for inventory verification")
    identity = az(
        [
            "identity",
            "show",
            "--resource-group",
            resource_group,
            "--name",
            values["runtimeIdentityName"],
        ]
    )
    if (
        not isinstance(identity, dict)
        or identity.get("clientId") == deployment_client_id
        or identity.get("tags", {}).get("product") != PRODUCT
        or identity.get("tags", {}).get("purpose") != "flex-proof"
        or identity.get("tags", {}).get("role") != "runtime"
    ):
        raise ProbeError("the exact separate runtime identity was not found")
    expected = (
        ("Microsoft.Web/sites", values["functionAppName"]),
        ("Microsoft.Web/serverfarms", values["appServicePlanName"]),
        ("Microsoft.Insights/components", values["applicationInsightsName"]),
        ("Microsoft.Storage/storageAccounts", values["storageAccountName"]),
    )
    inventory = az(["resource", "list", "--resource-group", resource_group])
    if not isinstance(inventory, list):
        raise ProbeError("resource inventory is not a list")
    selected: list[dict[str, Any]] = []
    for resource_type, name in expected:
        matches = [
            item
            for item in inventory
            if item.get("name") == name
            and item.get("type", "").casefold() == resource_type.casefold()
        ]
        if len(matches) != 1:
            raise ProbeError(
                f"expected one {resource_type} named {name}; found {len(matches)}"
            )
        item = matches[0]
        tags = item.get("tags") or {}
        if tags.get("product") != PRODUCT or tags.get("purpose") != "flex-proof":
            raise ProbeError(f"resource {name} is not tagged as owned proof")
        selected.append({"name": name, "type": resource_type})
    alert_types = (
        "microsoft.insights/metricalerts",
        "microsoft.insights/scheduledqueryrules",
        "microsoft.alertsmanagement/",
    )
    alert_count = sum(
        1
        for item in inventory
        if (item.get("tags") or {}).get("product") == PRODUCT
        and (item.get("tags") or {}).get("purpose") == "flex-proof"
        and any(
            item.get("type", "").casefold().startswith(prefix)
            for prefix in alert_types
        )
    )
    if alert_count:
        raise ProbeError(f"proof resource group contains {alert_count} alert resources")
    storage = az(
        [
            "storage",
            "account",
            "show",
            "--resource-group",
            resource_group,
            "--name",
            values["storageAccountName"],
        ]
    )
    if (
        storage.get("allowSharedKeyAccess") is not False
        or storage.get("allowBlobPublicAccess") is not False
        or storage.get("minimumTlsVersion") != "TLS1_2"
    ):
        raise ProbeError("live storage is not identity-only and TLS-restricted")
    storage_id = storage["id"]
    storage_roles = az(
        [
            "role",
            "assignment",
            "list",
            "--assignee-object-id",
            identity["principalId"],
            "--scope",
            storage_id,
            "--include-inherited",
            "false",
            "--fill-principal-name",
            "false",
        ]
    )
    storage_role_names = sorted(
        role.get("roleDefinitionName") for role in storage_roles
    )
    if storage_role_names != [
        "Storage Blob Data Owner",
        "Storage Queue Data Contributor",
    ]:
        raise ProbeError("live storage data roles differ from the proof")
    app_insights = az(
        [
            "monitor",
            "app-insights",
            "component",
            "show",
            "--resource-group",
            resource_group,
            "--app",
            values["applicationInsightsName"],
        ]
    )
    metrics_roles = az(
        [
            "role",
            "assignment",
            "list",
            "--assignee-object-id",
            identity["principalId"],
            "--scope",
            app_insights["id"],
            "--include-inherited",
            "false",
            "--fill-principal-name",
            "false",
        ]
    )
    metrics_role_names = sorted(
        role.get("roleDefinitionName") for role in metrics_roles
    )
    if metrics_role_names != ["Monitoring Metrics Publisher"]:
        raise ProbeError("live telemetry role differs from the proof")
    plan = az(
        [
            "appservice",
            "plan",
            "show",
            "--resource-group",
            resource_group,
            "--name",
            values["appServicePlanName"],
        ]
    )
    if plan.get("sku", {}).get("name") != "FC1":
        raise ProbeError("live function plan is not Flex Consumption")
    app = az(
        [
            "functionapp",
            "show",
            "--resource-group",
            resource_group,
            "--name",
            values["functionAppName"],
        ]
    )
    if app.get("httpsOnly") is not True:
        raise ProbeError("live function app does not require HTTPS")
    app_identity = az(
        [
            "functionapp",
            "identity",
            "show",
            "--resource-group",
            resource_group,
            "--name",
            values["functionAppName"],
        ]
    )
    user_assigned = app_identity.get("userAssignedIdentities") or {}
    if len(user_assigned) != 1 or identity.get("id") not in user_assigned:
        raise ProbeError("function app does not have exactly the proof identity")
    return {
        "identityResourceId": identity["id"],
        "resources": selected,
        "storageIdentityOnly": True,
        "storageRoles": storage_role_names,
        "telemetryRoles": metrics_role_names,
        "planSku": "FC1",
        "alertResourceCount": 0,
    }


def verify(
    *,
    resource_group: str,
    invocation_id: str,
    commit: str,
    package_sha256: str,
) -> dict[str, Any]:
    values = parameters()
    if not MESSAGE_PATTERN.fullmatch(invocation_id):
        raise ProbeError("invocation ID must be a bounded ASCII token")
    probe_started_at = datetime.now(timezone.utc).replace(microsecond=0)
    storage_account = values["storageAccountName"]
    storage = az(
        [
            "storage",
            "account",
            "show",
            "--resource-group",
            resource_group,
            "--name",
            storage_account,
        ]
    )
    queue_endpoint = storage["primaryEndpoints"]["queue"]
    rejected_status = unauthorized_status(queue_endpoint)
    if rejected_status not in {401, 403}:
        raise ProbeError(
            "unauthenticated queue access was not rejected: "
            f"status={rejected_status}"
        )
    put_message(storage_account, invocation_id)
    workspace = az(
        [
            "monitor",
            "log-analytics",
            "workspace",
            "show",
            "--resource-group",
            resource_group,
            "--workspace-name",
            values["logAnalyticsName"],
        ]
    )
    worker_count, request_count, operation_ids = wait_for_telemetry(
        workspace["customerId"],
        invocation_id,
        commit,
        package_sha256,
        probe_started_at,
    )
    inventory = verify_inventory(resource_group)
    return {
        "schemaVersion": 1,
        "product": PRODUCT,
        "invocationId": invocation_id,
        "probeStartedAt": probe_started_at.isoformat(),
        "functionName": values["functionAppName"],
        "queueName": QUEUE_NAME,
        "workerTraceCount": worker_count,
        "requestCount": request_count,
        "operationIds": operation_ids,
        "unauthorizedStatus": rejected_status,
        "inventory": inventory,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--resource-group", required=True)
    parser.add_argument("--invocation-id", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--package-sha256", required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    arguments = parser.parse_args()
    if not re.fullmatch(r"[0-9a-f]{40}", arguments.commit):
        parser.error("--commit must be a canonical commit SHA")
    if not re.fullmatch(r"[0-9a-f]{64}", arguments.package_sha256):
        parser.error("--package-sha256 must be a SHA-256 digest")
    try:
        evidence = verify(
            resource_group=arguments.resource_group,
            invocation_id=arguments.invocation_id,
            commit=arguments.commit,
            package_sha256=arguments.package_sha256,
        )
    except (KeyError, ProbeError, subprocess.TimeoutExpired) as error:
        print(f"FAIL: {error}", file=sys.stderr)
        return 1
    evidence.update(
        {
            "commit": arguments.commit,
            "packageSha256": arguments.package_sha256,
        }
    )
    arguments.evidence.parent.mkdir(parents=True, exist_ok=True)
    arguments.evidence.write_text(
        json.dumps(evidence, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    print(json.dumps(evidence, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
