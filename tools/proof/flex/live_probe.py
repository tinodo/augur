#!/usr/bin/env python3
"""Invoke and verify the deployed Augur Flex proof."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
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
PROBE_LOGIN_ATTEMPTS = 12
PROBE_QUEUE_READY_ATTEMPTS = 30
PROBE_READY_SECONDS = 10
RETRY_SECONDS = 30
PROBE_STATE_ATTEMPTS = 121
PROBE_STATE_SECONDS = 10
OIDC_REFRESH_ATTEMPT_INTERVAL = 24
OIDC_AUDIENCE_QUERY = "audience=api%3A%2F%2FAzureADTokenExchange"
PROBE_IMAGE = (
    "mcr.microsoft.com/azure-cli@sha256:"
    "fc2ba105c07d67414ed306c4c13acddddcd3af2b73d1fd7af42fe48681e6278e"
)
PROBE_API_VERSION = "2023-05-01"
PROBE_CONTAINER_GROUP_NAME = "aci-tinodo-augur-flex-probe-010"
BLOB_PRIVATE_ENDPOINT_NAME = "pep-tinodo-augur-flex-blob-010"
QUEUE_PRIVATE_ENDPOINT_NAME = "pep-tinodo-augur-flex-queue-010"
NAT_PUBLIC_IP_NAME = "pip-tinodo-monitoring-flex-proof-010"
NAT_GATEWAY_NAME = "nat-tinodo-monitoring-flex-proof-010"
NETWORK_SECURITY_GROUP_NAME = "nsg-tinodo-monitoring-flex-proof-010"
ALERT_RESOURCE_TYPE_PREFIXES = (
    "microsoft.insights/metricalerts",
    "microsoft.insights/scheduledqueryrules",
    "microsoft.alertsmanagement/",
)


class ProbeError(RuntimeError):
    pass


class ProbeAcceptedError(ProbeError):
    pass


def same_resource_id(actual: Any, expected: str) -> bool:
    return (
        isinstance(actual, str)
        and actual.casefold() == expected.casefold()
    )


def arm_resource_property(resource: Any, name: str) -> Any:
    if not isinstance(resource, dict):
        return None
    properties = resource.get("properties")
    if isinstance(properties, dict) and name in properties:
        return properties[name]
    return resource.get(name)


def alert_resources(inventory: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        item
        for item in inventory
        if any(
            item.get("type", "").casefold().startswith(prefix)
            for prefix in ALERT_RESOURCE_TYPE_PREFIXES
        )
    ]


def parameters() -> dict[str, str]:
    document = json.loads(PARAMETERS.read_text(encoding="utf-8"))
    return {
        name: value["value"]
        for name, value in document["parameters"].items()
    }


def az(arguments: list[str], *, timeout: int = 120) -> Any:
    completed = subprocess.run(
        ["az", *arguments, "--only-show-errors", "-o", "json"],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    if completed.returncode != 0:
        raise ProbeError(
            f"Azure CLI command failed: {' '.join(arguments[:3])}: "
            f"{completed.stderr.strip() or completed.stdout.strip()}"
        )
    if not completed.stdout.strip():
        return None
    return json.loads(completed.stdout)


def az_text(arguments: list[str], *, timeout: int = 120) -> str:
    completed = subprocess.run(
        ["az", *arguments, "--only-show-errors"],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    if completed.returncode != 0:
        raise ProbeError(
            f"Azure CLI command failed: {' '.join(arguments[:3])}: "
            f"{completed.stderr.strip() or completed.stdout.strip()}"
        )
    return completed.stdout.strip()


def refresh_github_oidc_login() -> bool:
    names = (
        "ACTIONS_ID_TOKEN_REQUEST_URL",
        "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
        "AZURE_CLIENT_ID",
        "AZURE_TENANT_ID",
        "AZURE_SUBSCRIPTION_ID",
    )
    values = {name: os.environ.get(name) for name in names}
    if all(value is None for value in values.values()):
        return False
    if not all(isinstance(value, str) and value for value in values.values()):
        raise ProbeError("GitHub OIDC refresh configuration is incomplete")
    request_url = values["ACTIONS_ID_TOKEN_REQUEST_URL"]
    separator = "&" if "?" in request_url else "?"
    token_request = urllib.request.Request(
        f"{request_url}{separator}{OIDC_AUDIENCE_QUERY}",
        headers={
            "Accept": "application/json",
            "Authorization": (
                f"bearer {values['ACTIONS_ID_TOKEN_REQUEST_TOKEN']}"
            ),
        },
    )
    try:
        with urllib.request.urlopen(token_request, timeout=30) as response:
            document = json.load(response)
    except (
        OSError,
        UnicodeDecodeError,
        json.JSONDecodeError,
        urllib.error.URLError,
    ) as error:
        raise ProbeError(f"GitHub OIDC token refresh failed: {error}") from error
    federated_token = (
        document.get("value") if isinstance(document, dict) else None
    )
    if not isinstance(federated_token, str) or not federated_token:
        raise ProbeError("GitHub OIDC token refresh returned no value")
    az(
        [
            "login",
            "--service-principal",
            "--username",
            values["AZURE_CLIENT_ID"],
            "--tenant",
            values["AZURE_TENANT_ID"],
            "--federated-token",
            federated_token,
        ]
    )
    az(
        [
            "account",
            "set",
            "--subscription",
            values["AZURE_SUBSCRIPTION_ID"],
        ]
    )
    return True


def exact_resource(
    inventory: list[dict[str, Any]],
    *,
    name: str,
    resource_type: str,
    product: str = PRODUCT,
) -> dict[str, Any]:
    matches = [
        item
        for item in inventory
        if item.get("name", "").casefold() == name.casefold()
        and item.get("type", "").casefold() == resource_type.casefold()
    ]
    if len(matches) != 1:
        raise ProbeError(
            f"expected one {resource_type} named {name}; found {len(matches)}"
        )
    item = matches[0]
    tags = item.get("tags") or {}
    if tags.get("product") != product or tags.get("purpose") != "flex-proof":
        raise ProbeError(f"resource {name} is not tagged as owned proof")
    return item


def runtime_identity(
    resource_group: str,
    values: dict[str, str],
) -> dict[str, Any]:
    deployment_client_id = os.environ.get("AZURE_CLIENT_ID", "")
    if not deployment_client_id:
        raise ProbeError("AZURE_CLIENT_ID is required for identity verification")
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
        or not isinstance(identity.get("clientId"), str)
        or not isinstance(identity.get("principalId"), str)
        or not isinstance(identity.get("id"), str)
    ):
        raise ProbeError("the exact separate runtime identity was not found")
    return identity


def probe_resources(resource_group: str) -> list[dict[str, Any]]:
    value = az(["container", "list", "--resource-group", resource_group])
    return value if isinstance(value, list) else []


def exact_probe_resource(resource_group: str) -> dict[str, Any] | None:
    matches = [
        item
        for item in probe_resources(resource_group)
        if item.get("name", "").casefold()
        == PROBE_CONTAINER_GROUP_NAME.casefold()
    ]
    if len(matches) > 1:
        raise ProbeError("multiple exact probe container groups were found")
    if not matches:
        return None
    item = matches[0]
    tags = item.get("tags") or {}
    if (
        tags.get("product") != PRODUCT
        or tags.get("purpose") != "flex-proof"
        or tags.get("role") != "probe"
        or not isinstance(item.get("id"), str)
    ):
        raise ProbeError("the existing probe container group is not owned proof")
    return item


def delete_probe_resource(resource_group: str) -> bool:
    if exact_probe_resource(resource_group) is None:
        return False
    az(
        [
            "container",
            "delete",
            "--resource-group",
            resource_group,
            "--name",
            PROBE_CONTAINER_GROUP_NAME,
            "--yes",
        ],
        timeout=300,
    )
    for attempt in range(PROBE_STATE_ATTEMPTS):
        if exact_probe_resource(resource_group) is None:
            return True
        if attempt != PROBE_STATE_ATTEMPTS - 1:
            time.sleep(PROBE_STATE_SECONDS)
    raise ProbeError("the exact probe container group did not delete")


def probe_command(
    *,
    identity_client_id: str,
    storage_account: str,
    invocation_id: str,
) -> list[str]:
    login = shlex.join(
        [
            "az",
            "login",
            "--identity",
            "--client-id",
            identity_client_id,
            "--allow-no-subscriptions",
            "--only-show-errors",
            "--output",
            "none",
        ]
    )
    queue_ready = shlex.join(
        [
            "az",
            "storage",
            "queue",
            "exists",
            "--account-name",
            storage_account,
            "--name",
            QUEUE_NAME,
            "--auth-mode",
            "login",
            "--timeout",
            "10",
            "--query",
            "exists",
            "--only-show-errors",
            "--output",
            "tsv",
        ]
    )
    put = shlex.join(
        [
            "az",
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
            f"{PRODUCT}|{invocation_id}",
            "--timeout",
            "10",
            "--only-show-errors",
            "--output",
            "none",
        ]
    )
    inner = "\n".join(
        (
            "set -eu",
            "login_attempt=1",
            f"while ! {login}; do",
            f'  if [ "$login_attempt" -ge {PROBE_LOGIN_ATTEMPTS} ]; then',
            '    printf "%s\\n" '
            '"managed identity login did not become ready" >&2',
            "    exit 20",
            "  fi",
            "  login_attempt=$((login_attempt + 1))",
            f"  sleep {PROBE_READY_SECONDS}",
            "done",
            "queue_attempt=1",
            "queue_result='not checked'",
            "while :; do",
            f'  if queue_result="$({queue_ready} 2>&1)" '
            '&& [ "$queue_result" = "true" ]; then',
            "    break",
            "  fi",
            f'  if [ "$queue_attempt" -ge '
            f"{PROBE_QUEUE_READY_ATTEMPTS} ]; then",
            '    printf "private queue did not become ready: %s\\n" '
            '"$queue_result" >&2',
            "    exit 21",
            "  fi",
            "  queue_attempt=$((queue_attempt + 1))",
            f"  sleep {PROBE_READY_SECONDS}",
            "done",
            f"exec {put}",
        )
    )
    return ["/bin/sh", "-c", inner]


def probe_document(
    *,
    values: dict[str, str],
    identity: dict[str, Any],
    subnet_id: str,
    invocation_id: str,
) -> dict[str, Any]:
    return {
        "apiVersion": PROBE_API_VERSION,
        "type": "Microsoft.ContainerInstance/containerGroups",
        "name": PROBE_CONTAINER_GROUP_NAME,
        "location": values["location"],
        "tags": {
            "product": PRODUCT,
            "purpose": "flex-proof",
            "role": "probe",
        },
        "identity": {
            "type": "UserAssigned",
            "userAssignedIdentities": {
                identity["id"]: {},
            },
        },
        "properties": {
            "containers": [
                {
                    "name": PROBE_CONTAINER_GROUP_NAME,
                    "properties": {
                        "image": PROBE_IMAGE,
                        "command": probe_command(
                            identity_client_id=identity["clientId"],
                            storage_account=values["storageAccountName"],
                            invocation_id=invocation_id,
                        ),
                        "resources": {
                            "requests": {
                                "cpu": 1.0,
                                "memoryInGB": 1.5,
                            },
                        },
                    },
                }
            ],
            "osType": "Linux",
            "restartPolicy": "Never",
            "subnetIds": [{"id": subnet_id}],
        },
    }


def run_probe_once(
    *,
    resource_group: str,
    values: dict[str, str],
    identity: dict[str, Any],
    invocation_id: str,
) -> str:
    virtual_network = az(
        [
            "network",
            "vnet",
            "show",
            "--resource-group",
            resource_group,
            "--name",
            values["virtualNetworkName"],
        ]
    )
    subnet_id = (
        f"{virtual_network['id']}/subnets/{values['probeSubnetName']}"
    )
    delete_probe_resource(resource_group)
    document = probe_document(
        values=values,
        identity=identity,
        subnet_id=subnet_id,
        invocation_id=invocation_id,
    )
    created = False
    message_accepted = False
    try:
        with tempfile.TemporaryDirectory(prefix="flex-probe-") as directory:
            configuration = Path(directory) / "container-group.json"
            configuration.write_text(
                json.dumps(document, separators=(",", ":")),
                encoding="utf-8",
            )
            az(
                [
                    "container",
                    "create",
                    "--resource-group",
                    resource_group,
                    "--file",
                    str(configuration),
                ],
                timeout=600,
            )
        created = True
        for attempt in range(PROBE_STATE_ATTEMPTS):
            group = az(
                [
                    "container",
                    "show",
                    "--resource-group",
                    resource_group,
                    "--name",
                    PROBE_CONTAINER_GROUP_NAME,
                ]
            )
            containers = group.get("containers") if isinstance(group, dict) else None
            if not isinstance(containers, list) or len(containers) != 1:
                raise ProbeError("probe container group has an unexpected shape")
            current = (
                containers[0]
                .get("instanceView", {})
                .get("currentState", {})
            )
            exit_code = current.get("exitCode")
            state = current.get("state")
            if isinstance(exit_code, int):
                if exit_code == 0:
                    message_accepted = True
                logs = az_text(
                    [
                        "container",
                        "logs",
                        "--resource-group",
                        resource_group,
                        "--name",
                        PROBE_CONTAINER_GROUP_NAME,
                        "--container-name",
                        containers[0].get("name", PROBE_CONTAINER_GROUP_NAME),
                    ]
                )
                if exit_code != 0:
                    raise ProbeError(
                        "private probe container failed with "
                        f"exitCode={exit_code}: {logs[-2000:]}"
                    )
                return logs
            if group.get("instanceView", {}).get("state") == "Failed":
                raise ProbeError(f"private probe container failed in {state}")
            if attempt != PROBE_STATE_ATTEMPTS - 1:
                time.sleep(PROBE_STATE_SECONDS)
        raise ProbeError("private probe container did not terminate")
    except ProbeError as error:
        if message_accepted:
            raise ProbeAcceptedError(
                "the queue message was accepted but probe evidence is incomplete"
            ) from error
        raise
    finally:
        try:
            if created or exact_probe_resource(resource_group) is not None:
                delete_probe_resource(resource_group)
        except ProbeError as error:
            if message_accepted:
                raise ProbeAcceptedError(
                    "the queue message was accepted but probe cleanup failed"
                ) from error
            raise


def put_message(
    *,
    resource_group: str,
    values: dict[str, str],
    identity: dict[str, Any],
    invocation_id: str,
) -> tuple[str, int]:
    logs = run_probe_once(
        resource_group=resource_group,
        values=values,
        identity=identity,
        invocation_id=invocation_id,
    )
    return logs, 1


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
    if isinstance(document, list):
        if all(isinstance(row, dict) for row in document):
            return document
        raise ProbeError(
            f"telemetry query returned an unexpected row list: {document}"
        )
    try:
        table = document["tables"][0]
        columns = [column["name"] for column in table["columns"]]
        return [
            dict(zip(columns, row, strict=True))
            for row in table["rows"]
        ]
    except (IndexError, KeyError, TypeError, ValueError) as error:
        raise ProbeError(
            f"telemetry query returned an unexpected shape: {document}"
        ) from error


def parse_operation_ids(value: Any) -> list[str]:
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except json.JSONDecodeError as error:
            raise TypeError(
                "OperationIds is not a JSON string array"
            ) from error
    if not isinstance(value, list) or not all(
        isinstance(item, str) for item in value
    ):
        raise TypeError("OperationIds is not a string array")
    return value


def wait_for_telemetry(
    workspace_id: str,
    invocation_id: str,
    commit: str,
    package_sha256: str,
    probe_started_at: datetime,
    *,
    refresh_oidc: bool = False,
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
        if (
            refresh_oidc
            and attempt > 0
            and attempt % OIDC_REFRESH_ATTEMPT_INTERVAL == 0
        ):
            refresh_github_oidc_login()
        rows = query_rows(workspace_id, correlation_query)
        if rows:
            try:
                worker_count = int(rows[0]["WorkerCount"])
                request_count = int(rows[0]["RequestCount"])
                operation_ids = parse_operation_ids(
                    rows[0]["OperationIds"]
                )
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


def verify_network(
    resource_group: str,
    values: dict[str, str],
) -> dict[str, Any]:
    virtual_network = az(
        [
            "network",
            "vnet",
            "show",
            "--resource-group",
            resource_group,
            "--name",
            values["virtualNetworkName"],
        ]
    )
    if (
        virtual_network.get("tags", {}).get("product")
        != "monitoring-autopilot"
        or virtual_network.get("tags", {}).get("purpose") != "flex-proof"
        or virtual_network.get("tags", {}).get("role") != "shared-network"
    ):
        raise ProbeError("the shared virtual network is not owned proof")
    network_security_group = az(
        [
            "network",
            "nsg",
            "show",
            "--resource-group",
            resource_group,
            "--name",
            NETWORK_SECURITY_GROUP_NAME,
        ]
    )
    if (
        network_security_group.get("tags", {}).get("product")
        != "monitoring-autopilot"
        or network_security_group.get("tags", {}).get("purpose") != "flex-proof"
        or network_security_group.get("tags", {}).get("role") != "shared-network"
        or network_security_group.get("securityRules") != []
    ):
        raise ProbeError("the shared network security group is not owned proof")
    subnet_by_name = {
        subnet.get("name"): subnet
        for subnet in virtual_network.get("subnets", [])
        if isinstance(subnet, dict)
    }
    expected_subnets = {
        values["flexSubnetName"]: ("10.210.1.0/24", "Microsoft.App/environments"),
        values["privateEndpointSubnetName"]: ("10.210.2.0/24", None),
        values["probeSubnetName"]: (
            "10.210.3.0/24",
            "Microsoft.ContainerInstance/containerGroups",
        ),
    }
    if set(subnet_by_name) != set(expected_subnets):
        raise ProbeError("the shared virtual network subnet set differs")
    for name, (prefix, delegation_service) in expected_subnets.items():
        subnet = subnet_by_name[name]
        if subnet.get("addressPrefix") != prefix:
            raise ProbeError(f"subnet {name} has an unexpected address space")
        if not same_resource_id(
            (subnet.get("networkSecurityGroup") or {}).get("id"),
            network_security_group["id"],
        ):
            raise ProbeError(
                f"subnet {name} is not bound to the proof network security group"
            )
        if delegation_service is None:
            if subnet.get("privateEndpointNetworkPolicies") != "Disabled":
                raise ProbeError(
                    "the private endpoint subnet does not disable network policies"
                )
            continue
        services = {
            delegation.get("serviceName")
            for delegation in subnet.get("delegations", [])
        }
        if services != {delegation_service}:
            raise ProbeError(f"subnet {name} has an unexpected delegation")
    probe_subnet = subnet_by_name[values["probeSubnetName"]]
    expected_nat_gateway_id = (
        f"{az(['group', 'show', '--name', resource_group])['id']}"
        f"/providers/Microsoft.Network/natGateways/{NAT_GATEWAY_NAME}"
    )
    if not same_resource_id(
        (probe_subnet.get("natGateway") or {}).get("id"),
        expected_nat_gateway_id,
    ):
        raise ProbeError("the probe subnet is not bound to the proof NAT gateway")
    public_ip = az(
        [
            "network",
            "public-ip",
            "show",
            "--resource-group",
            resource_group,
            "--name",
            NAT_PUBLIC_IP_NAME,
        ]
    )
    if (
        public_ip.get("sku", {}).get("name") != "Standard"
        or public_ip.get("publicIPAllocationMethod") != "Static"
        or public_ip.get("publicIPAddressVersion") != "IPv4"
    ):
        raise ProbeError("the NAT public IP differs from the proof")
    nat_gateway = az(
        [
            "network",
            "nat",
            "gateway",
            "show",
            "--resource-group",
            resource_group,
            "--name",
            NAT_GATEWAY_NAME,
        ]
    )
    public_ip_ids = [
        item.get("id") for item in nat_gateway.get("publicIpAddresses", [])
    ]
    if (
        len(public_ip_ids) != 1
        or not same_resource_id(public_ip_ids[0], public_ip["id"])
    ):
        raise ProbeError("the NAT gateway is not bound to the proof public IP")
    for zone_name in (
        values["blobPrivateDnsZoneName"],
        values["queuePrivateDnsZoneName"],
    ):
        links = az(
            [
                "network",
                "private-dns",
                "link",
                "vnet",
                "list",
                "--resource-group",
                resource_group,
                "--zone-name",
                zone_name,
            ]
        )
        if (
            not isinstance(links, list)
            or len(links) != 1
            or links[0].get("name") != f"lnk-{values['virtualNetworkName']}"
            or not same_resource_id(
                (links[0].get("virtualNetwork") or {}).get("id"),
                virtual_network["id"],
            )
            or links[0].get("registrationEnabled") is not False
        ):
            raise ProbeError(f"private DNS link differs for {zone_name}")
    return {
        "virtualNetworkResourceId": virtual_network["id"],
        "networkSecurityGroupResourceId": network_security_group["id"],
        "probeSubnetResourceId": (
            f"{virtual_network['id']}/subnets/{values['probeSubnetName']}"
        ),
        "natGatewayResourceId": nat_gateway["id"],
    }


def verify_private_endpoints(
    resource_group: str,
    private_endpoint_subnet_id: str,
) -> None:
    for name, service in (
        (BLOB_PRIVATE_ENDPOINT_NAME, "blob"),
        (QUEUE_PRIVATE_ENDPOINT_NAME, "queue"),
    ):
        endpoint = az(
            [
                "network",
                "private-endpoint",
                "show",
                "--resource-group",
                resource_group,
                "--name",
                name,
            ]
        )
        if (
            endpoint.get("tags", {}).get("product") != PRODUCT
            or endpoint.get("tags", {}).get("purpose") != "flex-proof"
            or not same_resource_id(
                (endpoint.get("subnet") or {}).get("id"),
                private_endpoint_subnet_id,
            )
            or endpoint.get("provisioningState") != "Succeeded"
        ):
            raise ProbeError(f"private endpoint {name} differs from the proof")
        connections = endpoint.get("privateLinkServiceConnections") or []
        if (
            len(connections) != 1
            or connections[0].get("groupIds") != [service]
            or connections[0].get("privateLinkServiceConnectionState", {}).get(
                "status"
            )
            != "Approved"
        ):
            raise ProbeError(f"private endpoint {name} is not approved")


def verify_inventory(resource_group: str) -> dict[str, Any]:
    values = parameters()
    identity = runtime_identity(resource_group, values)
    inventory = az(["resource", "list", "--resource-group", resource_group])
    if not isinstance(inventory, list):
        raise ProbeError("resource inventory is not a list")
    product_resources = (
        ("Microsoft.Web/sites", values["functionAppName"]),
        ("Microsoft.Web/serverfarms", values["appServicePlanName"]),
        ("Microsoft.Insights/components", values["applicationInsightsName"]),
        ("Microsoft.Storage/storageAccounts", values["storageAccountName"]),
        ("Microsoft.Network/privateEndpoints", BLOB_PRIVATE_ENDPOINT_NAME),
        ("Microsoft.Network/privateEndpoints", QUEUE_PRIVATE_ENDPOINT_NAME),
    )
    selected = [
        {
            "name": exact_resource(
                inventory,
                name=name,
                resource_type=resource_type,
            )["name"],
            "type": resource_type,
        }
        for resource_type, name in product_resources
    ]
    shared_resources = (
        (
            "Microsoft.Network/virtualNetworks",
            values["virtualNetworkName"],
            "shared-network",
        ),
        ("Microsoft.Network/natGateways", NAT_GATEWAY_NAME, "shared-network"),
        (
            "Microsoft.Network/networkSecurityGroups",
            NETWORK_SECURITY_GROUP_NAME,
            "shared-network",
        ),
        (
            "Microsoft.Network/publicIPAddresses",
            NAT_PUBLIC_IP_NAME,
            "shared-network",
        ),
        (
            "Microsoft.Network/privateDnsZones",
            values["blobPrivateDnsZoneName"],
            "shared-dns",
        ),
        (
            "Microsoft.Network/privateDnsZones",
            values["queuePrivateDnsZoneName"],
            "shared-dns",
        ),
    )
    for resource_type, name, role in shared_resources:
        shared = exact_resource(
            inventory,
            name=name,
            resource_type=resource_type,
            product="monitoring-autopilot",
        )
        if shared.get("tags", {}).get("role") != role:
            raise ProbeError(f"shared resource {name} has an unexpected role")
        selected.append({"name": shared["name"], "type": resource_type})
    exact_resource(
        inventory,
        name=values["logAnalyticsName"],
        resource_type="Microsoft.OperationalInsights/workspaces",
        product="herald",
    )
    alert_count = len(alert_resources(inventory))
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
    network_rules = storage.get("networkRuleSet") or {}
    if (
        storage.get("allowSharedKeyAccess") is not False
        or storage.get("allowBlobPublicAccess") is not False
        or storage.get("minimumTlsVersion") != "TLS1_2"
        or storage.get("publicNetworkAccess") != "Disabled"
        or network_rules.get("defaultAction") != "Deny"
        or network_rules.get("bypass") != "None"
    ):
        raise ProbeError("live storage is not private, identity-only, and TLS-restricted")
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
    if arm_resource_property(app, "httpsOnly") is not True:
        raise ProbeError("live function app does not require HTTPS")
    network = verify_network(resource_group, values)
    flex_subnet_id = (
        f"{network['virtualNetworkResourceId']}/subnets/{values['flexSubnetName']}"
    )
    private_endpoint_subnet_id = (
        f"{network['virtualNetworkResourceId']}/subnets/"
        f"{values['privateEndpointSubnetName']}"
    )
    if not same_resource_id(
        arm_resource_property(app, "virtualNetworkSubnetId"),
        flex_subnet_id,
    ):
        raise ProbeError("live function app is not integrated with the proof subnet")
    verify_private_endpoints(
        resource_group,
        private_endpoint_subnet_id,
    )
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
    if exact_probe_resource(resource_group) is not None:
        raise ProbeError("the one-shot probe container group remains after probing")
    return {
        "identityResourceId": identity["id"],
        "resources": selected,
        "storageIdentityOnly": True,
        "storagePrivateAccess": True,
        "storageRoles": storage_role_names,
        "telemetryRoles": metrics_role_names,
        "planSku": "FC1",
        "alertResourceCount": 0,
        "network": network,
        "probeContainerDeleted": True,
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
    refresh_github_oidc_login()
    identity = runtime_identity(resource_group, values)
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
    queue_endpoint = storage["primaryEndpoints"]["queue"]
    rejected_status = unauthorized_status(queue_endpoint)
    if rejected_status not in {401, 403}:
        raise ProbeError(
            "unauthenticated queue access was not rejected: "
            f"status={rejected_status}"
        )
    probe_logs, probe_attempts = put_message(
        resource_group=resource_group,
        values=values,
        identity=identity,
        invocation_id=invocation_id,
    )
    oidc_refreshed = refresh_github_oidc_login()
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
        refresh_oidc=oidc_refreshed,
    )
    inventory = verify_inventory(resource_group)
    return {
        "schemaVersion": 2,
        "product": PRODUCT,
        "invocationId": invocation_id,
        "probeStartedAt": probe_started_at.isoformat(),
        "functionName": values["functionAppName"],
        "queueName": QUEUE_NAME,
        "workerTraceCount": worker_count,
        "requestCount": request_count,
        "operationIds": operation_ids,
        "unauthorizedStatus": rejected_status,
        "probeContainerGroupName": PROBE_CONTAINER_GROUP_NAME,
        "probeContainerImage": PROBE_IMAGE,
        "probeAttempts": probe_attempts,
        "probeLogBytes": len(probe_logs.encode("utf-8")),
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
