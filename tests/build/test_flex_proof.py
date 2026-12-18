from __future__ import annotations

import importlib.util
import re
import subprocess
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path
from types import ModuleType
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]


def load_tool(name: str) -> ModuleType:
    path = ROOT / "tools/proof/flex" / name
    spec = importlib.util.spec_from_file_location(f"flex_{name}", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class FlexProofTests(unittest.TestCase):
    def test_deploy_build_matches_trusted_source_workspace(self) -> None:
        deploy = (
            ROOT / ".github/workflows/deploy.yml"
        ).read_text(encoding="utf-8")
        self.assertIn("working-directory: source", deploy)
        self.assertIn("global-json-file: source/global.json", deploy)
        self.assertIn("          path: source\n", deploy)
        self.assertIn(
            "source/artifacts/flex-proof/augur-flex-proof.zip",
            deploy,
        )

    def test_owner_automation_uses_current_azure_cli_syntax(self) -> None:
        texts = {
            relative: (ROOT / relative).read_text(encoding="utf-8")
            for relative in (
                ".github/workflows/deploy.yml",
                "tools/proof/flex/cleanup.py",
                "tools/proof/flex/live_probe.py",
                "tools/proof/flex/owner_setup.ps1",
                "tools/proof/flex/owner_teardown.ps1",
            )
        }
        obsolete_list_name = re.compile(
            r"az identity federated-credential list\s+`?\s*--name\b"
        )
        for relative, text in texts.items():
            self.assertIsNone(
                obsolete_list_name.search(text),
                relative,
            )
            self.assertNotIn("--include-inherited true", text, relative)
            self.assertNotIn("--include-inherited false", text, relative)
            self.assertNotIn("--fill-principal-name false", text, relative)
        setup = texts["tools/proof/flex/owner_setup.ps1"]
        self.assertIn("az group exists", setup)
        self.assertIn("az identity list", setup)
        self.assertIn(
            "--identity-name $IdentityName",
            texts["tools/proof/flex/owner_setup.ps1"],
        )
        self.assertIn(
            "repos/$Repository/actions/oidc/customization/sub",
            setup,
        )
        self.assertIn("use_immutable_subject", setup)
        self.assertIn("sub_claim_prefix", setup)
        self.assertIn(
            "github.repository_owner_id",
            texts[".github/workflows/deploy.yml"],
        )
        self.assertIn(
            "github.repository_id",
            texts[".github/workflows/deploy.yml"],
        )
        self.assertNotIn(
            'EXPECTED_SUBJECT="repo:${GITHUB_REPOSITORY}',
            texts[".github/workflows/deploy.yml"],
        )

    def test_flex_proof_package_is_deterministic(self) -> None:
        completed = subprocess.run(
            [
                sys.executable,
                "-B",
                str(ROOT / "tools/proof/flex/package.py"),
                "--self-test",
            ],
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(
            completed.returncode,
            0,
            completed.stderr or completed.stdout,
        )

    def test_flex_proof_builds_and_passes_focused_tests(self) -> None:
        completed = subprocess.run(
            [
                sys.executable,
                "-B",
                str(ROOT / "tools/proof/flex/validate.py"),
                "--build",
            ],
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(
            completed.returncode,
            0,
            completed.stderr or completed.stdout,
        )

    def test_live_probe_correlates_worker_and_request_operation(self) -> None:
        probe = load_tool("live_probe.py")
        rows = [
            [
                {
                    "WorkerCount": 0,
                    "RequestCount": 0,
                    "OperationIds": "[]",
                }
            ],
            [
                {
                    "WorkerCount": 1,
                    "RequestCount": 1,
                    "OperationIds": '["operation-123"]',
                }
            ],
        ]
        with (
            mock.patch.object(probe, "query_rows", side_effect=rows) as query,
            mock.patch.object(probe.time, "sleep"),
        ):
            result = probe.wait_for_telemetry(
                "workspace-id",
                "invocation-123",
                "a" * 40,
                "b" * 64,
                datetime(2026, 1, 2, tzinfo=timezone.utc),
            )
        self.assertEqual(result, (1, 1, ["operation-123"]))
        correlation = query.call_args_list[0].args[1]
        self.assertIn("InvocationId=invocation-123", correlation)
        self.assertIn(f"ProofCommit={'a' * 40}", correlation)
        self.assertIn(f"PackageSha256={'b' * 64}", correlation)
        self.assertIn("datetime(2026-01-02T00:00:00Z)", correlation)
        self.assertIn("join kind=inner worker on OperationId", correlation)

    def test_live_probe_accepts_simplified_azure_cli_query_rows(
        self,
    ) -> None:
        probe = load_tool("live_probe.py")
        rows = [
            {
                "WorkerCount": "0",
                "RequestCount": "0",
                "OperationIds": "[]",
            }
        ]
        with mock.patch.object(probe, "az", return_value=rows):
            self.assertIs(
                probe.query_rows("workspace-id", "query"),
                rows,
            )

    def test_live_probe_reads_nested_arm_resource_properties(self) -> None:
        probe = load_tool("live_probe.py")
        subnet_id = "/subscriptions/proof/subnets/flex"
        nested = {
            "httpsOnly": False,
            "properties": {
                "httpsOnly": True,
                "virtualNetworkSubnetId": subnet_id,
            },
        }
        self.assertIs(probe.arm_resource_property(nested, "httpsOnly"), True)
        self.assertEqual(
            probe.arm_resource_property(nested, "virtualNetworkSubnetId"),
            subnet_id,
        )
        self.assertIs(
            probe.arm_resource_property({"httpsOnly": True}, "httpsOnly"),
            True,
        )
        self.assertIsNone(
            probe.arm_resource_property({"properties": {}}, "httpsOnly")
        )

    def test_live_probe_rejects_malformed_operation_ids(self) -> None:
        probe = load_tool("live_probe.py")
        with (
            mock.patch.object(
                probe,
                "query_rows",
                return_value=[
                    {
                        "WorkerCount": 1,
                        "RequestCount": 1,
                        "OperationIds": "not-json",
                    }
                ],
            ),
            mock.patch.object(probe.time, "sleep"),
        ):
            with self.assertRaisesRegex(
                probe.ProbeError,
                "unexpected row",
            ):
                probe.wait_for_telemetry(
                    "workspace-id",
                    "invocation-123",
                    "a" * 40,
                    "b" * 64,
                    datetime(2026, 1, 2, tzinfo=timezone.utc),
                )

    def test_live_probe_refreshes_github_oidc_login(self) -> None:
        probe = load_tool("live_probe.py")
        response = mock.MagicMock()
        response.__enter__.return_value.read.return_value = (
            b'{"value":"fresh-federated-token"}'
        )
        environment = {
            "ACTIONS_ID_TOKEN_REQUEST_URL": (
                "https://token.actions.example.test?id=proof"
            ),
            "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "github-request-token",
            "AZURE_CLIENT_ID": "azure-client",
            "AZURE_TENANT_ID": "azure-tenant",
            "AZURE_SUBSCRIPTION_ID": "azure-subscription",
        }
        with (
            mock.patch.dict(probe.os.environ, environment, clear=True),
            mock.patch.object(
                probe.urllib.request,
                "urlopen",
                return_value=response,
            ) as urlopen,
            mock.patch.object(probe, "az") as az,
        ):
            self.assertTrue(probe.refresh_github_oidc_login())
        request = urlopen.call_args.args[0]
        self.assertEqual(
            request.full_url,
            (
                "https://token.actions.example.test?id=proof&"
                "audience=api%3A%2F%2FAzureADTokenExchange"
            ),
        )
        self.assertEqual(
            request.get_header("Authorization"),
            "bearer github-request-token",
        )
        self.assertEqual(
            az.call_args_list[0].args[0],
            [
                "login",
                "--service-principal",
                "--username",
                "azure-client",
                "--tenant",
                "azure-tenant",
                "--federated-token",
                "fresh-federated-token",
            ],
        )
        self.assertEqual(
            az.call_args_list[1].args[0],
            [
                "account",
                "set",
                "--subscription",
                "azure-subscription",
            ],
        )

    def test_live_probe_refreshes_before_long_poll_token_expiry(
        self,
    ) -> None:
        probe = load_tool("live_probe.py")
        empty = {
            "WorkerCount": 0,
            "RequestCount": 0,
            "OperationIds": "[]",
        }
        rows = [[empty]] * probe.OIDC_REFRESH_ATTEMPT_INTERVAL + [
            [
                {
                    "WorkerCount": 1,
                    "RequestCount": 1,
                    "OperationIds": '["operation-123"]',
                }
            ]
        ]
        with (
            mock.patch.object(probe, "query_rows", side_effect=rows),
            mock.patch.object(probe, "refresh_github_oidc_login") as refresh,
            mock.patch.object(probe.time, "sleep"),
        ):
            probe.wait_for_telemetry(
                "workspace-id",
                "invocation-123",
                "a" * 40,
                "b" * 64,
                datetime(2026, 1, 2, tzinfo=timezone.utc),
                refresh_oidc=True,
            )
        refresh.assert_called_once_with()

    def test_live_probe_creates_and_deletes_pinned_private_aci(self) -> None:
        probe = load_tool("live_probe.py")
        identity = {
            "id": "/runtime/id",
            "clientId": "runtime-client",
        }
        values = {
            "location": "eastus2",
            "virtualNetworkName": "proof-vnet",
            "probeSubnetName": "probe-subnet",
            "storageAccountName": "proofstorage",
        }
        group = {
            "containers": [
                {
                    "name": "probe",
                    "instanceView": {
                        "currentState": {
                            "state": "Terminated",
                            "exitCode": 0,
                        }
                    },
                }
            ],
            "instanceView": {"state": "Succeeded"},
        }
        with (
            mock.patch.object(
                probe,
                "az",
                side_effect=[
                    {"id": "/virtual/networks/proof-vnet"},
                    None,
                    group,
                ],
            ) as az,
            mock.patch.object(probe, "az_text", return_value="accepted"),
            mock.patch.object(probe, "delete_probe_resource") as delete_probe,
        ):
            result = probe.run_probe_once(
                resource_group="rg-proof",
                values=values,
                identity=identity,
                invocation_id="invocation-123",
            )
        self.assertEqual(result, "accepted")
        create = next(
            call.args[0]
            for call in az.call_args_list
            if call.args[0][:2] == ["container", "create"]
        )
        self.assertEqual(
            create[:4],
            ["container", "create", "--resource-group", "rg-proof"],
        )
        self.assertIn("--file", create)
        self.assertNotIn("--tags", create)
        self.assertNotIn("--command-line", create)
        document = probe.probe_document(
            values=values,
            identity=identity,
            subnet_id=(
                "/virtual/networks/proof-vnet/subnets/probe-subnet"
            ),
            invocation_id="invocation-123",
        )
        self.assertEqual(document["apiVersion"], probe.PROBE_API_VERSION)
        self.assertEqual(
            document["tags"],
            {
                "product": "augur",
                "purpose": "flex-proof",
                "role": "probe",
            },
        )
        self.assertEqual(
            document["identity"]["userAssignedIdentities"],
            {"/runtime/id": {}},
        )
        properties = document["properties"]
        self.assertEqual(
            properties["subnetIds"],
            [
                {
                    "id": (
                        "/virtual/networks/proof-vnet/subnets/probe-subnet"
                    )
                }
            ],
        )
        self.assertNotIn("ipAddress", properties)
        container = properties["containers"][0]["properties"]
        self.assertEqual(container["image"], probe.PROBE_IMAGE)
        command = container["command"][-1]
        self.assertIn("az login --identity --client-id runtime-client", command)
        self.assertIn("az storage queue exists", command)
        self.assertLess(
            command.index("az storage queue exists"),
            command.index("az storage message put"),
        )
        self.assertEqual(command.count("az storage message put"), 1)
        self.assertIn(f"sleep {probe.PROBE_READY_SECONDS}", command)
        self.assertIn("augur|invocation-123", command)
        self.assertEqual(delete_probe.call_count, 2)

    def test_live_probe_does_not_retry_a_failed_probe_attempt(self) -> None:
        probe = load_tool("live_probe.py")
        with (
            mock.patch.object(
                probe,
                "run_probe_once",
                side_effect=probe.ProbeError("ambiguous failure"),
            ) as run_probe,
            mock.patch.object(probe.time, "sleep") as sleep,
        ):
            with self.assertRaisesRegex(probe.ProbeError, "ambiguous failure"):
                probe.put_message(
                    resource_group="rg-proof",
                    values={},
                    identity={},
                    invocation_id="invocation-123",
                )
        run_probe.assert_called_once()
        sleep.assert_not_called()

    def test_live_probe_does_not_retry_after_accepting_a_message(self) -> None:
        probe = load_tool("live_probe.py")
        with (
            mock.patch.object(
                probe,
                "run_probe_once",
                side_effect=probe.ProbeAcceptedError("accepted"),
            ) as run_probe,
            mock.patch.object(probe.time, "sleep") as sleep,
        ):
            with self.assertRaises(probe.ProbeAcceptedError):
                probe.put_message(
                    resource_group="rg-proof",
                    values={},
                    identity={},
                    invocation_id="invocation-123",
                )
        run_probe.assert_called_once()
        sleep.assert_not_called()

    def test_live_probe_requires_network_security_group_on_every_subnet(
        self,
    ) -> None:
        probe = load_tool("live_probe.py")
        values = {
            "virtualNetworkName": "proof-vnet",
            "flexSubnetName": "flex-subnet",
            "privateEndpointSubnetName": "endpoint-subnet",
            "probeSubnetName": "probe-subnet",
            "blobPrivateDnsZoneName": "blob-zone",
            "queuePrivateDnsZoneName": "queue-zone",
        }
        group_id = "/subscriptions/example/resourceGroups/proof"
        virtual_network_id = (
            f"{group_id}/providers/Microsoft.Network/"
            "virtualNetworks/proof-vnet"
        )
        network_security_group_id = (
            f"{group_id}/providers/Microsoft.Network/networkSecurityGroups/"
            f"{probe.NETWORK_SECURITY_GROUP_NAME}"
        )
        virtual_network = {
            "id": virtual_network_id,
            "tags": {
                "product": "monitoring-autopilot",
                "purpose": "flex-proof",
                "role": "shared-network",
            },
            "subnets": [
                {
                    "name": "flex-subnet",
                    "addressPrefix": "10.210.1.0/24",
                    "networkSecurityGroup": {"id": network_security_group_id},
                    "delegations": [
                        {"serviceName": "Microsoft.App/environments"}
                    ],
                },
                {
                    "name": "endpoint-subnet",
                    "addressPrefix": "10.210.2.0/24",
                    "networkSecurityGroup": {"id": network_security_group_id},
                    "privateEndpointNetworkPolicies": "Disabled",
                },
                {
                    "name": "probe-subnet",
                    "addressPrefix": "10.210.3.0/24",
                    "networkSecurityGroup": {"id": network_security_group_id},
                    "delegations": [
                        {
                            "serviceName": (
                                "Microsoft.ContainerInstance/containerGroups"
                            )
                        }
                    ],
                    "natGateway": {
                        "id": (
                            f"{group_id}/providers/Microsoft.Network/"
                            f"natGateways/{probe.NAT_GATEWAY_NAME}"
                        )
                    },
                },
            ],
        }
        network_security_group = {
            "id": network_security_group_id,
            "tags": {
                "product": "monitoring-autopilot",
                "purpose": "flex-proof",
                "role": "shared-network",
            },
            "securityRules": [],
        }
        public_ip = {
            "id": (
                f"{group_id}/providers/Microsoft.Network/publicIPAddresses/"
                f"{probe.NAT_PUBLIC_IP_NAME}"
            ),
            "sku": {"name": "Standard"},
            "publicIPAllocationMethod": "Static",
            "publicIPAddressVersion": "IPv4",
        }
        nat_gateway = {
            "id": (
                f"{group_id}/providers/Microsoft.Network/"
                f"natGateways/{probe.NAT_GATEWAY_NAME}"
            ),
            "publicIpAddresses": [{"id": public_ip["id"]}],
        }
        links = [
            {
                "name": "lnk-proof-vnet",
                "virtualNetwork": {"id": virtual_network_id},
                "registrationEnabled": False,
            }
        ]
        with mock.patch.object(
            probe,
            "az",
            side_effect=[
                virtual_network,
                network_security_group,
                {"id": group_id},
                public_ip,
                nat_gateway,
                links,
                links,
            ],
        ):
            evidence = probe.verify_network("rg-proof", values)
        self.assertEqual(
            evidence["networkSecurityGroupResourceId"],
            network_security_group_id,
        )

    def test_cleanup_is_idempotent_when_group_is_absent(self) -> None:
        cleanup = load_tool("cleanup.py")
        with mock.patch.object(cleanup, "group_id", return_value=None):
            evidence = cleanup.cleanup("rg-monitoring-autopilot-proof")
        self.assertTrue(evidence["alreadyAbsent"])
        self.assertFalse(evidence["resourceGroupRetained"])
        self.assertEqual(evidence["deleted"], [])
        self.assertEqual(evidence["deletedRoleAssignments"], [])

    def test_live_probe_rejects_deployment_identity_reuse(self) -> None:
        probe = load_tool("live_probe.py")
        with (
            mock.patch.dict(
                probe.os.environ,
                {"AZURE_CLIENT_ID": "deployment-client"},
            ),
            mock.patch.object(
                probe,
                "parameters",
                return_value={"runtimeIdentityName": "runtime-identity"},
            ),
            mock.patch.object(
                probe,
                "az",
                return_value={
                    "id": "runtime-id",
                    "clientId": "deployment-client",
                    "principalId": "runtime-principal",
                    "tags": {
                        "product": "augur",
                        "purpose": "flex-proof",
                        "role": "runtime",
                    },
                },
            ),
        ):
            with self.assertRaisesRegex(
                probe.ProbeError,
                "separate runtime identity",
            ):
                probe.verify_inventory("rg-proof")

    def test_live_probe_rejects_untagged_alert_resources(self) -> None:
        probe = load_tool("live_probe.py")
        alerts = [
            {
                "type": (
                    "Microsoft.AlertsManagement/smartDetectorAlertRules"
                ),
                "tags": {},
            }
        ]
        self.assertEqual(probe.alert_resources(alerts), alerts)

    def test_cleanup_refuses_roles_outside_exact_proof_scopes(self) -> None:
        cleanup = load_tool("cleanup.py")
        assignment = {
            "id": "assignment-id",
            "roleDefinitionName": "Reader",
            "scope": "/subscriptions/example/resourceGroups/other",
        }
        with mock.patch.object(cleanup, "az", return_value=[assignment]):
            with self.assertRaisesRegex(
                cleanup.CleanupError,
                "outside proof scopes",
            ):
                cleanup.proof_role_assignments(
                    {"/subscriptions/example/resourceGroups/proof": {"Reader"}},
                    "runtime-principal",
                )

    def test_cleanup_deletes_probe_and_private_endpoints_first(self) -> None:
        cleanup = load_tool("cleanup.py")
        values = {
            "runtimeIdentityName": "runtime-identity",
            "functionAppName": "proof-function",
            "appServicePlanName": "proof-plan",
            "applicationInsightsName": "proof-insights",
            "storageAccountName": "proofstorage",
            "logAnalyticsName": "proof-workspace",
        }
        resources = [
            {
                "id": "/subscriptions/example/failure-anomalies",
                "name": "Failure Anomalies - proof-insights",
                "type": cleanup.SMART_DETECTOR_RESOURCE_TYPE,
                "tags": {"SecurityControl": "Ignore"},
            },
            {
                "id": "/subscriptions/example/probe",
                "name": cleanup.PROBE_CONTAINER_GROUP_NAME,
                "type": "Microsoft.ContainerInstance/containerGroups",
                "tags": {
                    "product": "augur",
                    "purpose": "flex-proof",
                    "role": "probe",
                },
            },
            {
                "id": "/subscriptions/example/blob-endpoint",
                "name": cleanup.BLOB_PRIVATE_ENDPOINT_NAME,
                "type": "Microsoft.Network/privateEndpoints",
                "tags": {"product": "augur", "purpose": "flex-proof"},
            },
            {
                "id": "/subscriptions/example/queue-endpoint",
                "name": cleanup.QUEUE_PRIVATE_ENDPOINT_NAME,
                "type": "Microsoft.Network/privateEndpoints",
                "tags": {"product": "augur", "purpose": "flex-proof"},
            },
        ]
        with (
            mock.patch.object(cleanup, "parameters", return_value=values),
            mock.patch.object(
                cleanup,
                "group_id",
                return_value="/subscriptions/example/resourceGroups/proof",
            ),
            mock.patch.object(
                cleanup,
                "proof_identity",
                return_value={"principalId": "runtime-principal"},
            ),
            mock.patch.object(
                cleanup,
                "resources",
                side_effect=[resources, []],
            ),
            mock.patch.object(
                cleanup,
                "proof_role_assignments",
                return_value=[],
            ),
            mock.patch.object(
                cleanup,
                "az",
                side_effect=[
                    {
                        "properties": {
                            "scope": [
                                "/subscriptions/example/resourceGroups/proof/"
                                "providers/Microsoft.Insights/components/"
                                "proof-insights"
                            ]
                        }
                    },
                    None,
                    None,
                    None,
                    None,
                ],
            ) as az,
        ):
            evidence = cleanup.cleanup("rg-proof")
        self.assertEqual(
            [item["name"] for item in evidence["deleted"]],
            [
                "Failure Anomalies - proof-insights",
                cleanup.PROBE_CONTAINER_GROUP_NAME,
                cleanup.BLOB_PRIVATE_ENDPOINT_NAME,
                cleanup.QUEUE_PRIVATE_ENDPOINT_NAME,
            ],
        )
        deleted_ids = [
            call.args[0][3]
            for call in az.call_args_list
            if call.args[0][:3] == ["resource", "delete", "--ids"]
        ]
        self.assertEqual(
            deleted_ids,
            ["/subscriptions/example/failure-anomalies",
             "/subscriptions/example/probe",
             "/subscriptions/example/blob-endpoint",
             "/subscriptions/example/queue-endpoint"],
        )
        alert_delete = next(
            call.args[0]
            for call in az.call_args_list
            if call.args[0][3:4]
            == ["/subscriptions/example/failure-anomalies"]
        )
        self.assertEqual(
            alert_delete[-2:],
            ["--api-version", cleanup.SMART_DETECTOR_API_VERSION],
        )
