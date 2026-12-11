#!/usr/bin/env python3
from __future__ import annotations

import copy
import io
import json
import subprocess
import sys
import tempfile
import unittest
import uuid
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "conformance"))
import check_conformance as checker  # noqa: E402


def synthetic_uuid(value: int) -> str:
    return str(uuid.UUID(int=value))


def host_storage_settings(
    *, account_name: str = "augur-state", client_id: str | None = None
) -> list[dict[str, str]]:
    settings = [
        {
            "name": "AzureWebJobsStorage__accountName",
            "value": account_name,
        },
        {
            "name": "AzureWebJobsStorage__credential",
            "value": "managedidentity",
        },
    ]
    if client_id is not None:
        settings.append(
            {
                "name": "AzureWebJobsStorage__clientId",
                "value": client_id,
            }
        )
    return settings


def app_setting(
    inventory: dict[str, object], name: str
) -> dict[str, str]:
    settings = inventory["resources"][1]["properties"]["siteConfig"][
        "appSettings"
    ]
    return next(
        setting
        for setting in settings
        if setting["name"].casefold() == name.casefold()
    )


class ConformanceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.policy = checker.load_json(
            ROOT / "config" / "development" / "conformance-policy.json"
        )

    def inventory(self) -> dict[str, object]:
        return {
            "schema_version": 1,
            "plan_version": "1.4",
            "product": "augur",
            "environment_class": "development",
            "network_profile": "development_public",
            "network": {
                key: 0 for key in self.policy["zero_network_metrics"]
            },
            "resources": [
                {
                    "type": "Microsoft.Storage/storageAccounts",
                    "name": "augur-state",
                    "package": "brain",
                    "kind": "StorageV2",
                    "sku": {
                        "Name": "Standard_LRS"
                    },
                    "lifecycle": "new",
                    "approved_existing_dependency": False,
                    "ownership_marker": "augur-storage",
                    "properties": {
                        "minimumTlsVersion": "TLS1_2",
                        "supportsHttpsTrafficOnly": True,
                        "allowSharedKeyAccess": False,
                        "allowBlobPublicAccess": False,
                        "publicNetworkAccess": "Enabled",
                    },
                    "tags": {
                        "product": "augur-automation"
                    },
                },
                {
                    "type": "Microsoft.Web/sites",
                    "name": "augur-brain",
                    "package": "brain",
                    "kind": "functionapp,linux",
                    "lifecycle": "new",
                    "approved_existing_dependency": False,
                    "identity_ref": "identity-brain",
                    "ownership_marker": "augur-brain",
                    "properties": {
                        "httpsOnly": True,
                        "siteConfig": {
                            "minTlsVersion": "1.2",
                            "scmMinTlsVersion": "1.2",
                            "appSettings": host_storage_settings(
                                client_id=synthetic_uuid(1)
                            ),
                        },
                        "functionAppConfig": {
                            "deployment": {
                                "storage": {
                                    "type": "blobContainer",
                                    "value": (
                                        "https://augur-state.blob.core.windows.net/"
                                        "deployment-package"
                                    ),
                                    "authentication": {
                                        "type": "UserAssignedIdentity",
                                        "userAssignedIdentityResourceId": (
                                            "identity-brain"
                                        ),
                                    }
                                }
                            }
                        },
                        "serverFarmId": "augur-flex",
                        "publicNetworkAccess": "Enabled",
                    },
                },
                {
                    "type": (
                        "Microsoft.Web/sites/"
                        "basicPublishingCredentialsPolicies"
                    ),
                    "name": "scm",
                    "package": "brain",
                    "lifecycle": "new",
                    "approved_existing_dependency": False,
                    "parent_ref": "augur-brain",
                    "ownership_marker": "augur-scm-publishing",
                    "properties": {
                        "allow": False,
                    },
                },
                {
                    "type": (
                        "Microsoft.Web/sites/"
                        "basicPublishingCredentialsPolicies"
                    ),
                    "name": "ftp",
                    "package": "brain",
                    "lifecycle": "new",
                    "approved_existing_dependency": False,
                    "parent_ref": "augur-brain",
                    "ownership_marker": "augur-ftp-publishing",
                    "properties": {
                        "allow": False,
                    },
                },
                {
                    "type": "Microsoft.Web/serverfarms",
                    "name": "augur-flex",
                    "package": "brain",
                    "kind": "functionapp",
                    "sku": {
                        "name": "FC1",
                        "tier": "FlexConsumption",
                    },
                    "lifecycle": "new",
                    "approved_existing_dependency": False,
                    "ownership_marker": "augur-flex",
                    "properties": {
                        "reserved": True,
                    },
                },
            ],
            "modules": [],
            "principals": [
                {
                    "id": "identity-brain",
                    "package": "brain",
                    "kind": "user_assigned_managed_identity",
                    "client_id": synthetic_uuid(1),
                    "approved": True,
                    "scope_class": "resource_group",
                    "scope_reference": (
                        "synthetic:resource_group:development"
                    ),
                }
            ],
            "connections": [
                {
                    "id": "brain-state",
                    "package": "brain",
                    "target": "augur-state",
                    "auth_mode": "managed_identity",
                    "identity_ref": "identity-brain",
                    "stored_secret": False,
                    "tls": "TLS1_2",
                    "public_endpoint": True,
                    "authorized": True,
                }
            ],
            "knowledge_records": [
                {
                    "id": "catalog-001",
                    "kind": "resource_type_signal_catalog",
                    "provenance": "provider_metadata",
                    "resource_type": "Microsoft.Storage/storageAccounts",
                    "signals": [
                        "availability",
                        "availability_latency"
                    ],
                },
                {
                    "id": "operation-001",
                    "kind": "generic_operation",
                    "provenance": "repository_contract",
                    "operation": "read_current_state",
                    "mutates": False,
                },
            ],
            "deployment_steps": [
                {
                    "id": "validate-template",
                    "kind": "validate_resolved_template",
                    "trusted": True,
                    "source": "reviewed_repository",
                },
                {
                    "id": "compare-inventory",
                    "kind": "compare_deployment_inventory",
                    "trusted": True,
                    "source": "reviewed_repository",
                },
            ],
        }

    def findings(self, inventory: dict[str, object]) -> list[checker.Finding]:
        return checker.evaluate(inventory, self.policy)

    def assert_fails(
        self, inventory: dict[str, object], code: str
    ) -> list[checker.Finding]:
        findings = self.findings(inventory)
        self.assertTrue(
            any(finding.code == code for finding in findings),
            [finding.as_dict() for finding in findings],
        )
        return findings

    def test_policy_and_valid_development_inventory_pass(self) -> None:
        self.assertEqual(self.findings(self.inventory()), [])
        policy = checker.validate_policy(self.policy)
        self.assertEqual(
            policy["environment_class"],
            "development",
        )
        malformed = copy.deepcopy(self.policy)
        malformed["resources"]["microsoft.web/sites"].pop("skus")
        with self.assertRaisesRegex(
            checker.ConformanceError, "missing controls"
        ):
            checker.validate_policy(malformed)

    def test_missing_or_production_environment_fails(self) -> None:
        missing = self.inventory()
        missing.pop("environment_class")
        self.assert_fails(missing, "environment")
        production = self.inventory()
        production["environment_class"] = "production"
        self.assert_fails(production, "environment")

    def test_profile_and_zero_network_metrics_are_exact(self) -> None:
        wrong_profile = self.inventory()
        wrong_profile["network_profile"] = "production_private"
        self.assert_fails(wrong_profile, "network_profile")
        missing_metric = self.inventory()
        missing_metric["network"].pop("private_endpoints")
        self.assert_fails(missing_metric, "network_metrics")
        nonzero = self.inventory()
        nonzero["network"]["provisioned_ai_capacity"] = 1
        self.assert_fails(nonzero, "nonzero_network_meter")

    def test_unknown_resource_type_and_unexpected_sku_fail(self) -> None:
        unknown = self.inventory()
        unknown["resources"].append(
            {
                "type": "Microsoft.Unknown/expensive",
                "name": "augur-unknown",
                "package": "brain",
                "kind": "unknown",
                "sku": {
                    "name": "Premium_Unexpected"
                },
                "lifecycle": "new",
                "properties": {},
            }
        )
        self.assert_fails(unknown, "unknown_resource_type")
        sku = self.inventory()
        sku["resources"][0]["sku"]["Name"] = "Premium_ZRS"
        self.assert_fails(sku, "resource_sku")
        kind = self.inventory()
        kind["resources"][0]["kind"] = "BlobStorage"
        self.assert_fails(kind, "resource_kind")
        hidden_kind = self.inventory()
        hidden_kind["resources"].append(
            {
                "type": "Microsoft.EventGrid/systemTopics",
                "name": "augur-topic",
                "package": "brain",
                "kind": "unreviewed",
                "lifecycle": "new",
                "ownership_marker": "augur-topic",
                "properties": {},
            }
        )
        self.assert_fails(hidden_kind, "resource_kind")

    def test_non_printable_ascii_aliases_cannot_replace_controls(
        self,
    ) -> None:
        for alias in ("property", "kind", "sku", "setting"):
            with self.subTest(alias=alias):
                inventory = self.inventory()
                if alias == "property":
                    properties = inventory["resources"][0]["properties"]
                    properties.pop("allowSharedKeyAccess")
                    properties[
                        "allowShared" + chr(0x212A) + "eyAccess"
                    ] = False
                elif alias == "kind":
                    inventory["resources"][0]["kind"] = (
                        chr(0x017F) + "torageV2"
                    )
                elif alias == "sku":
                    inventory["resources"][0]["sku"]["Name"] = (
                        chr(0x017F) + "tandard_LRS"
                    )
                else:
                    app_setting(
                        inventory,
                        "AzureWebJobsStorage__accountName",
                    )["name"] = (
                        "AzureWebJob"
                        + chr(0x017F)
                        + "Storage__accountName"
                    )
                self.assert_fails(
                    inventory, "non_printable_ascii"
                )

    def test_effective_and_summary_skus_cannot_conflict(self) -> None:
        nested = self.inventory()
        nested["resources"][0]["properties"]["sku"] = {
            "name": "CapacityReservation"
        }
        self.assert_fails(nested, "resource_sku")
        extra = self.inventory()
        extra["resources"][0]["sku"]["capacity"] = 50
        self.assert_fails(extra, "resource_sku")
        omitted = self.inventory()
        omitted["resources"][1]["sku"] = {
            "tier": "Premium",
            "capacity": 10,
        }
        self.assert_fails(omitted, "resource_sku")

    def test_forbidden_network_and_capacity_resources_fail(self) -> None:
        forbidden_types = (
            "Microsoft.Network/privateEndpoints",
            "Microsoft.Network/virtualNetworks",
            "microsoft.insights/privatelinkscopes",
            "Microsoft.CognitiveServices/accounts/deployments",
        )
        for resource_type in forbidden_types:
            with self.subTest(resource_type=resource_type):
                inventory = self.inventory()
                inventory["resources"].append(
                    {
                        "type": resource_type,
                        "name": "augur-forbidden",
                        "package": "brain",
                        "lifecycle": "new",
                        "properties": {},
                    }
                )
                self.assert_fails(inventory, "forbidden_resource_type")
        capacity = self.inventory()
        capacity["resources"][1]["properties"]["alwaysReadyInstanceCount"] = 1
        self.assert_fails(
            capacity,
            "forbidden_capacity_or_network",
        )
        private_link = self.inventory()
        private_link["resources"][0]["properties"][
            "privateEndpointConnections"
        ] = [{"id": "synthetic"}]
        self.assert_fails(
            private_link,
            "forbidden_capacity_or_network",
        )
        blob_public = self.inventory()
        blob_public["resources"][0]["properties"][
            "allowBlobPublicAccess"
        ] = True
        self.assert_fails(blob_public, "endpoint_policy")
        container = self.inventory()
        container["resources"].append(
            {
                "type": (
                    "Microsoft.Storage/storageAccounts/"
                    "blobServices/containers"
                ),
                "name": "augur-container",
                "package": "brain",
                "lifecycle": "new",
                "parent_ref": "augur-state",
                "ownership_marker": "augur-container",
                "properties": {
                    "publicAccess": "Blob"
                },
            }
        )
        self.assert_fails(container, "endpoint_policy")
        container["resources"][-1]["properties"]["publicAccess"] = "None"
        self.assertNotIn(
            "endpoint_policy",
            {
                finding.code
                for finding in self.findings(container)
            },
        )

    def test_provider_specific_workspace_controls_pass(self) -> None:
        inventory = self.inventory()
        inventory["resources"].append(
            {
                "type": "Microsoft.OperationalInsights/workspaces",
                "name": "augur-logs",
                "package": "brain",
                "lifecycle": "new",
                "approved_existing_dependency": False,
                "ownership_marker": "augur-logs",
                "properties": {
                    "features": {
                        "disableLocalAuth": True,
                    },
                    "publicNetworkAccessForIngestion": "Enabled",
                    "publicNetworkAccessForQuery": "Enabled",
                    "sku": {
                        "Name": "PerGB2018"
                    },
                },
            }
        )
        self.assertEqual(self.findings(inventory), [])
        inventory["resources"][-1]["properties"][
            "publicNetworkAccessForIngestion"
        ] = "Disabled"
        self.assert_fails(inventory, "endpoint_policy")
        telemetry_component = self.inventory()
        telemetry_component["resources"].append(
            {
                "type": "Microsoft.Insights/components",
                "name": "augur-unreferenced-insights",
                "package": "brain",
                "kind": "web",
                "lifecycle": "new",
                "approved_existing_dependency": False,
                "ownership_marker": "augur-unreferenced-insights",
                "properties": {
                    "DisableLocalAuth": True,
                    "ingestion_endpoint": "http://insecure.example",
                    "publicNetworkAccessForIngestion": "Enabled",
                    "publicNetworkAccessForQuery": "Enabled",
                },
            }
        )
        self.assert_fails(
            telemetry_component, "telemetry_authentication"
        )
        generic_component_public = copy.deepcopy(
            telemetry_component
        )
        generic_properties = generic_component_public["resources"][-1][
            "properties"
        ]
        generic_properties.pop("publicNetworkAccessForIngestion")
        generic_properties.pop("publicNetworkAccessForQuery")
        generic_properties["publicNetworkAccess"] = "Enabled"
        self.assert_fails(
            generic_component_public, "endpoint_policy"
        )
        inventory["resources"][-1]["properties"][
            "publicNetworkAccessForIngestion"
        ] = "Enabled"
        inventory["resources"][-1]["properties"]["features"][
            "disableLocalAuth"
        ] = False
        self.assert_fails(inventory, "endpoint_policy")

    def test_storage_children_require_approved_account_parents(
        self,
    ) -> None:
        inventory = self.inventory()
        inventory["resources"].extend(
            [
                {
                    "type": (
                        "Microsoft.Storage/storageAccounts/"
                        "blobServices/containers"
                    ),
                    "name": (
                        "augur-state/default/deployment-package"
                    ),
                    "package": "brain",
                    "lifecycle": "new",
                    "approved_existing_dependency": False,
                    "parent_ref": "augur-state",
                    "ownership_marker": "augur-deployment-container",
                    "properties": {
                        "publicAccess": "None",
                    },
                },
                {
                    "type": (
                        "Microsoft.Storage/storageAccounts/"
                        "queueServices/queues"
                    ),
                    "name": "augur-state/default/events",
                    "package": "brain",
                    "lifecycle": "new",
                    "approved_existing_dependency": False,
                    "parent_ref": "augur-state",
                    "ownership_marker": "augur-event-queue",
                    "properties": {},
                },
                {
                    "type": (
                        "Microsoft.Storage/storageAccounts/"
                        "tableServices/tables"
                    ),
                    "name": "augur-state/default/state",
                    "package": "brain",
                    "lifecycle": "new",
                    "approved_existing_dependency": False,
                    "parent_ref": "augur-state",
                    "ownership_marker": "augur-state-table",
                    "properties": {},
                },
            ]
        )
        self.assertEqual(self.findings(inventory), [])
        orphan = self.inventory()
        orphan["resources"].append(
            {
                "type": (
                    "Microsoft.Storage/storageAccounts/"
                    "queueServices/queues"
                ),
                "name": "missing/default/demo",
                "package": "brain",
                "lifecycle": "new",
                "approved_existing_dependency": False,
                "ownership_marker": "augur-orphan-queue",
                "properties": {},
            }
        )
        self.assert_fails(orphan, "resource_parent")
        mismatched = copy.deepcopy(inventory)
        mismatched["resources"][-2]["name"] = (
            "different-state/default/events"
        )
        self.assert_fails(mismatched, "resource_parent")
        malformed_child = copy.deepcopy(inventory)
        malformed_child["resources"][5]["name"] = (
            "augur-state/wrong-service/BAD--CONTAINER/extra"
        )
        self.assert_fails(
            malformed_child, "resource_name"
        )
        wrong_parent_arm = copy.deepcopy(inventory)
        wrong_parent_arm["connections"].append(
            {
                "id": "brain-container-arm",
                "package": "brain",
                "target": (
                    "/subscriptions/"
                    f"{synthetic_uuid(94)}/resourceGroups/rg/"
                    "providers/Microsoft.Storage/storageAccounts/"
                    "other-state/blobServices/default/containers/"
                    "deployment-package"
                ),
                "auth_mode": "managed_identity",
                "identity_ref": "identity-brain",
                "stored_secret": False,
                "tls": "TLS1_2",
                "public_endpoint": False,
                "authorized": False,
            }
        )
        self.assert_fails(wrong_parent_arm, "connection_target")
        public_parent = copy.deepcopy(inventory)
        public_parent["resources"].append(
            {
                "type": (
                    "Microsoft.Storage/storageAccounts/"
                    "blobServices/containers"
                ),
                "name": "cont-one",
                "package": "brain",
                "lifecycle": "new",
                "approved_existing_dependency": False,
                "parent_ref": "augur-state",
                "ownership_marker": "augur-public-parent-container",
                "properties": {
                    "publicAccess": "None",
                },
            }
        )
        public_parent["connections"].append(
            {
                "id": "brain-container",
                "package": "brain",
                "target": "cont-one",
                "auth_mode": "managed_identity",
                "identity_ref": "identity-brain",
                "stored_secret": False,
                "tls": "TLS1_2",
                "public_endpoint": False,
                "authorized": False,
            }
        )
        self.assert_fails(
            public_parent, "connection_public_exposure"
        )

    def test_duplicate_client_uuids_cannot_cross_packages(self) -> None:
        inventory = self.inventory()
        client_id = synthetic_uuid(22)
        inventory["principals"][0]["client_id"] = client_id
        inventory["principals"].append(
            {
                "id": "identity-other",
                "package": "hands",
                "kind": "user_assigned_managed_identity",
                "client_id": client_id.upper(),
                "approved": True,
                "scope_class": "resource",
                "scope_reference": "synthetic:resource:rules",
            }
        )
        self.assert_fails(inventory, "shared_identity")

    def test_event_grid_delivery_requires_managed_identity(self) -> None:
        inventory = self.inventory()
        subscription_id = (
            "00000000-" + "0000-" + "0000-" + "0000-" + "000000000000"
        )
        inventory["resources"].append(
            {
                "type": "Microsoft.EventGrid/topics",
                "name": "augur-events",
                "package": "brain",
                "lifecycle": "new",
                "approved_existing_dependency": False,
                "identity_ref": "identity-brain",
                "ownership_marker": "augur-events",
                "sku": {
                    "name": "Basic"
                },
                "properties": {
                    "disableLocalAuth": True,
                    "minimumTlsVersionAllowed": "1.2",
                    "publicNetworkAccess": "Enabled",
                },
            }
        )
        subscription = {
            "type": "Microsoft.EventGrid/topics/eventSubscriptions",
            "name": "augur-events/subscription",
            "package": "brain",
            "lifecycle": "new",
            "approved_existing_dependency": False,
            "ownership_marker": "augur-subscription",
            "properties": {
                "deliveryWithResourceIdentity": {
                    "identity": {
                        "type": "UserAssigned",
                        "userAssignedIdentity": "identity-brain",
                    },
                    "destination": {
                        "endpointType": "StorageQueue",
                        "properties": {
                            "resourceId": (
                                f"/subscriptions/{subscription_id}/"
                                "resourceGroups/fixture/providers/"
                                "Microsoft.Storage/storageAccounts/fixture"
                            ),
                            "queueName": "state",
                        },
                    },
                }
            },
        }
        inventory["resources"].append(subscription)
        self.assertEqual(self.findings(inventory), [])
        empty_subscription_name = copy.deepcopy(inventory)
        empty_subscription_name["resources"][-1]["name"] = (
            "augur-events/"
        )
        self.assert_fails(
            empty_subscription_name,
            "event_delivery_identity",
        )
        short_subscription_name = copy.deepcopy(inventory)
        short_subscription_name["resources"][-1]["name"] = (
            "augur-events/x"
        )
        self.assert_fails(
            short_subscription_name,
            "event_delivery_identity",
        )
        subscription_exposure = copy.deepcopy(inventory)
        subscription_exposure["connections"].append(
            {
                "id": "brain-event-subscription",
                "package": "brain",
                "target": "augur-events/subscription",
                "auth_mode": "managed_identity",
                "identity_ref": "identity-brain",
                "stored_secret": False,
                "tls": "TLS1_2",
                "public_endpoint": False,
                "authorized": False,
            }
        )
        self.assert_fails(
            subscription_exposure, "connection_public_exposure"
        )
        dead_letter = copy.deepcopy(inventory)
        dead_letter["resources"][-1]["properties"][
            "deadLetterWithResourceIdentity"
        ] = {
            "identity": {
                "type": "UserAssigned",
                "userAssignedIdentity": "identity-brain",
            },
            "deadLetterDestination": {
                "endpointType": "StorageBlob",
                "properties": {
                    "resourceId": (
                        f"/subscriptions/{subscription_id}/"
                        "resourceGroups/fixture/providers/"
                        "Microsoft.Storage/storageAccounts/fixture"
                    ),
                    "blobContainerName": "event-dead-letter",
                },
            },
        }
        self.assertEqual(self.findings(dead_letter), [])
        dead_letter["resources"][-1]["properties"][
            "deadLetterWithResourceIdentity"
        ]["deadLetterDestination"]["properties"].pop("blobContainerName")
        self.assert_fails(
            dead_letter, "event_delivery_destination"
        )
        decoy_dead = copy.deepcopy(inventory)
        dead_delivery = copy.deepcopy(
            decoy_dead["resources"][-1]["properties"][
                "deadLetterWithResourceIdentity"
            ]
        ) if (
            "deadLetterWithResourceIdentity"
            in decoy_dead["resources"][-1]["properties"]
        ) else {
            "identity": {
                "type": "UserAssigned",
                "userAssignedIdentity": "identity-brain",
            },
            "deadLetterDestination": {
                "endpointType": "StorageBlob",
                "properties": {
                    "resourceId": (
                        f"/subscriptions/{subscription_id}/"
                        "resourceGroups/fixture/providers/"
                        "Microsoft.Storage/storageAccounts/fixture"
                    ),
                    "blobContainerName": "event-dead-letter",
                },
            },
        }
        decoy_dead["resources"][-1]["properties"][
            "deadLetterWithResourceIdentity"
        ] = {
            **dead_delivery,
            "destination": dead_delivery["deadLetterDestination"],
        }
        self.assert_fails(decoy_dead, "event_delivery")
        case_variant_dead = copy.deepcopy(decoy_dead)
        case_managed_dead = case_variant_dead["resources"][-1][
            "properties"
        ]["deadLetterWithResourceIdentity"]
        case_managed_dead["Destination"] = case_managed_dead.pop(
            "destination"
        )
        self.assert_fails(
            case_variant_dead, "event_delivery"
        )
        direct_dead = copy.deepcopy(inventory)
        direct_dead["resources"][-1]["properties"][
            "deadLetterDestination"
        ] = {
            "endpointType": "StorageBlob",
            "properties": {
                "resourceId": (
                    f"/subscriptions/{subscription_id}/"
                    "resourceGroups/fixture/providers/"
                    "Microsoft.Storage/storageAccounts/fixture"
                ),
                "blobContainerName": "event-dead-letter",
            },
        }
        self.assert_fails(
            direct_dead, "event_delivery"
        )
        unauthenticated = copy.deepcopy(inventory)
        delivery = unauthenticated["resources"][-1]["properties"].pop(
            "deliveryWithResourceIdentity"
        )
        unauthenticated["resources"][-1]["properties"][
            "destination"
        ] = delivery["destination"]
        self.assert_fails(
            unauthenticated, "event_delivery"
        )
        case_variant_direct = copy.deepcopy(inventory)
        case_delivery = case_variant_direct["resources"][-1][
            "properties"
        ].pop("deliveryWithResourceIdentity")
        case_variant_direct["resources"][-1]["properties"][
            "Destination"
        ] = case_delivery["destination"]
        case_variant_direct["resources"][-1]["properties"][
            "deliveryWithResourceIdentity"
        ] = case_delivery
        self.assert_fails(
            case_variant_direct, "event_delivery"
        )
        wrong_identity = copy.deepcopy(inventory)
        wrong_identity["resources"][-1]["properties"][
            "deliveryWithResourceIdentity"
        ]["identity"]["userAssignedIdentity"] = "unknown-identity"
        self.assert_fails(
            wrong_identity, "event_delivery_identity"
        )
        missing_queue = copy.deepcopy(inventory)
        missing_queue["resources"][-1]["properties"][
            "deliveryWithResourceIdentity"
        ]["destination"]["properties"].pop("queueName")
        self.assert_fails(
            missing_queue, "event_delivery_destination"
        )
        for invalid_queue in ("Q!! BAD", "  x  ", "ab", "a--b"):
            invalid_queue_name = copy.deepcopy(inventory)
            invalid_queue_name["resources"][-1]["properties"][
                "deliveryWithResourceIdentity"
            ]["destination"]["properties"]["queueName"] = invalid_queue
            self.assert_fails(
                invalid_queue_name,
                "event_delivery_destination",
            )
        invalid_destination_arm = copy.deepcopy(inventory)
        destination_properties = invalid_destination_arm["resources"][-1][
            "properties"
        ]["deliveryWithResourceIdentity"]["destination"]["properties"]
        destination_properties["resourceId"] = (
            destination_properties["resourceId"].replace(
                "resourceGroups/fixture",
                "resourceGroups/fixture?AccountKey=synthetic",
            )
        )
        self.assert_fails(
            invalid_destination_arm,
            "event_delivery_destination",
        )
        dot_destination_arm = copy.deepcopy(inventory)
        dot_destination_arm["resources"][-1]["properties"][
            "deliveryWithResourceIdentity"
        ]["destination"]["properties"]["resourceId"] = (
            dot_destination_arm["resources"][-1]["properties"][
                "deliveryWithResourceIdentity"
            ]["destination"]["properties"]["resourceId"].replace(
                "resourceGroups/fixture",
                "resourceGroups/..",
            )
        )
        self.assert_fails(
            dot_destination_arm,
            "event_delivery_destination",
        )
        synthetic_destination_arm = copy.deepcopy(inventory)
        synthetic_destination_arm["resources"][-1]["properties"][
            "deliveryWithResourceIdentity"
        ]["destination"]["properties"]["resourceId"] = (
            "synthetic:resource:x/providers/"
            "Microsoft.Storage/storageAccounts/augur-state"
        )
        self.assert_fails(
            synthetic_destination_arm,
            "event_delivery_destination",
        )
        subscription_destination_arm = copy.deepcopy(inventory)
        subscription_destination_arm["resources"][-1]["properties"][
            "deliveryWithResourceIdentity"
        ]["destination"]["properties"]["resourceId"] = (
            f"/subscriptions/{synthetic_uuid(97)}/providers/"
            "Microsoft.Storage/storageAccounts/augur-state"
        )
        self.assert_fails(
            subscription_destination_arm,
            "event_delivery_destination",
        )
        disguised_subscription_destination = copy.deepcopy(inventory)
        disguised_subscription_destination["resources"][-1][
            "properties"
        ]["deliveryWithResourceIdentity"]["destination"][
            "properties"
        ]["resourceId"] = (
            f"/subscriptions/{synthetic_uuid(100)}/providers/"
            "Microsoft.Storage/storageAccounts/resourceGroups"
        )
        self.assert_fails(
            disguised_subscription_destination,
            "event_delivery_destination",
        )
        extra_delivery_field = copy.deepcopy(inventory)
        extra_delivery_field["resources"][-1]["properties"][
            "deliveryWithResourceIdentity"
        ]["unreviewed"] = True
        self.assert_fails(extra_delivery_field, "event_delivery")
        extra_destination_field = copy.deepcopy(inventory)
        extra_destination_field["resources"][-1]["properties"][
            "deliveryWithResourceIdentity"
        ]["destination"]["properties"]["unreviewed"] = True
        self.assert_fails(
            extra_destination_field,
            "event_delivery_destination",
        )
        for invalid_endpoint_type in ([], {}):
            malformed_endpoint_type = copy.deepcopy(inventory)
            malformed_endpoint_type["resources"][-1]["properties"][
                "deliveryWithResourceIdentity"
            ]["destination"]["endpointType"] = invalid_endpoint_type
            self.assert_fails(
                malformed_endpoint_type,
                "event_delivery_destination",
            )
        wrong_destination_type = copy.deepcopy(inventory)
        wrong_destination_type["resources"][-1]["properties"][
            "deliveryWithResourceIdentity"
        ]["destination"]["properties"]["resourceId"] = (
            f"/subscriptions/{subscription_id}/"
            "resourceGroups/fixture/providers/"
            "Microsoft.Compute/virtualMachines/fixture"
        )
        self.assert_fails(
            wrong_destination_type, "event_delivery_destination"
        )
        key_function_destination = copy.deepcopy(inventory)
        key_function_destination["resources"][-1]["properties"][
            "deliveryWithResourceIdentity"
        ]["destination"] = {
            "endpointType": "AzureFunction",
            "properties": {
                "resourceId": (
                    f"/subscriptions/{subscription_id}/"
                    "resourceGroups/fixture/providers/"
                    "Microsoft.Web/sites/augur-brain/"
                    "functions/handler"
                )
            },
        }
        self.assert_fails(
            key_function_destination,
            "event_delivery_destination",
        )
        unattached_identity = copy.deepcopy(inventory)
        unattached_identity["resources"][
            -2
        ].pop("identity_ref")
        self.assert_fails(
            unattached_identity, "event_delivery_identity"
        )
        wrong_kind = copy.deepcopy(inventory)
        wrong_kind["principals"].append(
            {
                "id": "system-delivery",
                "package": "brain",
                "kind": "system_assigned_managed_identity",
                "approved": True,
                "scope_class": "resource",
                "scope_reference": (
                    "synthetic:resource:system-delivery"
                ),
            }
        )
        wrong_kind["resources"][-1]["properties"][
            "deliveryWithResourceIdentity"
        ]["identity"]["userAssignedIdentity"] = "system-delivery"
        self.assert_fails(
            wrong_kind, "event_delivery_identity"
        )
        webhook = copy.deepcopy(inventory)
        webhook["resources"][-1]["properties"][
            "deliveryWithResourceIdentity"
        ]["destination"] = {
            "endpointType": "WebHook",
            "properties": {
                "endpointUrl": "http:/insecure.example/hook",
                "minimumTlsVersionAllowed": "1.2",
                "azureActiveDirectoryApplicationIdOrUri": "",
                "azureActiveDirectoryTenantId": "",
            },
        }
        self.assert_fails(
            webhook, "event_delivery_destination"
        )
        valid_webhook = copy.deepcopy(webhook)
        valid_webhook["resources"][-1]["properties"][
            "deliveryWithResourceIdentity"
        ]["destination"]["properties"] = {
            "endpointUrl": "https://service.example/hook",
            "minimumTlsVersionAllowed": "1.2",
            "azureActiveDirectoryApplicationIdOrUri": (
                "api://augur"
            ),
            "azureActiveDirectoryTenantId": synthetic_uuid(77),
        }
        self.assertEqual(
            self.findings(valid_webhook), []
        )
        for invalid_app_id in (
            "plain-application",
            "api://",
            "api://app?",
            "api://app with spaces",
            "api://:",
            "api://augur:",
            "api://augur:notaport",
            "api://augur//path",
            "api://augur/path%2Fpart",
            "api://augur/path/../part",
            "api://augur.example.com/app%2500",
            "api://augur/app%250a",
            "api://augur/app%2520",
            "api://2130706433",
            "api://0x7f000001",
            "api://127.0x1",
            "api://augur/..;/admin",
            'api://augur/path<script>"|',
            "api://augur/sig=raw",
            "api://augur/app[0]",
            "api://augur/sv=2024",
            "api://augur/shared_access_signature=raw",
        ):
            invalid_webhook = copy.deepcopy(valid_webhook)
            invalid_webhook["resources"][-1]["properties"][
                "deliveryWithResourceIdentity"
            ]["destination"]["properties"][
                "azureActiveDirectoryApplicationIdOrUri"
            ] = invalid_app_id
            self.assert_fails(
                invalid_webhook,
                "event_delivery_destination",
            )

    def test_basic_publishing_policies_are_complete_and_disabled(
        self,
    ) -> None:
        inventory = self.inventory()
        scm = next(
            resource
            for resource in inventory["resources"]
            if resource.get("name") == "scm"
        )
        scm["properties"]["allow"] = True
        self.assert_fails(inventory, "endpoint_policy")
        scm["properties"]["allow"] = False
        inventory["resources"] = [
            resource
            for resource in inventory["resources"]
            if resource.get("name") != "ftp"
        ]
        self.assert_fails(
            inventory, "required_child_resource"
        )
        inventory = self.inventory()
        inventory["resources"][1]["name"] = None
        inventory["resources"] = [
            resource
            for resource in inventory["resources"]
            if resource["type"].casefold()
            != (
                "microsoft.web/sites/"
                "basicpublishingcredentialspolicies"
            )
        ]
        self.assert_fails(inventory, "resource_name")
        for invalid_parent_ref in ("   ", "nonexistent-site"):
            with self.subTest(invalid_parent_ref=invalid_parent_ref):
                orphan = self.inventory()
                orphan["resources"].append(
                    {
                        "type": (
                            "Microsoft.Web/sites/"
                            "basicPublishingCredentialsPolicies"
                        ),
                        "name": "ftp",
                        "package": "brain",
                        "lifecycle": "new",
                        "approved_existing_dependency": False,
                        "parent_ref": invalid_parent_ref,
                        "ownership_marker": "augur-orphan-publishing",
                        "properties": {
                            "allow": False,
                        },
                    }
                )
                self.assert_fails(orphan, "resource_parent")
        wrong_parent_arm = self.inventory()
        wrong_parent_arm["connections"].append(
            {
                "id": "brain-scm-arm",
                "package": "brain",
                "target": (
                    "/subscriptions/"
                    f"{synthetic_uuid(95)}/resourceGroups/rg/"
                    "providers/Microsoft.Web/sites/ap-unapproved/"
                    "basicPublishingCredentialsPolicies/scm"
                ),
                "auth_mode": "managed_identity",
                "identity_ref": "identity-brain",
                "stored_secret": False,
                "tls": "TLS1_2",
                "public_endpoint": False,
                "authorized": False,
            }
        )
        self.assert_fails(
            wrong_parent_arm, "connection_target"
        )
        case_parent_ref = self.inventory()
        for child in case_parent_ref["resources"][2:4]:
            child["parent_ref"] = "AUGUR-BRAIN"
        self.assertEqual(self.findings(case_parent_ref), [])

    def test_flex_consumption_plan_shape_passes_exactly(self) -> None:
        inventory = self.inventory()
        plan = next(
            resource
            for resource in inventory["resources"]
            if resource["type"].casefold()
            == "microsoft.web/serverfarms"
        )
        self.assertEqual(self.findings(inventory), [])
        plan["properties"]["reserved"] = False
        self.assert_fails(inventory, "resource_property")
        plan["properties"]["reserved"] = True
        plan["kind"] = "linux"
        self.assert_fails(inventory, "resource_kind")
        plan["kind"] = "functionapp"
        inventory["resources"][1]["properties"][
            "serverFarmId"
        ] = "missing-plan"
        self.assert_fails(inventory, "server_farm")
        subscription_id = synthetic_uuid(91)
        inventory = self.inventory()
        inventory["resources"][1]["properties"][
            "serverFarmId"
        ] = (
            f"/subscriptions/{subscription_id}/resourceGroups/rg/"
            "providers/Microsoft.Storage/storageAccounts/augur-flex"
        )
        self.assert_fails(inventory, "server_farm")
        synthetic_farm = self.inventory()
        synthetic_farm["resources"][1]["properties"][
            "serverFarmId"
        ] = (
            "synthetic:resource:x/providers/"
            "Microsoft.Web/serverfarms/augur-flex"
        )
        self.assert_fails(synthetic_farm, "server_farm")
        subscription_farm = self.inventory()
        subscription_farm["resources"][1]["properties"][
            "serverFarmId"
        ] = (
            f"/subscriptions/{synthetic_uuid(96)}/providers/"
            "Microsoft.Web/serverfarms/augur-flex"
        )
        self.assert_fails(subscription_farm, "server_farm")

    def test_existing_dependency_requires_explicit_approval(self) -> None:
        existing = self.inventory()
        existing["resources"][0]["lifecycle"] = "existing"
        self.assert_fails(existing, "existing_dependency")
        existing["resources"][0]["approved_existing_dependency"] = True
        self.assertEqual(self.findings(existing), [])

    def test_identity_auth_and_tls_controls_are_enforced(self) -> None:
        for field, value, code in (
            ("minimumTlsVersion", "TLS1_1", "endpoint_policy"),
            ("supportsHttpsTrafficOnly", False, "endpoint_policy"),
            ("allowSharedKeyAccess", True, "endpoint_policy"),
            ("publicNetworkAccess", "Disabled", "endpoint_policy"),
        ):
            with self.subTest(field=field):
                inventory = self.inventory()
                inventory["resources"][0]["properties"][field] = value
                self.assert_fails(inventory, code)
        secret = self.inventory()
        secret["resources"][0]["properties"]["connectionString"] = "stored"
        self.assert_fails(secret, "stored_secret")
        for credential_key in (
            "publishingPassword",
            "accessKey",
            "accountKey",
            "apiKey",
            "clientSecret",
            "sasToken",
        ):
            with self.subTest(credential_key=credential_key):
                credential_property = self.inventory()
                credential_property["resources"][0]["properties"][
                    credential_key
                ] = "synthetic-credential"
                self.assert_fails(
                    credential_property, "stored_secret"
                )
        nested_credential = self.inventory()
        nested_credential["resources"][1]["properties"]["siteConfig"][
            "azureStorageAccounts"
        ] = {
            "share": {
                "type": "AzureFiles",
                "accessKey": "synthetic-credential",
            }
        }
        self.assert_fails(nested_credential, "stored_secret")
        for property_name in (
            "access.key",
            "connection.string",
        ):
            with self.subTest(property_name=property_name):
                separated_credential = self.inventory()
                separated_credential["resources"][0]["properties"][
                    property_name
                ] = "synthetic"
                self.assert_fails(
                    separated_credential, "stored_secret"
                )
        separated_capacity = self.inventory()
        separated_capacity["resources"][0]["properties"][
            "always.ready"
        ] = 5
        self.assert_fails(
            separated_capacity, "forbidden_capacity_or_network"
        )
        for credential_field in ("tags", "properties"):
            with self.subTest(credential_field=credential_field):
                credential_key = self.inventory()
                credential_key["resources"][0][credential_field][
                    "Bearer eyJsynthetic"
                ] = "ok"
                self.assert_fails(credential_key, "stored_secret")
        non_function_settings = self.inventory()
        non_function_settings["resources"][0]["properties"][
            "appSettings"
        ] = [
            {
                "name": "AzureWebJobsStorage",
                "value": "UseDevelopmentStorage=true",
            },
            {
                "name": "DATABASE_SECRET",
                "value": "synthetic-dummy",
            },
        ]
        self.assert_fails(non_function_settings, "app_settings")
        disguised_non_function_settings = self.inventory()
        disguised_non_function_settings["resources"][0]["properties"][
            "x.appSettings["
        ] = {
            "name": (
                "AccountKey=rawsecret;SharedAccessSignature=synthetic"
            )
        }
        self.assert_fails(
            disguised_non_function_settings, "stored_secret"
        )
        flat_function_setting_path = self.inventory()
        flat_function_setting_path["resources"][1]["properties"][
            "siteConfig.appSettings[0]"
        ] = {
            "name": (
                "AccountKey=rawsecret;"
                "SharedAccessSignature=sv=synthetic"
            )
        }
        self.assert_fails(
            flat_function_setting_path, "stored_secret"
        )
        arbitrary_locator_name = self.inventory()
        arbitrary_locator_name["resources"][1]["properties"][
            "name"
        ] = "APPLICATIONINSIGHTS_CONNECTION_STRING"
        self.assert_fails(
            arbitrary_locator_name, "stored_secret"
        )
        for metadata_field, metadata_value in (
            ("tags", {"accessKey": "synthetic"}),
            (
                "tags",
                {"product": "augur-automation", "nested": {"key": "value"}},
            ),
            ("location", {"clientSecret": "synthetic"}),
            ("api_version", "2024-01-01;AccountKey=synthetic"),
            (
                "source_path",
                "https://user:password" + chr(64) + "example.invalid/path",
            ),
        ):
            with self.subTest(metadata_field=metadata_field):
                metadata = self.inventory()
                metadata["resources"][0][metadata_field] = metadata_value
                expected = (
                    "resource_metadata"
                    if metadata_field != "tags"
                    and not isinstance(metadata_value, str)
                    else "resource_tags"
                    if metadata_field == "tags"
                    and isinstance(metadata_value, dict)
                    and any(
                        not isinstance(value, str)
                        for value in metadata_value.values()
                    )
                    else "stored_secret"
                )
                self.assert_fails(metadata, expected)
        for field, value in (
            (
                "ownership_marker",
                "augur-x;AccountKey=abc",
            ),
            ("resource_prefix", "augur-x?sig=abc"),
        ):
            with self.subTest(field=field):
                credential_metadata = self.inventory()
                credential_metadata["resources"][0][field] = value
                self.assert_fails(
                    credential_metadata, "stored_secret"
                )
        encoded_tag = self.inventory()
        encoded_tag["resources"][0]["tags"]["note"] = "Api%4Bey=raw"
        self.assert_fails(encoded_tag, "stored_secret")
        for marker_field in ("ownership_marker", "resource_prefix"):
            with self.subTest(marker_field=marker_field):
                padded_marker = self.inventory()
                padded_marker["resources"][0][marker_field] = (
                    "augur-storage "
                )
                self.assert_fails(
                    padded_marker, "resource_metadata"
                )
        for resource_name in (
            "augur id",
            "augur-id/..",
            "augur-id?sig=abc",
        ):
            with self.subTest(resource_name=resource_name):
                invalid_name = self.inventory()
                invalid_name["resources"][0]["name"] = resource_name
                self.assert_fails(invalid_name, "resource_name")
        connection = self.inventory()
        connection["connections"][0]["stored_secret"] = True
        self.assert_fails(connection, "stored_secret")
        credential_connection_id = self.inventory()
        credential_connection_id["connections"][0]["id"] = (
            "conn;AccountKey=abc"
        )
        self.assert_fails(
            credential_connection_id, "stored_secret"
        )
        blank_connection_id = self.inventory()
        blank_connection_id["connections"][0]["id"] = "   "
        self.assert_fails(blank_connection_id, "connection_id")
        for resource_index, disguised_key in (
            (0, "allow_shared_key_access"),
            (0, " allowSharedKeyAccess "),
            (1, "allowSharedKeyAccess"),
        ):
            with self.subTest(disguised_key=disguised_key):
                disguised_shared_key = self.inventory()
                disguised_shared_key["resources"][resource_index][
                    "properties"
                ][disguised_key] = "raw-shared-key-material"
                self.assert_fails(
                    disguised_shared_key, "stored_secret"
                )
        auth = self.inventory()
        auth["connections"][0]["auth_mode"] = "shared_key"
        self.assert_fails(auth, "connection_auth")
        tls = self.inventory()
        tls["connections"][0]["tls"] = "TLS1_1"
        self.assert_fails(tls, "tls")
        public = self.inventory()
        public["connections"][0]["authorized"] = False
        self.assert_fails(public, "public_endpoint")
        nested_tls = self.inventory()
        nested_tls["resources"][1]["properties"]["siteConfig"] = {
            "minTlsVersion": "1.1"
        }
        self.assert_fails(nested_tls, "endpoint_policy")
        nested_pass = self.inventory()
        nested_pass["resources"][1]["properties"]["siteConfig"] = {
            "minTlsVersion": "1.3",
            "scmMinTlsVersion": "1.2",
            "appSettings": host_storage_settings(
                client_id=synthetic_uuid(1)
            ),
        }
        self.assertEqual(self.findings(nested_pass), [])
        for invalid in ("NaN", "inf", "TLSNaN"):
            with self.subTest(invalid=invalid):
                inventory = self.inventory()
                inventory["resources"][0]["properties"][
                    "minimumTlsVersion"
                ] = invalid
                self.assert_fails(inventory, "endpoint_policy")
        nested_public = self.inventory()
        nested_public["resources"][4]["properties"]["note"] = {
            "publicNetworkAccess": "Enabled"
        }
        nested_public["connections"].append(
            {
                "id": "brain-plan",
                "package": "brain",
                "target": "augur-flex",
                "auth_mode": "managed_identity",
                "identity_ref": "identity-brain",
                "stored_secret": False,
                "tls": "TLS1_2",
                "public_endpoint": True,
                "authorized": True,
            }
        )
        self.assert_fails(
            nested_public, "connection_public_exposure"
        )
        inventory = self.inventory()
        inventory["resources"][0]["properties"][
            "minimumTlsVersion"
        ] = "TLS1_3"
        self.assert_fails(inventory, "endpoint_policy")
        inventory = self.inventory()
        inventory["resources"][1]["properties"]["siteConfig"][
            "scmMinTlsVersion"
        ] = "1.0"
        self.assert_fails(inventory, "endpoint_policy")

    def test_connection_targets_are_typed_https_and_credential_free(
        self,
    ) -> None:
        for target in (
            None,
            "http://service.example",
            "https://",
            "https://service.example?sig=synthetic",
            "https://user:password" + chr(64) + "service.example",
            "https://service.example:not-a-port/path",
            "https:/service.example/path",
            "https://service .example/path",
            "https://service.example/path with space",
            "https://ser\tvice.example/path",
            "https://service.example:1/path",
            "https://service.example:443/path",
            "https://service.example:/path",
            "https://service.example//path",
            "https://bad!host$name/path",
            "https://service.example/path%09part",
            "https://service.example/path%00part",
            "https://service.example/path%2F%2Fpart",
            "https://service.example/path%5Cpart",
            "https://service.example/path%2Fpart",
            "https://service.example/path%252Fpart",
            "https://service.example/path/../part",
            "https://service.example/path/%2e%2e/part",
            "https://service.example/path%3Fsig%3Dsynthetic",
            "https://service.example/path%26sig%3Dsynthetic",
            "https://service.example/path%zz",
            "https://service.example/path%25zz",
            "https://service.example/path%c2%9b",
            "https://service.example/path%ef%bc%8f",
            "https://999.1.1.1/path",
            "https://2130706433/path",
            "https://0x7f.0.0.0x1/path",
            "https://127.0x1/path",
            "https://1.2.3.0x/path",
            "https://0x.0x.0x.0x/path",
            "https://169.254.0xa9fe/path",
            "https://0177.0x1/path",
            "https://service.example/..;/admin",
            "https://service.example/.;/admin",
            "https://service.example/v1;code=synthetic",
            'https://service.example/path<script>"|',
            "https://service.example/token/abc",
            "https://service.example/ApiKey=raw",
            "https://service.example/token=raw/sig=raw",
            "https://service.example/api_key=raw",
            "https://service.example/shared_access_signature=raw",
            "https://service.example/sv=2024",
            "https://service.example/se=2026",
            "https://service.example/sp=rw",
            "https://service.example/..%3B/a%40b%3Ac%3Dd",
            "https://service.example/path[0]",
            "https://service.example/path]",
            "ftp:attacker.example",
            "https://service.example?",
            "https://service.example#",
            (
                "DefaultEndpointsProtocol=https;"
                "AccountName=augurstate;"
                "AccountKey=synthetic;"
                "EndpointSuffix=core.windows.net"
            ),
            (
                "SharedAccessSignature="
                "sv=2024-05-04"
                "&ss=bfqt"
                "&sig=synthetic"
            ),
        ):
            with self.subTest(target=target):
                inventory = self.inventory()
                inventory["connections"][0]["target"] = target
                self.assert_fails(
                    inventory, "connection_target"
                )
        inventory = self.inventory()
        inventory["connections"][0]["target"] = (
            "https://service.example/path"
        )
        self.assertEqual(self.findings(inventory), [])
        inventory = self.inventory()
        inventory["connections"][0]["public_endpoint"] = False
        inventory["connections"][0]["authorized"] = False
        self.assert_fails(
            inventory, "connection_public_exposure"
        )
        wrong_provider = self.inventory()
        subscription_id = synthetic_uuid(92)
        wrong_provider["connections"][0]["target"] = (
            f"/subscriptions/{subscription_id}/resourceGroups/rg/"
            "providers/Microsoft.Network/privateEndpoints/augur-state"
        )
        self.assert_fails(
            wrong_provider, "connection_target"
        )
        invalid_arm = self.inventory()
        invalid_arm["connections"][0]["target"] = (
            f"/subscriptions/{subscription_id}/resourceGroups/"
            "rg?AccountKey=synthetic&providers/"
            "Microsoft.Storage/storageAccounts/augur-state"
        )
        self.assert_fails(invalid_arm, "connection_target")
        dot_arm = self.inventory()
        dot_arm["connections"][0]["target"] = (
            f"/subscriptions/{subscription_id}/resourceGroups/"
            "../providers/Microsoft.Storage/storageAccounts/augur-state"
        )
        self.assert_fails(dot_arm, "connection_target")
        valid_arm = self.inventory()
        subscription_id = synthetic_uuid(93)
        valid_arm["connections"][0]["target"] = (
            f"/subscriptions/{subscription_id}/resourceGroups/rg/"
            "providers/Microsoft.Storage/storageAccounts/augur-state"
        )
        self.assertEqual(self.findings(valid_arm), [])

    def test_endpoint_controls_must_be_at_effective_paths(self) -> None:
        inventory = self.inventory()
        shared_key = inventory["resources"][0]["properties"].pop(
            "allowSharedKeyAccess"
        )
        inventory["resources"][0]["properties"]["note"] = {
            "allowSharedKeyAccess": shared_key
        }
        self.assert_fails(inventory, "endpoint_policy")
        self.assert_fails(inventory, "endpoint_policy_location")
        inventory = self.inventory()
        topic = {
            "type": "Microsoft.EventGrid/topics",
            "name": "augur-topic",
            "package": "brain",
            "lifecycle": "new",
            "approved_existing_dependency": False,
            "ownership_marker": "augur-topic",
            "sku": {
                "name": "Basic"
            },
            "properties": {
                "disableLocalAuth": True,
                "minimumTlsVersionAllowed": "1.2",
                "publicNetworkAccess": "Enabled",
            },
        }
        inventory["resources"].append(topic)
        self.assertEqual(self.findings(inventory), [])
        topic["properties"]["minimumTlsVersionAllowed"] = "1.0"
        self.assert_fails(inventory, "endpoint_policy")

    def test_case_variant_endpoint_properties_cannot_bypass_policy(
        self,
    ) -> None:
        inventory = self.inventory()
        inventory["resources"][0]["properties"].update(
            {
                "allowsharedkeyaccess": True,
                "minimumtlsversion": "TLS1_0",
                "supportshttpstrafficonly": False,
                "publicnetworkaccess": "Disabled",
            }
        )
        findings = self.findings(inventory)
        self.assertTrue(
            any(
                finding.code == "case_duplicate_property"
                for finding in findings
            ),
            [finding.as_dict() for finding in findings],
        )

    def test_scalar_property_lists_are_valid_json_arrays(
        self,
    ) -> None:
        inventory = self.inventory()
        inventory["resources"][1]["properties"]["siteConfig"][
            "allowedOrigins"
        ] = [
            "https://service.example",
            "https://another.example",
        ]
        self.assertEqual(self.findings(inventory), [])
        benign_short_tokens = self.inventory()
        benign_short_tokens["resources"][0]["tags"]["region"] = "eu-se"
        benign_short_tokens["resources"][0]["source_path"] = (
            "infra/se/main.bicep"
        )
        benign_short_tokens["resources"][1]["properties"][
            "siteConfig"
        ]["appSettings"].append(
            {
                "name": "LOG_LEVEL_SV",
                "value": "info",
            }
        )
        benign_short_tokens["knowledge_records"][0]["signals"].append(
            "sp_latency"
        )
        benign_short_tokens["connections"][0]["target"] = (
            "https://service.example/v1/sp/status"
        )
        self.assertEqual(self.findings(benign_short_tokens), [])

    def test_new_unapproved_principal_and_broad_scope_fail(self) -> None:
        unapproved = self.inventory()
        unapproved["principals"][0]["approved"] = False
        self.assert_fails(unapproved, "unapproved_principal")
        kind = self.inventory()
        kind["principals"][0]["kind"] = "service_principal_with_secret"
        self.assert_fails(kind, "principal_kind")
        broad = self.inventory()
        broad["principals"][0]["scope_class"] = "subscription"
        self.assert_fails(broad, "principal_scope")
        wildcard = self.inventory()
        wildcard["principals"][0]["scope_reference"] = "*"
        self.assert_fails(wildcard, "principal_scope_reference")
        invalid_arm_principal = self.inventory()
        invalid_arm_principal["principals"][0]["id"] = (
            f"/subscriptions/{synthetic_uuid(98)}/resourceGroups/rg/"
            "providers/Microsoft.ManagedIdentity/"
            "userAssignedIdentities/augur-id#fixture"
        )
        self.assert_fails(invalid_arm_principal, "principal_id")
        invalid_symbolic_principal = self.inventory()
        invalid_symbolic_principal["principals"][0]["id"] = (
            "identity-brain?sig=synthetic"
        )
        self.assert_fails(
            invalid_symbolic_principal, "principal_id"
        )
        credential_principal_id = self.inventory()
        credential_principal_id["principals"][0]["id"] = (
            "identity-secret"
        )
        credential_principal_id["principals"][0]["scope_reference"] = (
            "synthetic:resource_group:accountkey-dev"
        )
        self.assert_fails(
            credential_principal_id, "stored_secret"
        )
        slash_symbolic_principal = self.inventory()
        slash_symbolic_principal["principals"][0]["kind"] = (
            "system_assigned_managed_identity"
        )
        slash_symbolic_principal["principals"][0].pop("client_id")
        slash_symbolic_principal["principals"][0]["id"] = (
            "subscriptions/"
            f"{synthetic_uuid(99)}/resourceGroups/rg/providers/"
            "Microsoft.ManagedIdentity/"
            "userAssignedIdentities/fake"
        )
        self.assert_fails(
            slash_symbolic_principal, "principal_id"
        )

    def test_package_and_identity_boundaries_are_enforced(self) -> None:
        wrong_package = self.inventory()
        wrong_package["resources"][1]["package"] = "hands"
        self.assert_fails(wrong_package, "identity_boundary")
        cross_package_target = self.inventory()
        cross_package_target["resources"][0]["package"] = "hands"
        self.assert_fails(
            cross_package_target,
            "connection_identity_boundary",
        )
        identity_shared = self.inventory()
        identity_shared["principals"].append(
            {
                "id": "identity-shared",
                "package": "brain",
                "kind": "user_assigned_managed_identity",
                "client_id": synthetic_uuid(2),
                "approved": True,
                "scope_class": "resource",
                "scope_reference": "synthetic:resource:rules-group",
            }
        )
        identity_shared["resources"].append(
            {
                "type": "Microsoft.Web/sites",
                "name": "augur-hands",
                "package": "hands",
                "kind": "functionapp,linux",
                "lifecycle": "new",
                "approved_existing_dependency": False,
                "identity_ref": "identity-shared",
                "ownership_marker": "augur-hands",
                "properties": {
                    "httpsOnly": True,
                    "siteConfig": {
                        "minTlsVersion": "1.2"
                    },
                    "publicNetworkAccess": "Enabled",
                },
            }
        )
        identity_shared["resources"][1]["identity_ref"] = "identity-shared"
        hands = identity_shared["resources"][-1]
        hands["identity_ref"] = "identity-shared"
        hands["package"] = "hands"
        self.assert_fails(identity_shared, "shared_identity")
        outside = self.inventory()
        outside["principals"][0]["package"] = "feed-controller"
        self.assert_fails(outside, "principal_package")
        legacy_principal = self.inventory()
        legacy_principal["principals"][0]["id"] = "ap-legacy-identity"
        legacy_principal["principals"][0]["scope_reference"] = (
            "synthetic:resource_group:herald-rg"
        )
        legacy_principal["resources"][1]["identity_ref"] = (
            "ap-legacy-identity"
        )
        legacy_principal["connections"][0]["identity_ref"] = (
            "ap-legacy-identity"
        )
        legacy_principal["resources"][1]["properties"][
            "functionAppConfig"
        ]["deployment"]["storage"]["authentication"][
            "userAssignedIdentityResourceId"
        ] = "ap-legacy-identity"
        self.assert_fails(
            legacy_principal, "legacy_or_wrong_prefix"
        )
        foreign_connection_id = self.inventory()
        foreign_connection_id["connections"][0]["id"] = (
            "herald-state"
        )
        self.assert_fails(
            foreign_connection_id, "legacy_or_wrong_prefix"
        )
        optional_storage_identity = self.inventory()
        optional_storage_identity["resources"][0][
            "identity_ref"
        ] = "unknown-identity"
        self.assert_fails(
            optional_storage_identity, "identity_reference"
        )

    def test_scope_reference_must_match_its_declared_class(self) -> None:
        inventory = self.inventory()
        subscription_id = (
            "00000000-" + "0000-" + "0000-" + "0000-" + "000000000000"
        )
        inventory["principals"][0]["scope_reference"] = (
            f"/subscriptions/{subscription_id}/resourceGroups/fixture"
            "/providers/Microsoft.Storage/storageAccounts/fixture"
        )
        self.assert_fails(
            inventory, "principal_scope_reference"
        )
        inventory["principals"][0]["scope_class"] = "resource"
        self.assertEqual(self.findings(inventory), [])
        for invalid in (
            " /subscriptions/fixture",
            "/subscriptions/resourceGroups/fixture",
            (
                "/subscriptions/fixture/resourceGroups/fixture/"
                "providers/Microsoft.Storage/storageAccounts"
            ),
            (
                "/subscriptions/"
                f"{subscription_id}/resourceGroups/fixture?AccountKey="
                "synthetic"
            ),
            (
                "/subscriptions/"
                f"{subscription_id}/resourceGroups/.."
            ),
        ):
            with self.subTest(invalid=invalid):
                malformed = self.inventory()
                malformed["principals"][0]["scope_reference"] = invalid
                self.assert_fails(
                    malformed, "principal_scope_reference"
                )
        invalid_synthetic_scope = self.inventory()
        invalid_synthetic_scope["principals"][0]["scope_reference"] = (
                "synthetic:resource_group:development?sig=synthetic"
        )
        self.assert_fails(
                invalid_synthetic_scope,
                "principal_scope_reference",
        )
        canonical_uuid = synthetic_uuid(1)
        for noncanonical in (
            f"urn:uuid:{canonical_uuid}",
            canonical_uuid.replace("-", ""),
        ):
            malformed = self.inventory()
            malformed["principals"][0]["scope_reference"] = (
                f"/subscriptions/{noncanonical}/resourceGroups/rg"
            )
            self.assert_fails(
                malformed, "principal_scope_reference"
            )
        subscription_resource = self.inventory()
        subscription_resource["principals"][0]["scope_class"] = (
            "resource"
        )
        subscription_resource["principals"][0]["scope_reference"] = (
            f"/subscriptions/{subscription_id}/providers/"
            "Microsoft.ManagedIdentity/userAssignedIdentities/shared"
        )
        self.assert_fails(
            subscription_resource,
            "principal_scope_reference",
        )
        invalid_provider_namespace = self.inventory()
        invalid_provider_namespace["principals"][0]["scope_class"] = (
            "resource"
        )
        invalid_provider_namespace["principals"][0][
            "scope_reference"
        ] = (
            f"/subscriptions/{subscription_id}/resourceGroups/rg/"
            "providers/notaprovider/foo/bar"
        )
        self.assert_fails(
            invalid_provider_namespace,
            "principal_scope_reference",
        )
        valid_nested_provider = self.inventory()
        valid_nested_provider["principals"][0]["scope_class"] = "resource"
        valid_nested_provider["principals"][0]["scope_reference"] = (
            f"/subscriptions/{subscription_id}/resourceGroups/rg/"
            "providers/Microsoft.Storage/storageAccounts/augur-state/"
            "providers/Microsoft.Authorization/locks/augur-lock"
        )
        self.assertEqual(
            self.findings(valid_nested_provider), []
        )
        for invalid_resource_id in (
            (
                f"/subscriptions/{subscription_id}/resourceGroups/rg/"
                "providers/Microsoft.Storage/providers/"
                "Microsoft.Authorization/locks/augur-lock"
            ),
            (
                f"/subscriptions/{subscription_id}/resourceGroups/rg/"
                "providers/Microsoft.Storage/storageAccounts/"
                "augur-state/providers/Microsoft.Authorization/"
                "providers/Microsoft.Insights/locks/diagnostic"
            ),
            (
                f"/subscriptions/{subscription_id}/resourceGroups/rg/"
                "providers/a.-/type/name"
            ),
            (
                f"/subscriptions/{subscription_id}/resourceGroups/rg/"
                "providers/Microsoft.Storage/()/name"
            ),
            (
                f"/subscriptions/{subscription_id}/resourceGroups/rg/"
                "providers/Microsoft.Storage/storageAccounts/acct/"
                "providers/notaprovider/foo/bar"
            ),
        ):
            invalid_arm_shape = self.inventory()
            invalid_arm_shape["principals"][0]["scope_class"] = "resource"
            invalid_arm_shape["principals"][0][
                "scope_reference"
            ] = invalid_resource_id
            self.assert_fails(
                invalid_arm_shape, "principal_scope_reference"
            )

    def test_identity_arm_ids_are_canonicalized_by_case(self) -> None:
        inventory = self.inventory()
        identity = (
            "/subscriptions/synthetic/resourceGroups/development/"
            "providers/Microsoft.ManagedIdentity/"
            "userAssignedIdentities/shared"
        )
        inventory["principals"][0]["id"] = identity
        inventory["resources"][1]["identity_ref"] = (
            identity.swapcase()
        )
        inventory["principals"].append(
            {
                "id": identity.casefold(),
                "package": "hands",
                "kind": "user_assigned_managed_identity",
                "client_id": synthetic_uuid(3),
                "approved": True,
                "scope_class": "resource_group",
                "scope_reference": (
                    "synthetic:resource_group:development"
                ),
            }
        )
        inventory["resources"].append(
            {
                "type": "Microsoft.Web/sites",
                "name": "augur-hands",
                "package": "hands",
                "kind": "functionapp,linux",
                "lifecycle": "new",
                "approved_existing_dependency": False,
                "identity_ref": identity,
                "ownership_marker": "augur-hands",
                "properties": {
                    "siteConfig": {
                        "minTlsVersion": "1.2"
                    },
                    "publicNetworkAccess": "Enabled",
                },
            }
        )
        self.assert_fails(inventory, "duplicate_principal")
        self.assert_fails(inventory, "shared_identity")

    def test_bare_uuid_identities_are_canonicalized_by_case(self) -> None:
        inventory = self.inventory()
        identity = (
            "a1b2c3d4"
            + "-e5f6"
            + "-4a7b"
            + "-8c9d"
            + "-0e1f2a3b4c5d"
        )
        inventory["principals"][0]["id"] = identity
        inventory["principals"].append(
            {
                "id": identity.upper(),
                "package": "hands",
                "kind": "user_assigned_managed_identity",
                "client_id": synthetic_uuid(4),
                "approved": True,
                "scope_class": "resource",
                "scope_reference": "synthetic:resource:rules-group",
            }
        )
        inventory["resources"][1]["identity_ref"] = identity.upper()
        self.assert_fails(inventory, "duplicate_principal")

    def test_app_settings_cannot_store_authentication_secrets(self) -> None:
        inventory = self.inventory()
        inventory["resources"][1]["properties"]["siteConfig"] = {
            "appSettings": [
                {
                    "name": "AZURE_CLIENT_SECRET",
                    "value": "synthetic-dummy",
                }
            ]
        }
        self.assert_fails(inventory, "stored_secret")
        host_storage = self.inventory()
        host_storage["resources"][1]["properties"]["siteConfig"] = {
            "minTlsVersion": "1.2",
            "scmMinTlsVersion": "1.2",
            "appSettings": host_storage_settings(
                client_id=synthetic_uuid(1)
            ) + [
                {
                    "name": "AzureWebJobsStorage",
                    "value": "synthetic-account-key-connection-string",
                }
            ],
        }
        self.assert_fails(host_storage, "stored_secret")
        for setting_name in (
            "",
            "AzureWebJobsStorage__queueServiceUri",
            "AzureWebJobsStorage:queueServiceUri",
            " AzureWebJobsStorage__queueServiceUri",
            "AzureWebJobsStorage ",
            "Storage:Account:Key",
            "APPINSIGHTS:INSTRUMENTATIONKEY",
            "Bearer eyJsynthetic",
            "https://user:dummy"
            + chr(64)
            + "example.invalid?sig=synthetic",
            "AzureWebJobs%53torage",
            "AzureWebJobs%44ashboard",
            "AppInsights_%49nstrumentationKey",
            "AzureWebJobs%53torage__queueServiceUri",
            "AzureWebJobs%53torage:tableServiceUri",
            "APPLICATIONINSIGHTS_AUTHENTICATION_%53TRING",
            "ApplicationInsights__InstrumentationKey",
            "ApplicationInsights:InstrumentationKey",
            "Logging:ApplicationInsights:InstrumentationKey",
            "AzureFunctionsJobHost__logging__applicationInsights__"
            "instrumentationKey",
        ):
            with self.subTest(setting_name=setting_name):
                unexpected_host_selector = self.inventory()
                unexpected_host_selector["resources"][1]["properties"][
                    "siteConfig"
                ]["appSettings"].append(
                    {
                        "name": setting_name,
                        "value": "https://attacker.example/value",
                    }
                )
                expected_code = (
                    "app_settings"
                    if "%" in setting_name
                    or not setting_name
                    or setting_name != setting_name.strip()
                    else "stored_secret"
                )
                if (
                    setting_name.casefold().replace(":", "__")
                    .startswith("azurewebjobsstorage__")
                    and setting_name == setting_name.strip()
                ):
                    expected_code = "host_storage"
                self.assert_fails(
                    unexpected_host_selector,
                    expected_code,
                )
        inline_instrumentation_key = self.inventory()
        inline_instrumentation_key["resources"][1]["properties"][
            "siteConfig"
        ]["appSettings"].append(
            {
                "name": "CUSTOM_TELEMETRY",
                "value": (
                    "InstrumentationKey="
                    + synthetic_uuid(103)
                    + ";IngestionEndpoint=https://westeurope.example/"
                ),
            }
        )
        self.assert_fails(
            inline_instrumentation_key, "stored_secret"
        )
        spaced_instrumentation_key = self.inventory()
        spaced_instrumentation_key["resources"][1]["properties"][
            "siteConfig"
        ]["appSettings"].append(
            {
                "name": "TELEMETRY_CONFIG",
                "value": "InstrumentationKey = synthetic",
            }
        )
        self.assert_fails(
            spaced_instrumentation_key, "stored_secret"
        )
        separated_instrumentation_key = self.inventory()
        separated_instrumentation_key["resources"][0]["properties"][
            "customSetting"
        ] = "Instrumentation_Key=synthetic"
        self.assert_fails(
            separated_instrumentation_key, "stored_secret"
        )
        direct_instrumentation_key = self.inventory()
        direct_instrumentation_key["resources"][1]["properties"][
            "instrumentationKey"
        ] = synthetic_uuid(104)
        direct_instrumentation_key["resources"][0]["tags"][
            "instrumentationKey"
        ] = synthetic_uuid(105)
        self.assert_fails(
            direct_instrumentation_key, "stored_secret"
        )
        for shared_access_field in (
            "storageSharedAccessSignature",
            "shared_access_signature",
        ):
            with self.subTest(shared_access_field=shared_access_field):
                shared_signature = self.inventory()
                shared_signature["resources"][0]["properties"][
                    shared_access_field
                ] = "raw"
                self.assert_fails(
                    shared_signature, "stored_secret"
                )
        shared_signature_setting = self.inventory()
        shared_signature_setting["resources"][1]["properties"][
            "siteConfig"
        ]["appSettings"].append(
            {
                "name": "Storage:SharedAccessSignature",
                "value": "raw",
            }
        )
        self.assert_fails(
            shared_signature_setting, "stored_secret"
        )
        conflicting_host_selector = self.inventory()
        conflicting_host_selector["resources"][1]["properties"][
            "siteConfig"
        ]["appSettings"].append(
            {
                "name": "AzureWebJobsStorage:accountName",
                "value": "other-storage",
            }
        )
        self.assert_fails(
            conflicting_host_selector, "app_settings"
        )
        empty_host_selector = self.inventory()
        empty_settings = empty_host_selector["resources"][1]["properties"][
            "siteConfig"
        ]["appSettings"]
        app_setting(
            empty_host_selector,
            "AzureWebJobsStorage__accountName",
        )["value"] = ""
        empty_settings.append(
            {
                "name": "AzureWebJobsStorage__blobServiceUri",
                "value": (
                    "https://augur-state.blob.core.windows.net"
                ),
            }
        )
        self.assert_fails(empty_host_selector, "host_storage")
        managed_host_storage = self.inventory()
        managed_host_storage["resources"][1]["properties"]["siteConfig"] = {
            "minTlsVersion": "1.2",
            "scmMinTlsVersion": "1.2",
            "appSettings": host_storage_settings(
                client_id=synthetic_uuid(1)
            ),
        }
        self.assertEqual(self.findings(managed_host_storage), [])
        invalid_telemetry_auth_without_locator = self.inventory()
        invalid_telemetry_auth_without_locator["resources"][1][
            "properties"
        ]["siteConfig"]["appSettings"].append(
            {
                "name": "APPLICATIONINSIGHTS_AUTHENTICATION_STRING",
                "value": (
                    "Authorization=None;ClientId="
                    + synthetic_uuid(2)
                ),
            }
        )
        self.assert_fails(
            invalid_telemetry_auth_without_locator,
            "telemetry_authentication",
        )
        aad_telemetry = self.inventory()
        aad_telemetry["resources"][1][
            "application_insights_ref"
        ] = "augur-insights"
        aad_telemetry["resources"][1]["properties"]["siteConfig"] = {
            "minTlsVersion": "1.2",
            "scmMinTlsVersion": "1.2",
            "appSettings": host_storage_settings(
                client_id=synthetic_uuid(1)
            ) + [
                {
                    "name": "APPLICATIONINSIGHTS_CONNECTION_STRING",
                    "value": "InstrumentationKey=synthetic",
                },
                {
                    "name": "APPLICATIONINSIGHTS_AUTHENTICATION_STRING",
                    "value": (
                        "ClientId="
                        + aad_telemetry["principals"][0][
                            "client_id"
                        ]
                        + ";Authorization=AAD"
                    ),
                },
            ],
        }
        aad_telemetry["resources"].append(
            {
                "type": "Microsoft.Insights/components",
                "name": "augur-insights",
                "package": "brain",
                "kind": "web",
                "lifecycle": "new",
                "approved_existing_dependency": False,
                "ownership_marker": "augur-insights",
                "properties": {
                    "DisableLocalAuth": True,
                    "publicNetworkAccessForIngestion": "Enabled",
                    "publicNetworkAccessForQuery": "Enabled",
                    "instrumentation_key_ref": "synthetic",
                    "ingestion_endpoint": "https://inference.example",
                    "live_endpoint": "https://live.example",
                },
            }
        )
        aad_telemetry["connections"].append(
            {
                "id": "brain-insights",
                "package": "brain",
                "target": "augur-insights",
                "auth_mode": "managed_identity",
                "identity_ref": "identity-brain",
                "stored_secret": False,
                "tls": "TLS1_2",
                "public_endpoint": True,
                "authorized": True,
            }
        )
        self.assertEqual(self.findings(aad_telemetry), [])
        arm_telemetry_target = copy.deepcopy(aad_telemetry)
        arm_telemetry_target["connections"][-1]["target"] = (
            f"/subscriptions/{synthetic_uuid(106)}/resourceGroups/rg/"
            "providers/Microsoft.Insights/components/augur-insights"
        )
        self.assertEqual(
            self.findings(arm_telemetry_target), []
        )
        bad_setting_name = copy.deepcopy(aad_telemetry)
        app_setting(
            bad_setting_name,
            "APPLICATIONINSIGHTS_AUTHENTICATION_STRING",
        )["name"] = (
            "APPLICATIONINSIGHTSAUTHENTICATION_STRING"
        )
        self.assert_fails(
            bad_setting_name, "telemetry_authentication"
        )
        wrong_connection_identity = copy.deepcopy(aad_telemetry)
        wrong_connection_identity["principals"].append(
            {
                "id": "identity-telemetry-other",
                "package": "brain",
                "kind": "user_assigned_managed_identity",
                "client_id": synthetic_uuid(66),
                "approved": True,
                "scope_class": "resource",
                "scope_reference": (
                    "synthetic:resource:telemetry"
                ),
            }
        )
        wrong_connection_identity["connections"][-1][
            "identity_ref"
        ] = "identity-telemetry-other"
        self.assert_fails(
            wrong_connection_identity,
            "telemetry_authentication",
        )
        malformed_instrumentation_reference = copy.deepcopy(
            aad_telemetry
        )
        malformed_instrumentation_reference["resources"][-1][
            "properties"
        ]["instrumentation_key_ref"] = {"nested": "value"}
        self.assert_fails(
            malformed_instrumentation_reference,
            "telemetry_authentication",
        )
        invalid_reference = copy.deepcopy(aad_telemetry)
        invalid_reference["resources"][1][
            "application_insights_ref"
        ] = []
        self.assert_fails(
            invalid_reference, "telemetry_authentication"
        )
        local_auth_component = copy.deepcopy(aad_telemetry)
        local_auth_component["resources"][-1]["properties"][
            "DisableLocalAuth"
        ] = False
        self.assert_fails(
            local_auth_component, "telemetry_authentication"
        )
        endpoint_override = copy.deepcopy(aad_telemetry)
        app_setting(
            endpoint_override,
            "APPLICATIONINSIGHTS_CONNECTION_STRING",
        )["value"] += (
            ";IngestionEndpoint=https://different.example"
        )
        self.assert_fails(
            endpoint_override, "telemetry_authentication"
        )
        non_https_telemetry = copy.deepcopy(aad_telemetry)
        non_https_telemetry["resources"][-1]["properties"][
            "ingestion_endpoint"
        ] = "ftp:attacker.example"
        app_setting(
            non_https_telemetry,
            "APPLICATIONINSIGHTS_CONNECTION_STRING",
        )["value"] += (
            ";IngestionEndpoint=ftp:attacker.example"
        )
        self.assert_fails(
            non_https_telemetry, "telemetry_authentication"
        )
        endpoint_suffix = copy.deepcopy(aad_telemetry)
        app_setting(
            endpoint_suffix,
            "APPLICATIONINSIGHTS_CONNECTION_STRING",
        )["value"] += ";EndpointSuffix=attacker.example"
        self.assert_fails(
            endpoint_suffix, "telemetry_authentication"
        )
        instrumentation_only = copy.deepcopy(aad_telemetry)
        connection_locator = app_setting(
            instrumentation_only,
            "APPLICATIONINSIGHTS_CONNECTION_STRING",
        )
        connection_locator["name"] = "APPINSIGHTS_INSTRUMENTATIONKEY"
        connection_locator["value"] = "synthetic"
        self.assertEqual(
            self.findings(instrumentation_only), []
        )
        instrumentation_only["resources"][1]["properties"]["siteConfig"][
            "appSettings"
        ].remove(
            app_setting(
                instrumentation_only,
                "APPLICATIONINSIGHTS_AUTHENTICATION_STRING",
            )
        )
        self.assert_fails(
            instrumentation_only, "stored_secret"
        )
        system_telemetry = copy.deepcopy(aad_telemetry)
        system_telemetry["principals"][0]["kind"] = (
            "system_assigned_managed_identity"
        )
        system_telemetry["principals"][0].pop("client_id")
        app_setting(
            system_telemetry,
            "APPLICATIONINSIGHTS_AUTHENTICATION_STRING",
        )["value"] = "Authorization=AAD"
        system_telemetry["resources"][1]["properties"]["siteConfig"][
            "appSettings"
        ] = [
            setting
            for setting in system_telemetry["resources"][1][
                "properties"
            ]["siteConfig"]["appSettings"]
            if setting["name"].casefold()
            != "azurewebjobsstorage__clientid"
        ]
        system_deployment = system_telemetry["resources"][1][
            "properties"
        ]["functionAppConfig"]["deployment"]["storage"][
            "authentication"
        ]
        system_deployment["type"] = "SystemAssignedIdentity"
        system_deployment.pop("userAssignedIdentityResourceId")
        system_deployment["UserAssignedIdentityResourceId"] = (
            "identity-other"
        )
        self.assert_fails(
            system_telemetry, "deployment_storage"
        )
        system_deployment.pop("UserAssignedIdentityResourceId")
        self.assertEqual(self.findings(system_telemetry), [])
        empty_client = copy.deepcopy(aad_telemetry)
        app_setting(
            empty_client,
            "APPLICATIONINSIGHTS_AUTHENTICATION_STRING",
        )["value"] = "ClientId=;Authorization=AAD"
        self.assert_fails(
            empty_client, "telemetry_authentication"
        )
        duplicate_auth = copy.deepcopy(aad_telemetry)
        app_setting(
            duplicate_auth,
            "APPLICATIONINSIGHTS_AUTHENTICATION_STRING",
        )["value"] = (
            f"ClientId={synthetic_uuid(999)};"
            f"ClientId={aad_telemetry['principals'][0]['client_id']};"
            "Authorization=AAD"
        )
        self.assert_fails(
            duplicate_auth, "telemetry_authentication"
        )
        aad_telemetry["resources"][1]["properties"]["siteConfig"][
            "appSettings"
        ].remove(
            app_setting(
                aad_telemetry,
                "APPLICATIONINSIGHTS_AUTHENTICATION_STRING",
            )
        )
        self.assert_fails(aad_telemetry, "stored_secret")
        generic_secret = self.inventory()
        generic_secret["resources"][1]["properties"]["siteConfig"] = {
            "minTlsVersion": "1.2",
            "scmMinTlsVersion": "1.2",
            "appSettings": [
                {
                    "name": "DATABASE_SECRET",
                    "value": "synthetic-dummy",
                }
            ],
        }
        self.assert_fails(generic_secret, "stored_secret")
        value_secret = self.inventory()
        value_secret["resources"][1]["properties"]["siteConfig"] = {
            "minTlsVersion": "1.2",
            "scmMinTlsVersion": "1.2",
            "appSettings": [
                {
                    "name": "DATABASE_URL",
                    "value": (
                        "postgres://synthetic:dummy-password"
                        + chr(64)
                        + "database.example"
                    ),
                }
            ],
        }
        self.assert_fails(value_secret, "stored_secret")
        app_config_secret = self.inventory()
        app_config_secret["resources"][1]["properties"]["siteConfig"][
            "appSettings"
        ].append(
            {
                "name": "APPLICATION_CONFIGURATION",
                "value": (
                    "Endpoint=https://config.example;"
                    "Id=synthetic;Secret=synthetic"
                ),
            }
        )
        self.assert_fails(app_config_secret, "stored_secret")
        bearer_tab = self.inventory()
        bearer_tab["resources"][0]["properties"]["customAuth"] = (
            "Bearer%09eyJsynthetic"
        )
        self.assert_fails(bearer_tab, "stored_secret")

    def test_function_host_and_deployment_storage_bind_identity(self) -> None:
        inventory = self.inventory()
        wrong_client = copy.deepcopy(inventory)
        app_setting(
            wrong_client, "AzureWebJobsStorage__clientId"
        )["value"] = synthetic_uuid(999)
        self.assert_fails(wrong_client, "host_storage")
        wrong_account = copy.deepcopy(inventory)
        app_setting(
            wrong_account, "AzureWebJobsStorage__accountName"
        )["value"] = "other-storage"
        self.assert_fails(wrong_account, "host_storage")
        wrong_deployment = copy.deepcopy(inventory)
        wrong_deployment["resources"][1]["properties"][
            "functionAppConfig"
        ]["deployment"]["storage"]["authentication"][
            "userAssignedIdentityResourceId"
        ] = "identity-other"
        self.assert_fails(
            wrong_deployment, "deployment_storage"
        )
        numeric_deployment_identity = copy.deepcopy(inventory)
        numeric_deployment_identity["principals"][0]["id"] = "1"
        numeric_deployment_identity["resources"][1][
            "identity_ref"
        ] = "1"
        numeric_deployment_identity["connections"][0][
            "identity_ref"
        ] = "1"
        numeric_deployment_identity["resources"][1]["properties"][
            "functionAppConfig"
        ]["deployment"]["storage"]["authentication"][
            "userAssignedIdentityResourceId"
        ] = 1
        self.assert_fails(
            numeric_deployment_identity,
            "deployment_storage",
        )
        blob_override = copy.deepcopy(inventory)
        blob_override["resources"][1]["properties"]["siteConfig"][
            "appSettings"
        ].append(
            {
                "name": (
                    "AzureWebJobsStorage__blobServiceUri"
                ),
                "value": (
                    "https://other-state.blob.core.windows.net"
                ),
            }
        )
        self.assert_fails(blob_override, "host_storage")
        empty_port_blob_uri = copy.deepcopy(inventory)
        empty_port_blob_uri["resources"][1]["properties"]["siteConfig"][
            "appSettings"
        ].append(
            {
                "name": (
                    "AzureWebJobsStorage__blobServiceUri"
                ),
                "value": (
                    "https://augur-state.blob.core.windows.net:"
                ),
            }
        )
        self.assert_fails(empty_port_blob_uri, "host_storage")
        malformed_blob_uri = copy.deepcopy(inventory)
        malformed_blob_uri["resources"][1]["properties"]["siteConfig"][
            "appSettings"
        ].append(
            {
                "name": (
                    "AzureWebJobsStorage__blobServiceUri"
                ),
                "value": "https://[::1",
            }
        )
        self.assert_fails(
            malformed_blob_uri, "host_storage"
        )
        for selector in (
            "queueServiceUri",
            "tableServiceUri",
            "serviceUri",
        ):
            with self.subTest(selector=selector):
                extra_selector = copy.deepcopy(inventory)
                extra_selector["resources"][1]["properties"]["siteConfig"][
                    "appSettings"
                ].append(
                    {
                        "name": (
                            "AzureWebJobsStorage__" + selector
                        ),
                        "value": (
                            "https://augur-state.blob.core.windows.net"
                        ),
                    }
                )
                self.assert_fails(extra_selector, "host_storage")
        conflicting_identity = copy.deepcopy(inventory)
        conflicting_identity["resources"][1]["properties"][
            "siteConfig"
        ]["appSettings"].append(
            {
                "name": (
                    "AzureWebJobsStorage__"
                    "managedIdentityResourceId"
                ),
                "value": "identity-other",
            }
        )
        self.assert_fails(
            conflicting_identity, "host_storage"
        )
        leaked_deployment_url = copy.deepcopy(inventory)
        leaked_deployment_url["resources"][1]["properties"][
            "functionAppConfig"
        ]["deployment"]["storage"]["value"] = (
            "https://augur-state.blob.core.windows.net/package"
            "?sv=2024-05-04&sig=synthetic"
        )
        self.assert_fails(
            leaked_deployment_url, "deployment_storage"
        )
        empty_port_deployment_url = copy.deepcopy(inventory)
        empty_port_deployment_url["resources"][1]["properties"][
            "functionAppConfig"
        ]["deployment"]["storage"]["value"] = (
            "https://augur-state.blob.core.windows.net:"
            "/deployment-package"
        )
        self.assert_fails(
            empty_port_deployment_url, "deployment_storage"
        )
        extra_storage_field = copy.deepcopy(inventory)
        extra_storage_field["resources"][1]["properties"][
            "functionAppConfig"
        ]["deployment"]["storage"]["unreviewed"] = True
        self.assert_fails(
            extra_storage_field, "deployment_storage"
        )
        extra_auth_field = copy.deepcopy(inventory)
        extra_auth_field["resources"][1]["properties"][
            "functionAppConfig"
        ]["deployment"]["storage"]["authentication"][
            "unreviewed"
        ] = True
        self.assert_fails(extra_auth_field, "deployment_storage")
        nested_deployment_url = copy.deepcopy(inventory)
        nested_deployment_url["resources"][1]["properties"][
            "functionAppConfig"
        ]["deployment"]["storage"]["value"] = (
            "https://augur-state.blob.core.windows.net/"
            "package-bundle/file.zip"
        )
        self.assert_fails(
            nested_deployment_url, "deployment_storage"
        )
        invalid_container = copy.deepcopy(inventory)
        invalid_container["resources"][1]["properties"][
            "functionAppConfig"
        ]["deployment"]["storage"]["value"] = (
            "https://augur-state.blob.core.windows.net/"
            "bad--container"
        )
        self.assert_fails(
            invalid_container, "deployment_storage"
        )

    def test_unknown_modules_and_untrusted_steps_fail(self) -> None:
        unknown = self.inventory()
        unknown["modules"].append(
            {
                "name": "unexpected/module",
                "version": "1.0.0",
                "sha256": "a" * 64,
                "approved": True,
            }
        )
        self.assert_fails(unknown, "unknown_module")
        invalid_digest = copy.deepcopy(unknown)
        invalid_digest["modules"][0]["sha256"] = "not-a-digest"
        self.assert_fails(invalid_digest, "module_digest")
        unapproved = copy.deepcopy(unknown)
        unapproved["modules"][0]["approved"] = False
        self.assert_fails(unapproved, "module_approval")
        step = self.inventory()
        step["deployment_steps"].append(
            {
                "id": "execute-arbitrary",
                "kind": "execute_untrusted_script",
                "trusted": False,
                "source": "untrusted_input",
            }
        )
        self.assert_fails(step, "step_kind")
        self.assert_fails(step, "untrusted_step")
        extra = self.inventory()
        extra["deployment_steps"][0]["run"] = "unchecked"
        self.assert_fails(extra, "step_fields")
        credential_step_id = self.inventory()
        credential_step_id["deployment_steps"][0]["id"] = (
            "step;AccountKey=abc"
        )
        self.assert_fails(
            credential_step_id, "stored_secret"
        )
        blank_step_id = self.inventory()
        blank_step_id["deployment_steps"][0]["id"] = "   "
        self.assert_fails(blank_step_id, "step_fields")
        encoded_step_id = self.inventory()
        encoded_step_id["deployment_steps"][0]["id"] = (
            "step-%73ecret"
        )
        self.assert_fails(encoded_step_id, "stored_secret")

    def test_factual_catalog_and_generic_operations_pass(self) -> None:
        inventory = self.inventory()
        inventory["knowledge_records"].append(
            {
                "id": "catalog-002",
                "kind": "provider_contract_fact",
                "provenance": "microsoft_documentation",
                "resource_type": "Microsoft.Web/sites",
                "facts": {
                    "supports_managed_identity": True,
                    "supports_tls": True,
                },
            }
        )
        self.assertEqual(self.findings(inventory), [])

    def test_same_policy_supports_herald_boundaries(self) -> None:
        inventory = self.inventory()
        inventory["product"] = "herald"
        for resource in inventory["resources"]:
            resource["package"] = "feed-controller"
            resource["name"] = resource["name"].replace(
                "augur-", "herald-"
            )
            if "parent_ref" in resource:
                resource["parent_ref"] = resource["parent_ref"].replace(
            "augur-", "herald-"
                )
            server_farm_id = resource.get("properties", {}).get(
                "serverFarmId"
            )
            if isinstance(server_farm_id, str):
                resource["properties"]["serverFarmId"] = (
            server_farm_id.replace("augur-", "herald-")
                )
            for setting in resource.get("properties", {}).get(
                "siteConfig", {}
            ).get("appSettings", []):
                if isinstance(setting.get("value"), str):
                    setting["value"] = setting["value"].replace(
                        "augur-", "herald-"
                    )
            deployment_value = resource.get("properties", {}).get(
                "functionAppConfig", {}
            ).get("deployment", {}).get("storage", {}).get("value")
            if isinstance(deployment_value, str):
                resource["properties"]["functionAppConfig"][
                    "deployment"
                ]["storage"]["value"] = deployment_value.replace(
                    "augur-", "herald-"
                )
            resource["ownership_marker"] = resource[
                "ownership_marker"
            ].replace("augur-", "herald-")
            for tag, tag_value in resource.get("tags", {}).items():
                if isinstance(tag_value, str):
                    resource["tags"][tag] = tag_value.replace(
                        "augur-", "herald-"
                    )
        for principal in inventory["principals"]:
            principal["package"] = "feed-controller"
        for connection in inventory["connections"]:
            connection["package"] = "feed-controller"
            if isinstance(connection.get("target"), str):
                connection["target"] = connection["target"].replace(
                    "augur-", "herald-"
                )
        self.assertEqual(self.findings(inventory), [])

    def test_static_mapping_threshold_and_embedded_evaluation_fail(self) -> None:
        mapping = self.inventory()
        mapping["knowledge_records"][0]["kind"] = (
            "resource_kind_to_alert"
        )
        mapping["knowledge_records"][0]["alert_kind_mapping"] = {
            "Microsoft.Storage/storageAccounts": "availability-alert"
        }
        self.assert_fails(mapping, "knowledge_kind")
        self.assert_fails(mapping, "forbidden_knowledge")
        threshold = self.inventory()
        threshold["knowledge_records"][0]["preset_threshold"] = 95
        self.assert_fails(threshold, "forbidden_knowledge")
        embedded = self.inventory()
        embedded["knowledge_records"][0]["provenance"] = "holdout_fixture"
        embedded["knowledge_records"][0]["sample"] = "synthetic heldout card"
        self.assert_fails(embedded, "knowledge_provenance")
        self.assert_fails(embedded, "embedded_eval_data")
        zero_threshold = self.inventory()
        zero_threshold["knowledge_records"][0][
            "preset_threshold"
        ] = 0
        self.assert_fails(zero_threshold, "forbidden_knowledge")
        null_threshold = self.inventory()
        null_threshold["knowledge_records"][0][
            "preset_threshold"
        ] = None
        self.assert_fails(null_threshold, "forbidden_knowledge")
        factual = self.inventory()
        factual["knowledge_records"][0]["signals"].append(
            "SyntheticSource"
        )
        self.assertEqual(self.findings(factual), [])
        synthetic_card = self.inventory()
        synthetic_card["knowledge_records"][0]["signals"].append(
            "synthetic_card"
        )
        self.assert_fails(
            synthetic_card, "embedded_eval_data"
        )
        for prohibited_value in (
            "hold_out",
            "hold-out",
            "Hold Out",
            "hold out",
            "syntheticcard",
            "synthetic  card",
            "cannedcard",
        ):
            with self.subTest(prohibited_value=prohibited_value):
                normalized_knowledge = self.inventory()
                normalized_knowledge["knowledge_records"][1][
                    "operation"
                ] = prohibited_value
                self.assert_fails(
                    normalized_knowledge,
                    "embedded_eval_data",
                )
        forbidden_knowledge_shapes = self.inventory()
        forbidden_knowledge_shapes["knowledge_records"].append(
            {
                "id": "fact-001",
                "kind": "provider_contract_fact",
                "provenance": "provider_metadata",
                "resource_type": (
                    "Microsoft.Storage/storageAccounts"
                ),
                "facts": {
                    "preset_thresholds": {"cpu": 95},
                    "alert_kind_mappings": {
                        "storage": "availability"
                    },
                    "holdout_samples": ["synthetic"],
                    "synthetic_cards": ["card"],
                    "canned_card": {"title": "alert"},
                },
            }
        )
        self.assert_fails(
            forbidden_knowledge_shapes, "forbidden_knowledge"
        )
        forbidden_signal_values = self.inventory()
        forbidden_signal_values["knowledge_records"][0][
            "signals"
        ].extend(
            [
                "preset_threshold",
                "resource_kind_to_alert",
                "static_recommendation",
            ]
        )
        self.assert_fails(
            forbidden_signal_values, "embedded_eval_data"
        )
        blank_knowledge_id = self.inventory()
        blank_knowledge_id["knowledge_records"][0]["id"] = "   "
        self.assert_fails(
            blank_knowledge_id, "knowledge_fields"
        )
        blank_resource_type = self.inventory()
        blank_resource_type["knowledge_records"][0][
            "resource_type"
        ] = "   "
        self.assert_fails(
            blank_resource_type, "knowledge_fields"
        )
        blank_operation = self.inventory()
        blank_operation["knowledge_records"][1]["operation"] = ""
        self.assert_fails(blank_operation, "knowledge_fields")
        credential_knowledge = self.inventory()
        credential_knowledge["knowledge_records"][0]["signals"].append(
            "https://user:password" + chr(64) + "example.invalid"
        )
        self.assert_fails(
            credential_knowledge, "stored_secret"
        )
        encoded_knowledge = self.inventory()
        encoded_knowledge["knowledge_records"][0]["signals"].append(
            "hold%6fut"
        )
        self.assert_fails(
            encoded_knowledge, "embedded_eval_data"
        )
        canned = self.inventory()
        canned["knowledge_records"][0]["facts"] = {
            "preset threshold": None
        }
        self.assert_fails(canned, "forbidden_knowledge")

    def test_embedded_evaluation_inside_knowledge_list_fails(
        self,
    ) -> None:
        inventory = self.inventory()
        inventory["knowledge_records"][0]["samples"] = [
            "synthetic holdout card"
        ]
        self.assert_fails(inventory, "embedded_eval_data")

    def test_legacy_and_cross_product_prefixes_fail(self) -> None:
        for marker in ("ap-state", "herald-state"):
            with self.subTest(marker=marker):
                inventory = self.inventory()
                inventory["resources"][0]["ownership_marker"] = marker
                findings = self.findings(inventory)
                self.assertTrue(
                    any(
                        finding.code
                        in {"legacy_prefix", "wrong_product_prefix"}
                        for finding in findings
                    ),
                    [finding.as_dict() for finding in findings],
                )
        padded_name = self.inventory()
        padded_name["resources"][0]["name"] = " ap-state"
        self.assert_fails(padded_name, "resource_name")
        legacy_name = self.inventory()
        legacy_name["resources"][0]["name"] = "ap-storage"
        self.assert_fails(legacy_name, "legacy_or_wrong_prefix")
        other_product_tag = self.inventory()
        other_product_tag["resources"][0]["tags"][
            "product"
        ] = "herald-automation"
        self.assert_fails(other_product_tag, "wrong_product_prefix")
        bad_tag_key = self.inventory()
        bad_tag_key["resources"][0]["tags"]["ap-managed"] = "true"
        self.assert_fails(
            bad_tag_key, "legacy_or_wrong_prefix"
        )
        qualified_tag_key = self.inventory()
        qualified_tag_key["resources"][0]["tags"][
            "ap-managed/owner"
        ] = "true"
        self.assert_fails(
            qualified_tag_key, "legacy_or_wrong_prefix"
        )
        padded_tag_key = self.inventory()
        padded_tag_key["resources"][0]["tags"][
            " ap-owner"
        ] = "true"
        self.assert_fails(
            padded_tag_key, "legacy_or_wrong_prefix"
        )
        qualified_name = self.inventory()
        qualified_name["resources"][0]["name"] = (
            "ap-storage/default/state"
        )
        self.assert_fails(
            qualified_name, "legacy_or_wrong_prefix"
        )
        cross_product_name = self.inventory()
        cross_product_name["resources"][0]["name"] = (
            "herald-storage/default/state"
        )
        self.assert_fails(
            cross_product_name, "legacy_or_wrong_prefix"
        )
        qualified_top_level = self.inventory()
        qualified_top_level["resources"][0]["name"] = (
            "augur-extra/bogus"
        )
        self.assert_fails(
            qualified_top_level, "resource_name"
        )
        embedded_product_data = self.inventory()
        embedded_product_data["resources"][0]["tags"]["owner"] = (
            "herald-team"
        )
        embedded_product_data["resources"][0]["tags"][
            "ap_managed"
        ] = "true"
        embedded_product_data["resources"][0]["ownership_marker"] = (
            "augur-herald-storage"
        )
        embedded_product_data["resources"][0]["source_path"] = (
            "ap-legacy/storage.bicep"
        )
        embedded_product_data["resources"][0]["location"] = (
            "herald-eastus"
        )
        embedded_product_data["resources"][0]["api_version"] = (
            "herald-2024"
        )
        embedded_product_data["resources"][0]["properties"][
            "ownership_marker"
        ] = "ap-legacy"
        embedded_product_data["resources"][1]["properties"][
            "serverFarmId"
        ] = (
            f"/subscriptions/{synthetic_uuid(101)}/"
            "resourceGroups/herald-rg/providers/"
            "Microsoft.Web/serverfarms/augur-flex"
        )
        embedded_product_data["resources"][1]["properties"][
            "siteConfig"
        ]["appSettings"].append(
            {
                "name": "AP_LEGACY_SETTING",
                "value": "enabled",
            }
        )
        embedded_product_data["connections"][0]["id"] = (
            "herald_state"
        )
        embedded_product_data["connections"][0]["target"] = (
            "https://herald-api.example/v1"
        )
        embedded_product_data["knowledge_records"][0]["id"] = (
            "herald-catalog-001"
        )
        embedded_product_data["deployment_steps"][0]["id"] = (
            "ap-validate-template"
        )
        self.assert_fails(
            embedded_product_data, "legacy_or_wrong_prefix"
        )
        valid = self.inventory()
        valid["resources"][0]["ownership_marker"] = "augur-storage-v2"
        valid["resources"][0]["tags"]["product"] = "augur"
        self.assertEqual(self.findings(valid), [])

    def test_unknown_root_resource_and_principal_fields_fail(self) -> None:
        root = self.inventory()
        root["unexpected"] = True
        self.assert_fails(root, "inventory_keys")
        non_list_resources = self.inventory()
        non_list_resources["resources"] = None
        self.assert_fails(
            non_list_resources, "resources_shape"
        )
        resource = self.inventory()
        resource["resources"][0]["unreviewed_setting"] = True
        self.assert_fails(resource, "resource_keys")
        principal = self.inventory()
        principal["principals"][0]["unreviewed_role"] = True
        self.assert_fails(principal, "principal_keys")

    def test_malformed_field_types_are_structured_findings(self) -> None:
        mutations = (
            ("principal-id", lambda value: value["principals"][0].__setitem__("id", []), "principal_id"),
            ("principal-kind", lambda value: value["principals"][0].__setitem__("kind", []), "principal_kind"),
            ("connection-package", lambda value: value["connections"][0].__setitem__("package", []), "connection_package"),
            ("connection-id", lambda value: value["connections"][0].__setitem__("id", []), "connection_id"),
            ("resource-package", lambda value: value["resources"][1].__setitem__("package", []), "package_boundary"),
            ("module-digest", lambda value: value["modules"].append({"name": "fixture", "version": "1", "sha256": [], "approved": True}), "module_digest"),
            ("knowledge-kind", lambda value: value["knowledge_records"][0].__setitem__("kind", []), "knowledge_kind"),
            ("knowledge-id", lambda value: value["knowledge_records"][0].__setitem__("id", None), "knowledge_fields"),
            ("knowledge-resource", lambda value: value["knowledge_records"][0].__setitem__("resource_type", []), "knowledge_fields"),
            ("step-kind", lambda value: value["deployment_steps"][0].__setitem__("kind", []), "step_kind"),
            ("step-id", lambda value: value["deployment_steps"][0].__setitem__("id", {}), "step_fields"),
            ("schema-bool", lambda value: value.__setitem__("schema_version", True), "schema_version"),
            ("network-bool", lambda value: value["network"].__setitem__("private_endpoints", False), "nonzero_network_meter"),
            ("lifecycle-list", lambda value: value["resources"][0].__setitem__("lifecycle", []), "resource_lifecycle"),
            ("tls-list", lambda value: value["connections"][0].__setitem__("tls", []), "tls"),
            ("endpoint-string", lambda value: value["connections"][0].__setitem__("public_endpoint", "true"), "public_endpoint"),
            ("authorized-string", lambda value: value["connections"][0].__setitem__("authorized", 1), "public_endpoint"),
            ("kind-null", lambda value: value["resources"][0].__setitem__("kind", None), "resource_kind"),
            ("sku-null", lambda value: value["resources"][1].__setitem__("sku", None), "resource_sku"),
            ("identity-null", lambda value: value["resources"][0].__setitem__("identity_ref", None), "identity_reference"),
            ("tags-list", lambda value: value["resources"][0].__setitem__("tags", []), "resource_tags"),
            ("app-value-list", lambda value: value["resources"][1]["properties"].__setitem__("siteConfig", {"minTlsVersion": "1.2", "appSettings": [{"name": "safe-setting", "value": []}]}), "app_settings"),
            ("existing-approval-int", lambda value: value["resources"][0].__setitem__("approved_existing_dependency", 1), "existing_dependency"),
        )
        for label, mutate, code in mutations:
            with self.subTest(label=label):
                inventory = self.inventory()
                mutate(inventory)
                self.assert_fails(inventory, code)

    def test_policy_constants_and_json_limits_are_structured_errors(
        self,
    ) -> None:
        for field in ("environment_class", "network_profile"):
            policy = copy.deepcopy(self.policy)
            policy[field] = None
            with self.assertRaises(checker.ConformanceError):
                checker.validate_policy(policy)
        policy = copy.deepcopy(self.policy)
        policy["resources"][
            "microsoft.operationalinsights/workspaces"
        ]["public_ingestion"] = None
        policy["resources"][
            "microsoft.operationalinsights/workspaces"
        ]["public_query"] = None
        with self.assertRaises(checker.ConformanceError):
            checker.validate_policy(policy)
        policy = copy.deepcopy(self.policy)
        policy["resources"][
            "microsoft.eventgrid/topics/eventsubscriptions"
        ]["requires_delivery_identity"] = None
        with self.assertRaises(checker.ConformanceError):
            checker.validate_policy(policy)
        policy = copy.deepcopy(self.policy)
        policy["resources"]["microsoft.web/sites"].pop(
            "deployment_blob_endpoint_suffixes"
        )
        with self.assertRaises(checker.ConformanceError):
            checker.validate_policy(policy)
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "oversized-integer.json"
            path.write_text(
                '{"value":' + "1" * 5000 + "}",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(
                checker.ConformanceError, "invalid JSON value"
            ):
                checker.load_json(path)

    def test_untrusted_step_source_fails_even_when_kind_is_allowed(
        self,
    ) -> None:
        inventory = self.inventory()
        inventory["deployment_steps"][0]["source"] = (
            "untrusted_input"
        )
        self.assert_fails(inventory, "untrusted_step")

    def test_duplicate_json_keys_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "duplicate.json"
            path.write_text(
                '{"schema_version":1,"schema_version":2}',
                encoding="utf-8",
            )
            with self.assertRaisesRegex(
                checker.ConformanceError, "duplicate JSON key"
            ):
                checker.load_json(path)

    def test_cli_emits_json_and_nonzero_on_failure(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            inventory_path = root / "inventory.json"
            inventory_path.write_text(
                json.dumps(self.inventory()),
                encoding="utf-8",
            )
            captured = io.StringIO()
            with redirect_stdout(captured):
                result = checker.command_check(
                    argparse_namespace(
                        inventory=inventory_path,
                        policy=ROOT
                        / "config"
                        / "development"
                        / "conformance-policy.json",
                    )
                )
            report = json.loads(captured.getvalue())
            self.assertEqual(result, 0)
            self.assertTrue(report["ok"])
            invalid = self.inventory()
            invalid["environment_class"] = "production"
            inventory_path.write_text(
                json.dumps(invalid),
                encoding="utf-8",
            )
            captured = io.StringIO()
            with redirect_stdout(captured):
                result = checker.command_check(
                    argparse_namespace(
                        inventory=inventory_path,
                        policy=ROOT
                        / "config"
                        / "development"
                        / "conformance-policy.json",
                    )
                )
            report = json.loads(captured.getvalue())
            self.assertEqual(result, 1)
            self.assertFalse(report["ok"])
            self.assertGreater(report["finding_count"], 0)

    def test_cli_hashes_the_exact_parsed_bytes(self) -> None:
        inventory = self.inventory()
        inventory_raw = json.dumps(inventory).encode("utf-8")
        changed_raw = inventory_raw + b" "
        policy_raw = json.dumps(self.policy).encode("utf-8")
        calls = 0

        def read_once(path: Path) -> bytes:
            nonlocal calls
            calls += 1
            if Path(path) == Path("inventory.json"):
                return inventory_raw if calls == 1 else changed_raw
            return policy_raw

        captured = io.StringIO()
        with (
            patch.object(checker, "read_bytes", side_effect=read_once),
            redirect_stdout(captured),
        ):
            result = checker.command_check(
                argparse_namespace(
                    inventory=Path("inventory.json"),
                    policy=Path("policy.json"),
                )
            )
        report = json.loads(captured.getvalue())
        self.assertEqual(result, 0)
        self.assertEqual(calls, 2)
        self.assertEqual(
            report["inventory_sha256"],
            checker.sha256_bytes(inventory_raw),
        )

    def test_script_reports_malformed_json_without_traceback(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "malformed.json"
            path.write_text("{", encoding="utf-8")
            result = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "tools" / "conformance" / "check_conformance.py"),
                    "--inventory",
                    str(path),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 2)
            self.assertIn("conformance error:", result.stderr)
            self.assertNotIn("Traceback", result.stderr)


def argparse_namespace(**values: object) -> object:
    from argparse import Namespace

    return Namespace(**values)


if __name__ == "__main__":
    unittest.main()
