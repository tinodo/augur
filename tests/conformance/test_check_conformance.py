#!/usr/bin/env python3
from __future__ import annotations

import copy
import io
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "conformance"))
import check_conformance as checker  # noqa: E402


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
                            "minTlsVersion": "1.2"
                        },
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
            ],
            "modules": [],
            "principals": [
                {
                    "id": "identity-brain",
                    "package": "brain",
                    "kind": "user_assigned_managed_identity",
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

    def test_flex_consumption_plan_shape_passes_exactly(self) -> None:
        inventory = self.inventory()
        inventory["resources"].append(
            {
                "type": "Microsoft.Web/serverfarms",
                "name": "augur-flex",
                "package": "brain",
                "kind": "functionapp",
                "lifecycle": "new",
                "approved_existing_dependency": False,
                "ownership_marker": "augur-flex",
                "sku": {
                    "name": "FC1",
                    "tier": "FlexConsumption",
                },
                "properties": {
                    "reserved": True,
                },
            }
        )
        self.assertEqual(self.findings(inventory), [])
        inventory["resources"][-1]["properties"]["reserved"] = False
        self.assert_fails(inventory, "resource_property")
        inventory["resources"][-1]["properties"]["reserved"] = True
        inventory["resources"][-1]["kind"] = "linux"
        self.assert_fails(inventory, "resource_kind")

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
        connection = self.inventory()
        connection["connections"][0]["stored_secret"] = True
        self.assert_fails(connection, "stored_secret")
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
            "minTlsVersion": "1.3"
        }
        self.assertEqual(self.findings(nested_pass), [])
        for invalid in ("NaN", "inf", "TLSNaN"):
            with self.subTest(invalid=invalid):
                inventory = self.inventory()
                inventory["resources"][0]["properties"][
                    "minimumTlsVersion"
                ] = invalid
                self.assert_fails(inventory, "endpoint_policy")
        inventory = self.inventory()
        inventory["resources"][0]["properties"][
            "minimumTlsVersion"
        ] = "TLS1_3"
        self.assert_fails(inventory, "endpoint_policy")

    def test_connection_targets_are_typed_https_and_credential_free(
        self,
    ) -> None:
        for target in (
            None,
            "http://service.example",
            "https://service.example?sig=synthetic",
            "https://user:password" + chr(64) + "service.example",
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

    def test_package_and_identity_boundaries_are_enforced(self) -> None:
        wrong_package = self.inventory()
        wrong_package["resources"][1]["package"] = "hands"
        self.assert_fails(wrong_package, "identity_boundary")
        identity_shared = self.inventory()
        identity_shared["principals"].append(
            {
                "id": "identity-shared",
                "package": "brain",
                "kind": "user_assigned_managed_identity",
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
        ):
            with self.subTest(invalid=invalid):
                malformed = self.inventory()
                malformed["principals"][0]["scope_reference"] = invalid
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
        self.assertEqual(
            self.findings(subscription_resource), []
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
            "appSettings": [
                {
                    "name": "AzureWebJobsStorage",
                    "value": "synthetic-account-key-connection-string",
                }
            ],
        }
        self.assert_fails(host_storage, "stored_secret")
        managed_host_storage = self.inventory()
        managed_host_storage["resources"][1]["properties"]["siteConfig"] = {
            "minTlsVersion": "1.2",
            "appSettings": [
                {
                    "Name": "AzureWebJobsStorage__accountName",
                    "Value": "augur-storage",
                }
            ],
        }
        self.assertEqual(self.findings(managed_host_storage), [])
        aad_telemetry = self.inventory()
        aad_telemetry["resources"][1][
            "application_insights_ref"
        ] = "augur-insights"
        aad_telemetry["resources"][1]["properties"]["siteConfig"] = {
            "minTlsVersion": "1.2",
            "appSettings": [
                {
                    "name": "APPLICATIONINSIGHTS_CONNECTION_STRING",
                    "value": "InstrumentationKey=synthetic",
                },
                {
                    "name": "APPLICATIONINSIGHTS_AUTHENTICATION_STRING",
                    "value": "ClientId=synthetic;Authorization=AAD",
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
        aad_telemetry["resources"][1]["properties"]["siteConfig"][
            "appSettings"
        ].pop()
        self.assert_fails(aad_telemetry, "stored_secret")
        generic_secret = self.inventory()
        generic_secret["resources"][1]["properties"]["siteConfig"] = {
            "minTlsVersion": "1.2",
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
        valid = self.inventory()
        valid["resources"][0]["ownership_marker"] = "augur-storage-v2"
        valid["resources"][0]["tags"]["product"] = "augur"
        self.assertEqual(self.findings(valid), [])

    def test_unknown_root_resource_and_principal_fields_fail(self) -> None:
        root = self.inventory()
        root["unexpected"] = True
        self.assert_fails(root, "inventory_keys")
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
            ("resource-package", lambda value: value["resources"][1].__setitem__("package", []), "package_boundary"),
            ("module-digest", lambda value: value["modules"].append({"name": "fixture", "version": "1", "sha256": [], "approved": True}), "module_digest"),
            ("knowledge-kind", lambda value: value["knowledge_records"][0].__setitem__("kind", []), "knowledge_kind"),
            ("step-kind", lambda value: value["deployment_steps"][0].__setitem__("kind", []), "step_kind"),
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
