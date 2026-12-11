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
                        "name": "Standard_LRS"
                    },
                    "lifecycle": "new",
                    "approved_existing_dependency": False,
                    "ownership_marker": "augur-storage",
                    "properties": {
                        "minimumTlsVersion": "TLS1_2",
                        "supportsHttpsTrafficOnly": True,
                        "allowSharedKeyAccess": False,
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
                        "minimumTlsVersion": "1.2",
                        "publicNetworkAccess": "Enabled",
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
                    "scope_reference": "synthetic-development-resource-group",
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
        sku["resources"][0]["sku"]["name"] = "Premium_ZRS"
        self.assert_fails(sku, "resource_sku")
        kind = self.inventory()
        kind["resources"][0]["kind"] = "BlobStorage"
        self.assert_fails(kind, "resource_kind")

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
                "scope_reference": "synthetic-rules-group",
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
                    "minimumTlsVersion": "1.2",
                    "publicNetworkAccess": "Enabled",
                },
            }
        )
        identity_shared["resources"][1]["identity_ref"] = "identity-shared"
        identity_shared["resources"][2]["identity_ref"] = "identity-shared"
        identity_shared["resources"][2]["package"] = "hands"
        self.assert_fails(identity_shared, "shared_identity")
        outside = self.inventory()
        outside["principals"][0]["package"] = "feed-controller"
        self.assert_fails(outside, "principal_package")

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
            resource["ownership_marker"] = resource[
                "ownership_marker"
            ].replace("augur-", "herald-")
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
        valid = self.inventory()
        valid["resources"][0]["ownership_marker"] = "augur-storage-v2"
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
            ("module-digest", lambda value: value["modules"].append({"name": "fixture", "version": "1", "sha256": [], "approved": True}), "module_digest"),
            ("knowledge-kind", lambda value: value["knowledge_records"][0].__setitem__("kind", []), "knowledge_kind"),
            ("step-kind", lambda value: value["deployment_steps"][0].__setitem__("kind", []), "step_kind"),
        )
        for label, mutate, code in mutations:
            with self.subTest(label=label):
                inventory = self.inventory()
                mutate(inventory)
                self.assert_fails(inventory, code)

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
