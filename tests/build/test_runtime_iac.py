from __future__ import annotations

import re
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
TEMPLATE = (ROOT / "iac/runtime/main.bicep").read_text(encoding="utf-8")
EVENT_GRID_TEMPLATE = (
    ROOT / "iac/runtime/event-grid.bicep"
).read_text(encoding="utf-8")


class RuntimeInfrastructureTests(unittest.TestCase):
    def test_runtime_uses_identity_only_storage(self) -> None:
        self.assertGreaterEqual(
            TEMPLATE.count("allowSharedKeyAccess: false"),
            2,
        )
        self.assertGreaterEqual(
            TEMPLATE.count("publicNetworkAccess: 'Disabled'"),
            2,
        )
        self.assertGreaterEqual(
            TEMPLATE.count("defaultAction: 'Deny'"),
            2,
        )
        self.assertIn("storageTableDataContributorRoleId", TEMPLATE)
        self.assertIn(
            "endpointType: 'AzureFunction'",
            EVENT_GRID_TEMPLATE,
        )
        self.assertIn(
            "ResourceGroupEventGrid",
            EVENT_GRID_TEMPLATE,
        )

    def test_runtime_storage_is_reachable_only_through_private_endpoints(
        self,
    ) -> None:
        self.assertEqual(TEMPLATE.count("service: 'blob'"), 2)
        self.assertEqual(TEMPLATE.count("service: 'queue'"), 2)
        self.assertEqual(TEMPLATE.count("service: 'table'"), 2)
        self.assertIn("privateEndpointNetworkPolicies: 'Disabled'", TEMPLATE)
        self.assertIn("serviceName: 'Microsoft.App/environments'", TEMPLATE)
        self.assertIn("ipAddress: 'AzureEventGrid'", TEMPLATE)
        self.assertIn(
            "ipSecurityRestrictionsDefaultAction: "
            "app.worker == 'FeedController' ? 'Deny' : 'Allow'",
            TEMPLATE,
        )
        self.assertIn("privatelink.blob.${environment().suffixes.storage}", TEMPLATE)
        self.assertIn(
            "privatelink.queue.${environment().suffixes.storage}",
            TEMPLATE,
        )
        self.assertIn(
            "privatelink.table.${environment().suffixes.storage}",
            TEMPLATE,
        )
        self.assertEqual(
            TEMPLATE.count(
                "virtualNetworkSubnetId: '${virtualNetwork.id}/subnets/${flexSubnetName}'",
            ),
            2,
        )

    def test_runtime_queues_match_worker_contracts(self) -> None:
        for queue_name in (
            "raw-events",
            "herald-ingest",
            "herald-canonical",
            "herald-events",
            "augur-monitoring-candidates",
        ):
            self.assertIn(f"name: '{queue_name}'", TEMPLATE)
        for stale_name in (
            "archive-events",
            "replay-requests",
            "hands-operations",
            "registrar-events",
            "herald-resource-events-v2",
        ):
            self.assertNotIn(stale_name, TEMPLATE)

    def test_runtime_settings_match_worker_configuration(self) -> None:
        for setting in (
            "AugurStorage__credential",
            "AugurStorage__clientId",
            "AugurStorage__queueServiceUri",
            "HeraldQueue__credential",
            "HeraldQueue__clientId",
            "HeraldQueue__queueServiceUri",
            "AugurState__BlobServiceUri",
            "AugurIdentity__ClientId",
            "Hands__ExecutionEnabled: 'false'",
            "Herald__ArchiveContainer",
            "Herald__RegistryContainer",
            "Herald__ManagedIdentityClientId",
        ):
            self.assertIn(setting, TEMPLATE)

    def test_herald_delivers_into_exactly_one_augur_queue(self) -> None:
        block = re.search(
            r"resource heraldToAugurQueueRole .*?\n\}\n",
            TEMPLATE,
            re.DOTALL,
        )
        self.assertIsNotNone(block)
        assert block is not None
        self.assertIn("scope: augurInboundQueue", block.group(0))
        self.assertIn(
            "guid(augurInboundQueue.id, heraldIdentity.id, "
            "storageQueueDataMessageSenderRoleId)",
            block.group(0),
        )
        self.assertNotIn("scope: augurStorageAccount", block.group(0))
        self.assertIn("name: 'herald-events'", TEMPLATE)

    def test_runtime_contains_exact_worker_inventory(self) -> None:
        for worker in (
            "FeedController",
            "Sanitizer",
            "Archive",
            "Brain",
            "Hands",
            "ScopeController",
            "Librarian",
            "Registrar",
        ):
            self.assertIn(f"worker: '{worker}'", TEMPLATE)
        self.assertIn("maximumInstanceCount: 10", TEMPLATE)
        self.assertIn(
            "for app in heraldApps",
            TEMPLATE,
        )
        self.assertIn(
            "for app in augurApps",
            TEMPLATE,
        )
        self.assertIn(
            "serverFarmResourceId: heraldPlans[index].id",
            TEMPLATE,
        )
        self.assertIn(
            "serverFarmResourceId: augurPlans[index].id",
            TEMPLATE,
        )


if __name__ == "__main__":
    unittest.main()
