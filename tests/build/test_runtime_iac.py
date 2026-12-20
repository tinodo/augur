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
        # Herald, Augur, and the executor's own code storage.
        self.assertEqual(TEMPLATE.count("service: 'blob'"), 3)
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
            "augur-approved-operations",
            "augur-approved-operations-poison",
            "augur-assessments",
            "augur-assessments-poison",
            "augur-reconcile",
            "augur-reconcile-poison",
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
            "Hands__ExecutionEnabled: 'true'",
            "Hands__RulesResourceGroupId",
            "Hands__EnrolledResourceGroupIds",
            "HandsIdentity__ClientId",
            "HandsDecisions__BlobServiceUri",
            "HandsQueue__queueServiceUri",
            "Brain__ModelEndpoint",
            "Brain__EnrolledResourceGroupIds",
            "Brain__RulesResourceGroupId",
            "Brain__DecisionsBlobServiceUri",
            "Herald__ArchiveContainer",
            "Herald__RegistryContainer",
            "Herald__ManagedIdentityClientId",
        ):
            self.assertIn(setting, TEMPLATE)

    def test_each_worker_gets_only_the_settings_for_what_it_does(self) -> None:
        self.assertIn(
            "app.worker == 'Brain' ? brainAppSettings : {}",
            TEMPLATE,
        )
        self.assertIn(
            "app.worker == 'Hands' ? handsAppSettings : {}",
            TEMPLATE,
        )
        shared = re.search(
            r"var augurAppSettings = \{\n(?P<body>.*?)\n\}\n",
            TEMPLATE,
            re.DOTALL,
        )
        self.assertIsNotNone(shared)
        assert shared is not None
        for private in ("Hands__", "HandsIdentity__", "HandsQueue__", "Brain__"):
            self.assertNotIn(private, shared.group("body"))

    def test_only_hands_signs_in_as_the_executor_identity(self) -> None:
        self.assertIn("var handsIdentityName = 'id-augur-hands-${suffix}'", TEMPLATE)
        self.assertIn(
            "userAssignedResourceIds: app.worker == 'Hands' ? [\n"
            "          augurIdentity.id\n"
            "          handsIdentity.id\n"
            "        ] : [\n"
            "          augurIdentity.id\n"
            "        ]",
            TEMPLATE,
        )
        # The host keeps the shared identity for its own state; the executor's
        # connections and its own code storage use the second one.
        self.assertIn(
            "userAssignedIdentityResourceId: app.worker == 'Hands' ? handsIdentity.id : augurIdentity.id",
            TEMPLATE,
        )
        self.assertNotIn("userAssignedIdentityResourceId: augurIdentity.id", TEMPLATE)
        self.assertIn("HandsQueue__clientId: handsIdentity.properties.clientId", TEMPLATE)
        self.assertIn("HandsIdentity__ClientId: handsIdentity.properties.clientId", TEMPLATE)

    def test_no_other_worker_can_replace_the_code_the_executor_runs(self) -> None:
        # The executor writes alert rules, so whoever can replace its package
        # can bypass the approval. Its package therefore lives in a storage
        # account that only the executor's own identity can write.
        self.assertIn("var handsPackageStorageName = 'sthandspkg${suffix}'", TEMPLATE)
        deployment_list = re.search(
            r"var deploymentContainers = \[(?P<body>.*?)\]",
            TEMPLATE,
            re.DOTALL,
        )
        self.assertIsNotNone(deployment_list)
        assert deployment_list is not None
        self.assertNotIn("deploy-hands", deployment_list.group("body"))
        account = re.search(
            r"module handsPackageStorage .*?\n\}\n",
            TEMPLATE,
            re.DOTALL,
        )
        self.assertIsNotNone(account)
        assert account is not None
        for setting in (
            "allowSharedKeyAccess: false",
            "allowBlobPublicAccess: false",
            "publicNetworkAccess: 'Disabled'",
            "defaultAction: 'Deny'",
        ):
            self.assertIn(setting, account.group(0))
        role = re.search(
            r"resource handsPackageRole .*?\n\}\n",
            TEMPLATE,
            re.DOTALL,
        )
        self.assertIsNotNone(role)
        assert role is not None
        self.assertIn("scope: handsPackageContainer", role.group(0))
        self.assertIn("principalId: handsIdentity.properties.principalId", role.group(0))
        self.assertNotIn("augurIdentity", role.group(0))
        # Nothing else is granted on that account.
        self.assertEqual(TEMPLATE.count("scope: handsPackageContainer"), 1)
        self.assertNotIn("scope: handsPackageStorageAccount", TEMPLATE)

    def test_the_model_account_is_identity_only_and_small(self) -> None:
        block = re.search(
            r"resource aiAccount .*?\n\}\n",
            TEMPLATE,
            re.DOTALL,
        )
        self.assertIsNotNone(block)
        assert block is not None
        self.assertIn("kind: 'AIServices'", block.group(0))
        self.assertIn("disableLocalAuth: true", block.group(0))
        deployment = re.search(
            r"resource aiDeployment .*?\n\}\n",
            TEMPLATE,
            re.DOTALL,
        )
        self.assertIsNotNone(deployment)
        assert deployment is not None
        self.assertIn("name: 'GlobalStandard'", deployment.group(0))
        self.assertIn("capacity: 20", deployment.group(0))
        self.assertIn("versionUpgradeOption: 'NoAutoUpgrade'", deployment.group(0))

    def test_the_decisions_are_read_from_the_consoles_own_storage(self) -> None:
        self.assertIn(
            "var consoleBlobEndpoint = 'https://stconsole${suffix}.blob.${environment().suffixes.storage}/'",
            TEMPLATE,
        )
        self.assertIn("HandsDecisions__BlobServiceUri: consoleBlobEndpoint", TEMPLATE)
        self.assertIn("Brain__DecisionsBlobServiceUri: consoleBlobEndpoint", TEMPLATE)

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
