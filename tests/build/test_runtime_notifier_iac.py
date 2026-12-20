from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
IAC = ROOT / "iac/runtime"
NOTIFIER = (IAC / "notifier.bicep").read_text(encoding="utf-8")
MAIN = (IAC / "main.bicep").read_text(encoding="utf-8")
CONSOLE = (IAC / "console.bicep").read_text(encoding="utf-8")


def code(text: str) -> str:
    return "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("//"))


class NotifierInfrastructureTests(unittest.TestCase):
    def test_the_notifier_has_its_own_identity_app_plan_and_place_for_its_code(self) -> None:
        for expected in (
            "var notifierIdentityName = 'id-augur-notifier-${suffix}'",
            "var notifierAppName = 'func-augur-notifier-${suffix}'",
            "var notifierPlanName = 'asp-augur-notifier-${suffix}'",
            "var notifierPackageContainerName = 'deploy-notifier'",
            "worker: 'Notifier'",
            "product: 'augur'",
        ):
            self.assertIn(expected, NOTIFIER)
        self.assertIn(
            "value: '${packageStorage.properties.primaryEndpoints.blob}${notifierPackageContainerName}'",
            NOTIFIER,
        )
        self.assertIn(
            "userAssignedIdentityResourceId: notifierIdentity.id",
            NOTIFIER,
        )

    def test_it_is_deployed_by_the_owner_and_not_by_the_pipeline(self) -> None:
        # Its mailbox, mail domains and Teams hosts belong to one deployment,
        # so a template that the pipeline applies must not hold them.
        self.assertNotIn("Notifier", code(MAIN).replace("augur-notifier-requests", ""))
        self.assertIn("'augur-notifier-requests'", MAIN)
        self.assertIn("'augur-notifier-requests-poison'", MAIN)

    def test_only_the_notifier_identity_can_write_its_code_and_its_hosts_state(self) -> None:
        self.assertIn(
            "var notifierOwnContainers = [\n  notifierPackageContainerName\n  'azure-webjobs-hosts'\n  'azure-webjobs-secrets'\n]",
            NOTIFIER,
        )
        block = re.search(
            r"resource notifierOwnContainerRoles .*?\n\]\n",
            NOTIFIER,
            re.DOTALL,
        )
        self.assertIsNotNone(block)
        assert block is not None
        self.assertIn("scope: notifierOwnContainer[index]", block.group(0))
        self.assertIn("principalId: notifierIdentity.properties.principalId", block.group(0))
        self.assertIn("storageBlobDataOwnerRoleId", block.group(0))
        for other in ("augurIdentity", "handsIdentity"):
            self.assertNotIn(other, block.group(0))

    def test_it_shares_no_identity_with_any_other_worker(self) -> None:
        text = code(NOTIFIER)
        # The shared runtime identity can write the other workers' code and
        # their queues. The Notifier neither runs as it nor is read through it.
        self.assertNotIn("augurIdentity", text)
        self.assertNotIn("id-augur-runtime", text)
        self.assertNotIn("handsIdentity", text)
        identities = re.search(r"managedIdentities: \{.*?\n    \}\n", text, re.DOTALL)
        self.assertIsNotNone(identities)
        assert identities is not None
        self.assertEqual(
            re.findall(r"^\s+(\w+)\.id$", identities.group(0), re.MULTILINE),
            ["notifierIdentity"],
        )
        settings = re.search(r"var notifierSettings = \{(?P<body>.*?)\n\}\n", text, re.DOTALL)
        assert settings is not None
        self.assertIn("AzureWebJobsStorage__clientId: notifierIdentity.properties.clientId", settings.group("body"))
        self.assertIn(
            "APPLICATIONINSIGHTS_AUTHENTICATION_STRING: 'ClientId=${notifierIdentity.properties.clientId};Authorization=AAD'",
            settings.group("body"),
        )
        # Its host keeps its state in the blob-only account, in containers that
        # only it can write, and so needs no queue or table of the shared one.
        self.assertIn(
            "AzureWebJobsStorage__blobServiceUri: packageStorage.properties.primaryEndpoints.blob",
            settings.group("body"),
        )
        self.assertNotIn("AzureWebJobsStorage__queueServiceUri", settings.group("body"))
        self.assertNotIn("AzureWebJobsStorage__tableServiceUri", settings.group("body"))

    def test_it_may_publish_telemetry_and_nothing_else_in_application_insights(self) -> None:
        block = re.search(r"resource notifierTelemetryRole .*?\n\}\n", NOTIFIER, re.DOTALL)
        self.assertIsNotNone(block)
        assert block is not None
        self.assertIn("scope: augurApplicationInsights", block.group(0))
        self.assertIn("monitoringMetricsPublisherRoleId", block.group(0))
        self.assertIn("principalId: notifierIdentity.properties.principalId", block.group(0))

    def test_microsoft_graph_is_named_for_each_cloud_and_never_taken_from_azure_ad_graph(self) -> None:
        text = code(NOTIFIER)
        # environment().graph is Azure AD Graph, a different service.
        self.assertNotIn("environment().graph", text)
        for endpoint in (
            "AzureCloud: 'https://graph.microsoft.com/'",
            "AzureUSGovernment: 'https://graph.microsoft.us/'",
            "AzureChinaCloud: 'https://microsoftgraph.chinacloudapi.cn/'",
        ):
            self.assertIn(endpoint, text)
        self.assertIn("Notifier__GraphEndpoint: graphEndpoint", text)
        self.assertIn("Notifier__GraphScope: '${graphEndpoint}.default'", text)

    def test_every_role_is_scoped_to_one_container_or_queue_and_never_to_azure(self) -> None:
        text = code(NOTIFIER)
        scopes = re.findall(r"^\s+scope: (.+)$", text, re.MULTILINE)
        self.assertEqual(
            sorted(set(scopes)),
            sorted(
                {
                    "augurApplicationInsights",
                    "notifierOwnContainer[index]",
                    "proposalContainer[index]",
                    "decisionContainer[index]",
                    "notificationContainer[index]",
                    "requestQueue[index]",
                }
            ),
        )
        # No role definition of its own, and no role that writes or reads Azure:
        # the storage roles and the one that publishes telemetry are the only
        # ones it can be given.
        self.assertNotIn("Microsoft.Authorization/roleDefinitions@", text)
        self.assertEqual(
            re.findall(r"^param (\w+RoleId) string$", text, re.MULTILINE),
            [
                "storageBlobDataOwnerRoleId",
                "storageBlobDataReaderRoleId",
                "storageBlobDataContributorRoleId",
                "storageQueueDataContributorRoleId",
                "monitoringMetricsPublisherRoleId",
            ],
        )
        self.assertNotIn("scope: resourceGroup()", text)
        self.assertNotIn("scope: subscription()", text)

    def test_it_reads_what_was_proposed_and_decided_and_writes_only_its_own_record(self) -> None:
        self.assertIn("var proposalContainers = [\n  'augur-proposals'\n]", NOTIFIER)
        self.assertIn(
            "var decisionReadContainers = [\n  'augur-approvals'\n  'augur-outcomes'\n  'augur-routes'\n]",
            NOTIFIER,
        )
        self.assertIn("var notificationContainers = [\n  'augur-notifications'\n]", NOTIFIER)
        self.assertIn(
            "var requestQueues = [\n  'augur-notifier-requests'\n  'augur-notifier-requests-poison'\n]",
            NOTIFIER,
        )
        reads = re.search(r"resource proposalReadRoles .*?\n\]\n", NOTIFIER, re.DOTALL)
        decisions = re.search(r"resource decisionReadRoles .*?\n\]\n", NOTIFIER, re.DOTALL)
        writes = re.search(r"resource notificationWriteRoles .*?\n\]\n", NOTIFIER, re.DOTALL)
        assert reads is not None and decisions is not None and writes is not None
        self.assertIn("storageBlobDataReaderRoleId", reads.group(0))
        self.assertIn("storageBlobDataReaderRoleId", decisions.group(0))
        self.assertIn("storageBlobDataContributorRoleId", writes.group(0))

    def test_its_settings_name_only_what_it_needs_and_hold_no_secret(self) -> None:
        settings = re.search(r"var notifierSettings = \{(?P<body>.*?)\n\}\n", NOTIFIER, re.DOTALL)
        self.assertIsNotNone(settings)
        assert settings is not None
        keys = re.findall(r"^\s+([A-Za-z_]+):", settings.group("body"), re.MULTILINE)
        self.assertEqual(
            keys,
            [
                "AzureWebJobsStorage__credential",
                "AzureWebJobsStorage__clientId",
                "AzureWebJobsStorage__blobServiceUri",
                "APPLICATIONINSIGHTS_AUTHENTICATION_STRING",
                "APPLICATIONINSIGHTS_CONNECTION_STRING",
                "Runtime__Product",
                "Runtime__Worker",
                "NotifierIdentity__ClientId",
                "NotifierSources__ProposalsBlobServiceUri",
                "NotifierSources__ConsoleBlobServiceUri",
                "NotifierQueue__credential",
                "NotifierQueue__clientId",
                "NotifierQueue__queueServiceUri",
                "Notifier__ConsoleUrl",
                "Notifier__MailSender",
                "Notifier__AllowedMailDomains",
                "Notifier__TeamsHosts",
                "Notifier__GraphEndpoint",
                "Notifier__GraphScope",
                "Notifier__FlowScope",
            ],
        )
        self.assertIsNone(
            re.search(
                r"(?i)(accountkey|sharedaccesssignature|clientsecret|clientcertificate|password)",
                NOTIFIER,
            )
        )

    def test_the_console_can_ask_for_a_test_and_read_what_was_sent(self) -> None:
        self.assertIn("'augur-notifier-requests'", CONSOLE)
        self.assertIn("'augur-notifications'", CONSOLE)
        # The console holds no role on the Notifier's code, mail or flow.
        for other in ("deploy-notifier", "Mail.Send", "flow.microsoft"):
            self.assertNotIn(other, CONSOLE)

    def test_the_templates_contain_no_environment_identifiers(self) -> None:
        uuid = re.compile(
            r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
            re.IGNORECASE,
        )
        self.assertIsNone(uuid.search(NOTIFIER))
        self.assertIsNone(re.search(r"/subscriptions/[0-9a-f]{8,}", NOTIFIER, re.IGNORECASE))


if __name__ == "__main__":
    unittest.main()
