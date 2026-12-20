from __future__ import annotations

import importlib.util
import json
import re
import sys
import unittest
from pathlib import Path
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from tools.ci.runtime_pipeline import AUGUR_WORKERS  # noqa: E402


def load_enable_console():
    spec = importlib.util.spec_from_file_location(
        "enable_console",
        ROOT / "iac/runtime/enable_console.py",
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ENABLE_CONSOLE = load_enable_console()


CONSOLE = (ROOT / "iac/runtime/console.bicep").read_text(encoding="utf-8")
WORKBOOK_TEMPLATE = (
    ROOT / "iac/runtime/workbook.bicep"
).read_text(encoding="utf-8")
WORKBOOK_TEXT = (
    ROOT / "iac/runtime/workbooks/operations.workbook.json"
).read_text(encoding="utf-8")
WORKBOOK_ID_FORMULA = (
    "guid(resourceGroup().id, 'herald-augur-operations-workbook')"
)
ROLE_ASSIGNMENT = re.compile(
    r"^resource (?P<name>\w+) "
    r"'Microsoft\.Authorization/roleAssignments@[^']+' = \{\n"
    r"(?P<body>.*?)^\}",
    re.MULTILINE | re.DOTALL,
)
EXPECTED_ROLES = {
    "consoleStorageBlobRole": (
        "consoleStorageAccount",
        "storageBlobDataOwnerRoleId",
    ),
    "draftsReaderRole": (
        "augurDraftsContainer",
        "storageBlobDataReaderRoleId",
    ),
    "heraldArchiveReaderRole": (
        "heraldArchiveContainer",
        "storageBlobDataReaderRoleId",
    ),
    "heraldEventsReaderRole": (
        "heraldEventsQueue",
        "storageQueueDataReaderRoleId",
    ),
    "candidatesReaderRole": (
        "candidatesQueue",
        "storageQueueDataReaderRoleId",
    ),
    "heraldEventsFailedReaderRole": (
        "heraldEventsFailedQueue",
        "storageQueueDataReaderRoleId",
    ),
    "candidatesFailedReaderRole": (
        "candidatesFailedQueue",
        "storageQueueDataReaderRoleId",
    ),
    "heraldEventsSenderRole": (
        "heraldEventsQueue",
        "storageQueueDataMessageSenderRoleId",
    ),
    "consoleTelemetryRole": (
        "augurApplicationInsightsComponent",
        "monitoringMetricsPublisherRoleId",
    ),
}
UUID = re.compile(
    r"(?<![0-9a-f])[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-"
    r"[89ab][0-9a-f]{3}-[0-9a-f]{12}(?![0-9a-f])",
    re.IGNORECASE,
)


def role_assignments() -> dict[str, tuple[str, str]]:
    assignments: dict[str, tuple[str, str]] = {}
    for match in ROLE_ASSIGNMENT.finditer(CONSOLE):
        body = match.group("body")
        scope = re.search(r"^\s*scope: (\w+)$", body, re.MULTILINE)
        role = re.search(
            r"subscriptionResourceId\("
            r"'Microsoft\.Authorization/roleDefinitions', (\w+)\)",
            body,
        )
        assert scope is not None and role is not None
        assignments[match.group("name")] = (scope.group(1), role.group(1))
    return assignments


class ConsoleInfrastructureTests(unittest.TestCase):
    def test_console_grants_only_the_reviewed_least_privilege_roles(
        self,
    ) -> None:
        self.assertEqual(role_assignments(), EXPECTED_ROLES)
        self.assertNotIn("scope: augurStorageAccount", CONSOLE)
        self.assertNotIn("scope: heraldStorageAccount", CONSOLE)

    def test_console_cannot_run_hands_or_reuse_the_worker_identity(
        self,
    ) -> None:
        for forbidden in (
            "Hands__",
            "ExecutionEnabled",
            "augurIdentity",
            "heraldIdentity",
            "AugurIdentity__",
        ):
            self.assertNotIn(forbidden, CONSOLE)
        self.assertEqual(
            CONSOLE.count("userAssignedResourceIds"),
            1,
        )
        self.assertIn("consoleIdentity.id", CONSOLE)

    def test_console_storage_is_identity_only_and_private(self) -> None:
        self.assertEqual(CONSOLE.count("allowSharedKeyAccess: false"), 1)
        self.assertEqual(CONSOLE.count("publicNetworkAccess: 'Disabled'"), 1)
        self.assertIn("defaultAction: 'Deny'", CONSOLE)
        self.assertEqual(CONSOLE.count("service: 'blob'"), 1)
        for service in ("queue", "table", "file"):
            self.assertNotIn(f"service: '{service}'", CONSOLE)
        self.assertIn("AzureWebJobsStorage__credential: 'managedidentity'", CONSOLE)

    def test_console_authentication_fails_closed(self) -> None:
        self.assertIn(
            "!empty(entraTenantId) && !empty(entraClientId) "
            "&& !empty(allowedObjectIds)",
            CONSOLE,
        )
        self.assertIn("requireAuthentication: true", CONSOLE)
        self.assertIn("unauthenticatedClientAction: 'RedirectToLoginPage'", CONSOLE)
        self.assertIn("identities: split(allowedObjectIds, ',')", CONSOLE)
        self.assertIn("requireHttps: true", CONSOLE)
        self.assertIn("httpsOnly: true", CONSOLE)
        self.assertRegex(
            CONSOLE,
            r"tokenStore: \{\n\s+enabled: false\n",
        )
        self.assertIn("Console__AllowedObjectIds: allowedObjectIds", CONSOLE)
        self.assertIn(
            "clientSecretSettingName: 'OVERRIDE_USE_MI_FIC_ASSERTION_CLIENTID'",
            CONSOLE,
        )
        self.assertNotRegex(CONSOLE, r"(?i)clientSecret(Value)?:")
        for credential in ("ftp", "scm"):
            self.assertRegex(
                CONSOLE,
                rf"name: '{credential}'\n\s+allow: false",
            )

    def test_console_is_a_single_tagged_flex_worker(self) -> None:
        self.assertIn(("Console", Path("src/Console/Console.csproj")), AUGUR_WORKERS)
        self.assertIn("product: 'augur'", CONSOLE)
        self.assertIn("worker: 'Console'", CONSOLE)
        self.assertIn("name: 'FC1'", CONSOLE)
        self.assertIn("maximumInstanceCount: 2", CONSOLE)
        self.assertEqual(CONSOLE.count("Microsoft.Web/serverfarms@"), 1)

    def test_console_and_workbook_agree_on_the_workbook_name(self) -> None:
        self.assertIn(WORKBOOK_ID_FORMULA, CONSOLE)
        self.assertIn(WORKBOOK_ID_FORMULA, WORKBOOK_TEMPLATE)

    def test_templates_contain_no_environment_identifiers(self) -> None:
        for text in (CONSOLE, WORKBOOK_TEMPLATE, WORKBOOK_TEXT):
            self.assertIsNone(UUID.search(text))
            self.assertIsNone(
                re.search(r"/subscriptions/[0-9a-f]{8,}", text, re.IGNORECASE)
            )


class EnableConsoleScriptTests(unittest.TestCase):
    def test_script_supplies_every_role_parameter_of_the_template(
        self,
    ) -> None:
        declared = set(
            re.findall(r"^param (\w+RoleId) string$", CONSOLE, re.MULTILINE)
        )
        self.assertEqual(set(ENABLE_CONSOLE.ROLE_PARAMETERS), declared)

    def test_people_default_to_the_signed_in_user_without_duplicates(
        self,
    ) -> None:
        person = "a" * 8 + ("-" + "a" * 4) * 3 + "-" + "a" * 12
        with patch.object(ENABLE_CONSOLE, "az", return_value=person):
            self.assertEqual(ENABLE_CONSOLE.resolve_people([]), [person])
            self.assertEqual(
                ENABLE_CONSOLE.resolve_people([person.upper(), person]),
                [person],
            )
        with patch.object(ENABLE_CONSOLE, "az", return_value="not found"):
            with self.assertRaises(ENABLE_CONSOLE.EnableError):
                ENABLE_CONSOLE.resolve_people(["unknown-user"])

    def test_existing_registration_is_adopted_only_when_it_is_expected(
        self,
    ) -> None:
        owner = "a" * 8 + ("-" + "a" * 4) * 3 + "-" + "a" * 12
        redirect = "callback-address"
        app = {
            "id": owner,
            "displayName": "console",
            "web": {"redirectUris": [redirect]},
        }
        with patch.object(
            ENABLE_CONSOLE,
            "az_json",
            return_value=[{"id": owner.upper()}],
        ):
            ENABLE_CONSOLE.verify_registration(app, redirect, {owner})
            for changed in (
                {"passwordCredentials": [{}]},
                {"keyCredentials": [{}]},
                {"web": {"redirectUris": [redirect, "other-address"]}},
            ):
                with self.assertRaises(ENABLE_CONSOLE.EnableError):
                    ENABLE_CONSOLE.verify_registration(
                        {**app, **changed},
                        redirect,
                        {owner},
                    )
            with self.assertRaises(ENABLE_CONSOLE.EnableError):
                ENABLE_CONSOLE.verify_registration(app, redirect, set())

    def test_console_is_found_only_by_its_own_name_tags_and_identity(
        self,
    ) -> None:
        principal = "b" * 8 + ("-" + "b" * 4) * 3 + "-" + "b" * 12
        tags = {"product": "augur", "worker": "Console"}

        def lookup(identity: str, host: str):
            responses = [
                [{"name": "func-augur-console-x", "tags": tags}],
                {
                    "properties": {"defaultHostName": host},
                    "identity": {
                        "userAssignedIdentities": {
                            f"/identities/{identity}": {
                                "principalId": principal
                            }
                        }
                    },
                },
            ]
            with patch.object(
                ENABLE_CONSOLE,
                "az_json",
                side_effect=responses,
            ):
                return ENABLE_CONSOLE.find_console("group")

        self.assertEqual(
            lookup("id-augur-console-x", "func-augur-console-x.example.net"),
            {
                "consoleHostName": "func-augur-console-x.example.net",
                "consoleIdentityPrincipalId": principal,
            },
        )
        for identity, host in (
            ("id-augur-hands-x", "func-augur-console-x.example.net"),
            ("id-augur-console-x", "other.example.net"),
            ("id-augur-console-x", "func-augur-console-x.example.net&calc"),
        ):
            with self.assertRaises(ENABLE_CONSOLE.EnableError):
                lookup(identity, host)


class WorkbookTests(unittest.TestCase):
    def test_workbook_reads_telemetry_without_granting_anything(self) -> None:
        self.assertNotIn("Microsoft.Authorization", WORKBOOK_TEMPLATE)
        self.assertIn(
            "loadTextContent('workbooks/operations.workbook.json')",
            WORKBOOK_TEMPLATE,
        )
        self.assertIn("__WORKSPACE_ID__", WORKBOOK_TEXT)
        self.assertIn("__EVENT_GRID_TOPIC_ID__", WORKBOOK_TEXT)

    def test_workbook_items_are_unique_and_queries_are_read_only(self) -> None:
        document = json.loads(WORKBOOK_TEXT)
        self.assertEqual(document["version"], "Notebook/1.0")
        names = [item["name"] for item in document["items"]]
        self.assertEqual(len(names), len(set(names)))
        queries = [
            item["content"]["query"]
            for item in document["items"]
            if "query" in item.get("content", {})
        ]
        self.assertGreaterEqual(len(queries), 8)
        for query in queries:
            self.assertTrue(query.strip())
            self.assertIsNone(
                re.search(r"(?m)^\s*\.(set|append|drop|ingest|alter)\b", query)
            )


if __name__ == "__main__":
    unittest.main()
