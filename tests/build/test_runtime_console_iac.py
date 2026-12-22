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

from tools.ci.runtime_pipeline import AUGUR_WORKERS, HERALD_WORKERS  # noqa: E402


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
# Built from parts so the repository scan does not take test data for a real
# e-mail address.
AT = chr(64)


def arguments_for(**overrides: object):
    values: dict[str, object] = {
        "product": "herald",
        "resource_group": "rg-first",
        "allow": [],
        "allow_group": [],
        "mail_domain": [],
        "teams_host": [],
        "notifier_principal_id": None,
        "app_name": None,
        "enable_simulation": False,
        "enable_autopilot": False,
        "rule_allowance_usd": 5,
        "approver": [],
    }
    values.update(overrides)
    return ENABLE_CONSOLE.argparse.Namespace(**values)
CONSOLE = (ROOT / "iac/runtime/console.bicep").read_text(encoding="utf-8")
WORKBOOK_TEMPLATE = (
    ROOT / "iac/runtime/workbook.bicep"
).read_text(encoding="utf-8")
WORKBOOK_FILES = {
    "augur": ROOT / "iac/runtime/workbooks/augur.workbook.json",
    "herald": ROOT / "iac/runtime/workbooks/herald.workbook.json",
}
EXPECTED_ROLES = {
    "consoleStorageBlobRole": (
        "consoleStorageAccount",
        "storageBlobDataOwnerRoleId",
    ),
    "containerReaderRoles": (
        "readContainers[index]",
        "storageBlobDataReaderRoleId",
    ),
    "queueReaderRoles": (
        "productQueues[index]",
        "queueMetadataReaderRole",
    ),
    "poisonQueueReaderRoles": (
        "poisonQueues[index]",
        "queueMetadataReaderRole",
    ),
    "queueSenderRoles": (
        "sendQueues[index]",
        "storageQueueDataMessageSenderRoleId",
    ),
    "consoleTelemetryRole": (
        "applicationInsightsComponent",
        "monitoringMetricsPublisherRoleId",
    ),
}
UUID = re.compile(
    r"(?<![0-9a-f])[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-"
    r"[89ab][0-9a-f]{3}-[0-9a-f]{12}(?![0-9a-f])",
    re.IGNORECASE,
)


def profile_block(product: str) -> str:
    match = re.search(
        rf"^  {product}: \{{\n(?P<body>.*?)^  \}}\n",
        CONSOLE,
        re.MULTILINE | re.DOTALL,
    )
    assert match is not None, product
    return match.group("body")


def profile_list(product: str, key: str) -> list[str]:
    match = re.search(
        rf"^    {key}: \[(?P<items>.*?)\]",
        profile_block(product),
        re.MULTILINE | re.DOTALL,
    )
    assert match is not None, (product, key)
    return re.findall(r"'([^']+)'", match.group("items"))


def role_assignments() -> dict[str, tuple[str, str]]:
    assignments: dict[str, tuple[str, str]] = {}
    for block in re.split(
        r"(?m)^(?=(?:resource|module|output|var|param) )",
        CONSOLE,
    ):
        header = re.match(
            r"resource (\w+) "
            r"'Microsoft\.Authorization/roleAssignments@[^']+' = ",
            block,
        )
        if header is None:
            continue
        scope = re.search(r"^\s*scope: (.+)$", block, re.MULTILINE)
        # A built-in role is looked up by its parameter; the console's own
        # custom role is referenced through the resource that declares it.
        role = re.search(
            r"roleDefinitionId: (?:subscriptionResourceId\("
            r"'Microsoft\.Authorization/roleDefinitions', (\w+)\)"
            r"|(\w+)\.id)\s*$",
            block,
            re.MULTILINE,
        )
        assert scope is not None and role is not None, header.group(1)
        assignments[header.group(1)] = (
            scope.group(1).strip(),
            role.group(1) or role.group(2),
        )
    return assignments


class ConsoleInfrastructureTests(unittest.TestCase):
    def test_each_console_is_granted_only_its_own_products_resources(
        self,
    ) -> None:
        self.assertEqual(role_assignments(), EXPECTED_ROLES)
        self.assertEqual(profile_list("augur", "readContainers"), ["augur-drafts"])
        self.assertEqual(
            profile_list("augur", "queues"),
            ["herald-events", "augur-monitoring-candidates"],
        )
        self.assertEqual(
            profile_list("augur", "approvalReadContainers"),
            ["augur-proposals"],
        )
        self.assertEqual(
            profile_list("augur", "approvalSendQueues"),
            ["augur-approved-operations", "augur-reconcile", "augur-notifier-requests"],
        )
        self.assertEqual(
            profile_list("augur", "simulationQueues"),
            ["herald-events"],
        )
        self.assertEqual(
            profile_list("herald", "readContainers"),
            ["herald-archive", "herald-registry"],
        )
        self.assertEqual(
            profile_list("herald", "queues"),
            ["raw-events", "herald-ingest", "herald-canonical"],
        )
        self.assertEqual(profile_list("herald", "approvalReadContainers"), [])
        self.assertEqual(profile_list("herald", "approvalSendQueues"), [])
        self.assertEqual(profile_list("herald", "simulationQueues"), [])
        for product in ("augur", "herald"):
            self.assertEqual(
                profile_list(product, "poisonQueues"),
                [f"{name}-poison" for name in profile_list(product, "queues")],
            )

    def test_neither_console_can_reach_the_other_products_data(self) -> None:
        augur = profile_block("augur")
        herald = profile_block("herald")
        # herald-events is Augur's own inbound queue, in Augur's storage.
        for forbidden in ("stherald", "herald-archive", "herald-registry", "appi-herald"):
            self.assertNotIn(forbidden, augur)
        self.assertNotIn("augur", herald.lower())
        self.assertIn("productStorageName: 'staugur${suffix}'", augur)
        self.assertIn("productStorageName: 'stherald${suffix}'", herald)
        self.assertNotIn("scope: productStorage", CONSOLE)
        self.assertNotIn("scope: resourceGroup", CONSOLE)
        self.assertNotIn("scope: subscription", CONSOLE)
        self.assertNotIn("scope: augurStorage", CONSOLE)
        self.assertNotIn("scope: heraldStorage", CONSOLE)

    def test_product_settings_never_name_the_other_product(self) -> None:
        match = re.search(
            r"var productSettings = product == 'augur'\n"
            r"  \? union\(\n      \{\n(?P<augur>.*?)\n      \},\n"
            r"      approvalSettings\n    \)\n"
            r"  : \{\n(?P<herald>.*?)\n    \}\n",
            CONSOLE,
            re.DOTALL,
        )
        self.assertIsNotNone(match)
        assert match is not None
        augur, herald = match.group("augur"), match.group("herald")
        self.assertIn("Console__AugurBlobServiceUri", augur)
        self.assertIn("Console__SimulationEnabled", augur)
        self.assertNotIn("Herald", augur)
        approvals = re.search(
            r"var approvalSettings = approvalsOn\n  \? \{\n(?P<body>.*?)\n    \}\n  : \{\}\n",
            CONSOLE,
            re.DOTALL,
        )
        self.assertIsNotNone(approvals)
        assert approvals is not None
        self.assertEqual(
            re.findall(r"^      (\w+):", approvals.group("body"), re.MULTILINE),
            [
                "Console__RulesResourceGroupId",
                "Console__EnrolledResourceGroupIds",
                "Console__RuleAllowanceMicrosUsd",
                "Console__ApproverObjectIds",
                "Console__EntraTenantId",
                "Console__EntraClientId",
                "Console__PublicHostName",
                "Console__EntraAuthority",
                "Console__ArmEndpoint",
                "Console__AllowedMailDomains",
                "Console__TeamsHosts",
                "Console__NotifierPrincipalId",
            ],
        )
        self.assertNotIn("Herald", approvals.group("body"))
        self.assertIn("Console__HeraldBlobServiceUri", herald)
        self.assertNotIn("Augur", herald)
        self.assertNotIn("Simulation", herald)

    def test_simulation_is_off_unless_the_deployment_turns_it_on(self) -> None:
        self.assertIn("param simulationEnabled bool = false", CONSOLE)

    def test_approvals_are_augur_only_and_off_unless_turned_on(self) -> None:
        self.assertIn("param autopilotEnabled bool = false", CONSOLE)
        self.assertIn(
            "var approvalsOn = autopilotEnabled && product == 'augur'",
            CONSOLE,
        )
        self.assertIn(
            "var readContainerNames = concat(profile.readContainers, "
            "approvalsOn ? profile.approvalReadContainers : [])",
            CONSOLE,
        )
        # The owner's decisions live in the console's own storage, and only
        # when the feature is on.
        self.assertIn(
            "var decisionContainerNames = approvalsOn ? [\n"
            "  'augur-requests'\n"
            "  'augur-scopes'\n"
            "  'augur-approvals'\n"
            "  'augur-outcomes'\n"
            "  'augur-routes'\n"
            "  'augur-notifications'\n"
            "] : []",
            CONSOLE,
        )
        self.assertIn(
            "containers: concat(baseConsoleContainers, decisionContainers)",
            CONSOLE,
        )
        # Nothing here grants the executor or Brain anything: that is declared
        # in one place, autopilot-access.bicep.
        for other in ("handsIdentity", "runtimeIdentity", "ContributorRoleId"):
            self.assertNotIn(other, CONSOLE)

    def test_the_sender_grant_exists_only_while_a_feature_that_needs_it_is_on(
        self,
    ) -> None:
        self.assertIn(
            "var sendQueueNames = concat(approvalsOn ? profile.approvalSendQueues : [], "
            "simulationEnabled ? profile.simulationQueues : [])",
            CONSOLE,
        )
        block = re.search(
            r"resource queueSenderRoles .*?\n\]\n",
            CONSOLE,
            re.DOTALL,
        )
        self.assertIsNotNone(block)
        assert block is not None
        self.assertIn("range(0, length(sendQueueNames))", block.group(0))

    def test_queue_access_is_limited_to_reading_queue_properties(self) -> None:
        # The built-in queue reader can also peek at message bodies, which for
        # a failed message can predate sanitization. Counts need only this.
        self.assertNotIn("storageQueueDataReaderRoleId", CONSOLE)
        self.assertEqual(
            re.findall(
                r"resource (\w+) 'Microsoft\.Authorization/roleDefinitions@",
                CONSOLE,
            ),
            ["queueMetadataReaderRole"],
        )
        block = re.search(
            r"resource queueMetadataReaderRole .*?\n\}\n",
            CONSOLE,
            re.DOTALL,
        )
        self.assertIsNotNone(block)
        assert block is not None
        permissions = {
            key: re.findall(
                r"'([^']+)'",
                re.search(
                    rf"\b{key}: \[(?P<items>.*?)\]",
                    block.group(0),
                    re.DOTALL,
                ).group("items"),
            )
            for key in ("actions", "notActions", "dataActions", "notDataActions")
        }
        # Reading queue properties is a control-plane action; every message
        # data action (peek, receive, add, delete) must stay out.
        self.assertEqual(
            permissions,
            {
                "actions": [
                    "Microsoft.Storage/storageAccounts/queueServices/queues/read"
                ],
                "notActions": [],
                "dataActions": [],
                "notDataActions": [],
            },
        )
        self.assertNotIn("messages", block.group(0).split("permissions:")[1])
        self.assertIn("type: 'CustomRole'", block.group(0))
        self.assertRegex(
            block.group(0),
            r"assignableScopes: \[\n\s+resourceGroup\(\)\.id\n\s+\]",
        )

    def test_every_declared_role_is_reported_for_the_enable_script(
        self,
    ) -> None:
        loops = re.findall(
            r"output (\w+) array = \[for index in range\(0, length\(([\w.]+)\)\): "
            r"(\w+)\[index\]\.id\]",
            CONSOLE,
        )
        self.assertEqual(
            loops,
            [
                (
                    "containerReaderRoleIds",
                    "readContainerNames",
                    "containerReaderRoles",
                ),
                ("queueReaderRoleIds", "profile.queues", "queueReaderRoles"),
                (
                    "poisonQueueReaderRoleIds",
                    "profile.poisonQueues",
                    "poisonQueueReaderRoles",
                ),
                ("queueSenderRoleIds", "sendQueueNames", "queueSenderRoles"),
            ],
        )
        singles = re.search(
            r"output singleRoleIds array = \[(?P<items>.*?)\]",
            CONSOLE,
            re.DOTALL,
        )
        self.assertIsNotNone(singles)
        assert singles is not None
        single_names = set(re.findall(r"(\w+)\.id", singles.group("items")))
        self.assertEqual(
            single_names,
            {"consoleStorageBlobRole", "consoleTelemetryRole"},
        )
        # The script keeps exactly what these outputs list, so every role
        # assignment must be covered and every output must be read.
        self.assertEqual(
            set(role_assignments()),
            single_names | {resource for _, _, resource in loops},
        )
        self.assertEqual(
            ENABLE_CONSOLE.ROLE_OUTPUTS,
            ("singleRoleIds", *(name for name, _, _ in loops)),
        )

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
        self.assertEqual(CONSOLE.count("userAssignedResourceIds"), 1)
        self.assertIn("consoleIdentity.id", CONSOLE)

    def test_console_storage_is_identity_only_and_private(self) -> None:
        self.assertEqual(CONSOLE.count("allowSharedKeyAccess: false"), 1)
        self.assertEqual(CONSOLE.count("publicNetworkAccess: 'Disabled'"), 1)
        self.assertIn("defaultAction: 'Deny'", CONSOLE)
        self.assertEqual(CONSOLE.count("service: 'blob'"), 1)
        for service in ("queue", "table", "file"):
            self.assertNotIn(f"service: '{service}'", CONSOLE)
        self.assertIn(
            "AzureWebJobsStorage__credential: 'managedidentity'",
            CONSOLE,
        )
        self.assertEqual(
            len(
                {
                    profile_name
                    for profile_name in re.findall(
                        r"^    consoleStorageName: '([^']+)'$",
                        CONSOLE,
                        re.MULTILINE,
                    )
                }
            ),
            2,
        )

    def test_console_authentication_fails_closed(self) -> None:
        self.assertIn(
            "!empty(entraTenantId) && !empty(entraClientId) "
            "&& !empty(allowedObjectIds)",
            CONSOLE,
        )
        self.assertIn("requireAuthentication: true", CONSOLE)
        self.assertIn("unauthenticatedClientAction: 'RedirectToLoginPage'", CONSOLE)
        self.assertIn("identities: split(allowedObjectIds, ',')", CONSOLE)
        self.assertIn("groups: split(allowedGroupObjectIds, ',')", CONSOLE)
        self.assertIn("allowedPrincipals: allowedPrincipals", CONSOLE)
        self.assertRegex(
            CONSOLE,
            r"var allowedPrincipals = empty\(allowedGroupObjectIds\)\n\s+\? \{\n\s+identities:",
        )
        self.assertNotIn("groups: []", CONSOLE)
        self.assertIn("requireHttps: true", CONSOLE)
        self.assertIn("httpsOnly: true", CONSOLE)
        self.assertRegex(
            CONSOLE,
            r"tokenStore: \{\n\s+enabled: false\n",
        )
        self.assertIn("Console__AllowedObjectIds: allowedAll", CONSOLE)
        self.assertIn(
            "clientSecretSettingName: 'OVERRIDE_USE_MI_FIC_ASSERTION_CLIENTID'",
            CONSOLE,
        )
        self.assertIn("allowedAudiences: [\n            entraClientId\n          ]", CONSOLE)
        self.assertNotRegex(CONSOLE, r"(?i)clientSecret(Value)?:")
        for credential in ("ftp", "scm"):
            self.assertRegex(
                CONSOLE,
                rf"name: '{credential}'\n\s+allow: false",
            )

    def test_each_console_is_its_own_tagged_flex_app(self) -> None:
        self.assertIn(("Console", Path("src/Console/Console.csproj")), AUGUR_WORKERS)
        self.assertIn(("Console", Path("src/Console/Console.csproj")), HERALD_WORKERS)
        self.assertIn("product: product", CONSOLE)
        self.assertIn("worker: 'Console'", CONSOLE)
        self.assertIn("var consoleAppName = 'func-${product}-console-${suffix}'", CONSOLE)
        self.assertIn("var consoleIdentityName = 'id-${product}-console-${suffix}'", CONSOLE)
        self.assertIn("name: 'FC1'", CONSOLE)
        self.assertIn("maximumInstanceCount: 2", CONSOLE)
        self.assertEqual(CONSOLE.count("Microsoft.Web/serverfarms@"), 1)

    def test_each_console_links_only_to_its_own_workbook(self) -> None:
        for product, seed in (
            ("augur", "augur-operations-workbook"),
            ("herald", "herald-operations-workbook"),
        ):
            self.assertIn(f"workbookSeed: '{seed}'", CONSOLE)
            self.assertIn(f"seed: '{seed}'", WORKBOOK_TEMPLATE)
        self.assertIn(
            "guid(resourceGroup().id, profile.workbookSeed)",
            CONSOLE,
        )
        self.assertIn("guid(resourceGroup().id, profile.seed)", WORKBOOK_TEMPLATE)

    def test_templates_contain_no_environment_identifiers(self) -> None:
        texts = [CONSOLE, WORKBOOK_TEMPLATE]
        texts += [path.read_text(encoding="utf-8") for path in WORKBOOK_FILES.values()]
        for text in texts:
            self.assertIsNone(UUID.search(text))
            self.assertIsNone(
                re.search(r"/subscriptions/[0-9a-f]{8,}", text, re.IGNORECASE)
            )


class WorkbookTests(unittest.TestCase):
    def documents(self) -> dict[str, dict]:
        return {
            product: json.loads(path.read_text(encoding="utf-8"))
            for product, path in WORKBOOK_FILES.items()
        }

    @classmethod
    def flatten(cls, items: list[dict]) -> list[dict]:
        found: list[dict] = []
        for item in items:
            found.append(item)
            if item.get("type") == 12:
                found.extend(cls.flatten(item["content"]["items"]))
        return found

    def named(self, product: str) -> dict[str, dict]:
        return {
            item["name"]: item
            for item in self.flatten(self.documents()[product]["items"])
        }

    def test_each_workbook_reads_only_its_own_products_telemetry(self) -> None:
        for product, document in self.documents().items():
            text = json.dumps(document)
            other = "herald" if product == "augur" else "augur"
            self.assertNotIn("__WORKSPACE_ID__", text)
            self.assertNotIn("microsoft.operationalinsights", text)
            self.assertIn("__COMPONENT_ID__", text)
            self.assertNotIn(f"func-{other}", text)
            self.assertNotIn(f"tags.product) == '{other}'", text)
            self.assertIn(f"tags.product) == '{product}'", text)
            for query in self.queries(document):
                self.assertNotRegex(query, r"\bApp(Requests|Traces|Exceptions)\b")
        self.assertIn("__EVENT_GRID_TOPIC_ID__", json.dumps(self.documents()["herald"]))
        self.assertNotIn("__EVENT_GRID_TOPIC_ID__", json.dumps(self.documents()["augur"]))

    def test_herald_counts_a_refusal_from_its_log_line_and_not_as_a_failed_run(
        self,
    ) -> None:
        items = self.named("herald")
        line = "message startswith 'Rejected Event Grid input:' and message has ', shape '"
        # The host writes every log line a second time as a console row that has
        # no operation, so a refusal is counted from the intake function's row.
        counted = f"operation_Name == 'ResourceGroupEventGrid' and {line}"
        tiles = items["tiles"]["content"]["query"]
        self.assertIn(counted, tiles)
        self.assertNotRegex(tiles, r"rejected = toscalar\(requests")
        rejections = items["rejections"]["content"]["query"]
        self.assertIn(counted, rejections)
        # The grid shows a value that starts with /subscriptions/ as the name of
        # a resource, which would turn a shape into "{name}/{name}/{name}".
        self.assertIn("Shape = trim_start('/', extract(", rejections)
        self.assertNotIn("EventGridInputException", rejections)
        self.assertIn(
            f"not({line})",
            items["parked"]["content"]["query"],
        )
        for name in ("rejection-reasons", "rejection-operations", "rejections-over-time"):
            self.assertIn(counted, items[name]["content"]["query"], name)

    def test_every_log_line_is_counted_once(self) -> None:
        # Each line a function writes also reaches the console as a second row
        # that has no operation, so a query that counts those lines keeps only
        # the row of the function. The queue processor's own lines have no
        # operation and appear once, so they must not be filtered that way.
        queue_line = "message has 'Moving message to queue'"
        for product, document in self.documents().items():
            for item in self.flatten(document["items"]):
                query = item.get("content", {}).get("query", "")
                label = (product, item["name"])
                self.assertNotRegex(
                    query,
                    r"operation_Name != '' and " + re.escape(queue_line),
                    label,
                )
                for statement in query.split(";\n"):
                    if not re.search(r"\btraces\b", statement):
                        continue
                    if "operation_Name != ''" in statement or "operation_Name == '" in statement:
                        continue
                    self.assertIn(queue_line, statement, label)
                    self.assertNotIn("startswith", statement, label)

    def test_each_workbook_is_a_set_of_tabs_that_all_lead_somewhere(self) -> None:
        for product, document in self.documents().items():
            top = document["items"]
            parameters = next(item for item in top if item["type"] == 9)
            tab = next(
                parameter
                for parameter in parameters["content"]["parameters"]
                if parameter["name"] == "Tab"
            )
            links = next(item for item in top if item["type"] == 11)
            self.assertEqual(links["content"]["style"], "tabs")
            keys = [link["subTarget"] for link in links["content"]["links"]]
            self.assertEqual(len(keys), len(set(keys)), product)
            self.assertIn(tab["value"], keys)
            for link in links["content"]["links"]:
                self.assertEqual(link["linkTarget"], "parameter")
                self.assertEqual(link["cellValue"], "Tab")
                self.assertTrue(link["linkLabel"].strip())
            shown = [
                item["conditionalVisibility"]["value"]
                for item in top
                if item["type"] == 12
            ]
            # One group per tab, and nothing but the groups is hidden by a tab.
            self.assertEqual(sorted(shown), sorted(keys), product)
            for item in top:
                if item["type"] == 12:
                    condition = item["conditionalVisibility"]
                    self.assertEqual(condition["parameterName"], "Tab")
                    self.assertEqual(condition["comparison"], "isEqualTo")
            # The status line answers the first question on the first tab.
            first = next(
                item
                for item in top
                if item["type"] == 12
                and item["conditionalVisibility"]["value"] == tab["value"]
            )
            self.assertEqual(first["content"]["items"][0]["name"], "status")
            self.assertEqual(self.named(product)["status"]["content"]["gridSettings"]["rowLimit"], 1)

    def test_workbook_template_grants_nothing_and_binds_the_component(self) -> None:
        self.assertNotIn("Microsoft.Authorization", WORKBOOK_TEMPLATE)
        self.assertIn("sourceId: componentId", WORKBOOK_TEMPLATE)
        self.assertIn("'__COMPONENT_ID__'", WORKBOOK_TEMPLATE)
        self.assertIn("loadTextContent('workbooks/herald.workbook.json')", WORKBOOK_TEMPLATE)
        self.assertIn("loadTextContent('workbooks/augur.workbook.json')", WORKBOOK_TEMPLATE)

    def test_inventory_is_limited_to_the_deployment_resource_group(self) -> None:
        self.assertIn("'__RESOURCE_GROUP__'", WORKBOOK_TEMPLATE)
        self.assertIn("resourceGroup().name", WORKBOOK_TEMPLATE)
        for product in WORKBOOK_FILES:
            query = self.named(product)["inventory"]["content"]["query"]
            self.assertIn("where resourceGroup =~ '__RESOURCE_GROUP__'", query)
            self.assertIn(f"tostring(tags.product) == '{product}'", query)

    def test_workbook_items_are_unique_and_queries_are_read_only(self) -> None:
        for product, document in self.documents().items():
            self.assertEqual(document["version"], "Notebook/1.0")
            names = [item["name"] for item in self.flatten(document["items"])]
            self.assertEqual(len(names), len(set(names)), product)
            queries = self.queries(document)
            self.assertGreaterEqual(len(queries), 7)
            for query in queries:
                self.assertTrue(query.strip())
                self.assertIsNone(
                    re.search(r"(?m)^\s*\.(set|append|drop|ingest|alter)\b", query)
                )

    @classmethod
    def queries(cls, document: dict) -> list[str]:
        return [
            item["content"]["query"]
            for item in cls.flatten(document["items"])
            if "query" in item.get("content", {})
        ]


class EnableConsoleScriptTests(unittest.TestCase):
    def test_script_supplies_every_role_parameter_of_the_template(
        self,
    ) -> None:
        declared = set(
            re.findall(r"^param (\w+RoleId) string$", CONSOLE, re.MULTILINE)
        )
        self.assertEqual(set(ENABLE_CONSOLE.ROLE_PARAMETERS), declared)

    def test_script_covers_exactly_the_products_the_template_allows(self) -> None:
        match = re.search(
            r"@allowed\(\[\n  'augur'\n  'herald'\n\]\)",
            CONSOLE,
        )
        self.assertIsNotNone(match)
        self.assertEqual(sorted(ENABLE_CONSOLE.PRODUCTS), ["augur", "herald"])
        self.assertNotEqual(
            ENABLE_CONSOLE.PRODUCTS["augur"]["app_name"],
            ENABLE_CONSOLE.PRODUCTS["herald"]["app_name"],
        )

    def test_every_person_must_resolve_to_a_user_and_is_listed_once(
        self,
    ) -> None:
        person = "a" * 8 + ("-" + "a" * 4) * 3 + "-" + "a" * 12
        other = "b" * 8 + ("-" + "b" * 4) * 3 + "-" + "b" * 12
        with patch.object(ENABLE_CONSOLE, "az", return_value=person) as az:
            self.assertEqual(ENABLE_CONSOLE.resolve_people([]), [])
            self.assertEqual(
                ENABLE_CONSOLE.resolve_people([person.upper(), person]),
                [person],
            )
            # A bare identifier is looked up too: it might be a group.
            self.assertEqual(az.call_args.args[:3], ("ad", "user", "show"))
        with patch.object(ENABLE_CONSOLE, "az", side_effect=[person, other]):
            self.assertEqual(
                ENABLE_CONSOLE.resolve_people([person, "user" + AT + "example.net"]),
                [person, other],
            )
        with patch.object(ENABLE_CONSOLE, "az", return_value="not found"):
            with self.assertRaises(ENABLE_CONSOLE.EnableError):
                ENABLE_CONSOLE.resolve_people(["unknown" + AT + "example.net"])

    def test_operator_input_cannot_carry_shell_syntax_to_the_azure_cli(
        self,
    ) -> None:
        dangerous = (
            "a&calc",
            "a|b",
            "a^b",
            "a%PATH%b",
            'a"b',
            "a!b",
            "(a)",
            "a<b",
            "a>b",
            "a b",
            "a;b",
            "a,b",
            "a`b",
            "$(a)",
            "",
        )
        person = "a" * 8 + ("-" + "a" * 4) * 3 + "-" + "a" * 12
        for pattern in (
            ENABLE_CONSOLE.RESOURCE_GROUP,
            ENABLE_CONSOLE.APP_NAME,
            ENABLE_CONSOLE.PERSON,
        ):
            for value in dangerous:
                self.assertIsNone(pattern.fullmatch(value), (pattern, value))
        for value in ("rg-first_1.test", "a" * 90):
            self.assertIsNotNone(ENABLE_CONSOLE.RESOURCE_GROUP.fullmatch(value))
        self.assertIsNone(ENABLE_CONSOLE.RESOURCE_GROUP.fullmatch("a" * 91))
        for value in (
            person,
            "first.last+tag" + AT + "example.net",
            "guest_example.net#EXT#" + AT + "tenant.example.net",
        ):
            self.assertIsNotNone(ENABLE_CONSOLE.PERSON.fullmatch(value), value)
        with patch.object(ENABLE_CONSOLE, "az") as az:
            with self.assertRaises(ENABLE_CONSOLE.EnableError):
                ENABLE_CONSOLE.resolve_people(["a&calc" + AT + "example.net"])
            az.assert_not_called()
        for arguments in (
            ["--product", "augur", "--resource-group", "g&calc"],
            ["--product", "augur", "--resource-group", "g", "--allow", "a|b"],
            ["--product", "augur", "--resource-group", "g", "--app-name", "a b"],
        ):
            with self.assertRaises(SystemExit):
                ENABLE_CONSOLE.main(arguments)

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
            ENABLE_CONSOLE.verify_registration(app, [redirect], {owner}, False)
            for changed in (
                {"passwordCredentials": [{}]},
                {"keyCredentials": [{}]},
                {"identifierUris": ["api-address"]},
                {"web": {"redirectUris": [redirect, "other-address"]}},
                {"spa": {"redirectUris": ["single-page-address"]}},
                {"publicClient": {"redirectUris": ["native-address"]}},
                {"requiredResourceAccess": [{"resourceAppId": "some-other-api"}]},
                {"requiredResourceAccess": [{"resourceAppId": ENABLE_CONSOLE.ARM_APPLICATION}]},
                # A group claim that carries names would never match a route.
                {"optionalClaims": {"idToken": [{"name": "groups", "additionalProperties": ["sam_account_name"]}]}},
            ):
                with self.assertRaises(ENABLE_CONSOLE.EnableError):
                    ENABLE_CONSOLE.verify_registration(
                        {**app, **changed},
                        [redirect],
                        {owner},
                        False,
                    )
            ENABLE_CONSOLE.verify_registration(
                {**app, "optionalClaims": {"idToken": [{"name": "groups"}]}},
                [redirect],
                {owner},
                False,
            )
            with self.assertRaises(ENABLE_CONSOLE.EnableError):
                ENABLE_CONSOLE.verify_registration(app, [redirect], set(), False)
            # An approval-capable registration may carry the one return
            # address and the one Azure permission, and nothing else.
            both = [redirect, "return-address"]
            ENABLE_CONSOLE.verify_registration(
                {
                    **app,
                    "web": {"redirectUris": both},
                    "requiredResourceAccess": [{"resourceAppId": ENABLE_CONSOLE.ARM_APPLICATION.upper()}],
                },
                both,
                {owner},
                True,
            )

    def test_the_registration_asks_only_for_the_return_address_and_one_azure_permission(
        self,
    ) -> None:
        owner = "a" * 8 + ("-" + "a" * 4) * 3 + "-" + "a" * 12
        client = "c" * 8 + ("-" + "c" * 4) * 3 + "-" + "c" * 12
        permission = "9" * 8 + ("-" + "9" * 4) * 3 + "-" + "9" * 12
        redirects = ["login-address", "return-address"]
        existing = {
            "id": owner,
            "appId": client,
            "displayName": "console",
            "web": {"redirectUris": ["login-address"], "implicitGrantSettings": {"enableIdTokenIssuance": True}},
        }
        patches: list[tuple[str, str, dict]] = []

        def fake_graph(method: str, path: str, body=None):
            patches.append((method, path, body))

        with patch.object(
            ENABLE_CONSOLE,
            "az_json",
            side_effect=[[existing], [{"id": owner}]],
        ), patch.object(ENABLE_CONSOLE, "graph", side_effect=fake_graph):
            ENABLE_CONSOLE.ensure_application("console", redirects, {owner}, True, permission)
        (method, path, body), = patches
        self.assertEqual((method, path), ("PATCH", f"/applications/{owner}"))
        self.assertEqual(body["web"]["redirectUris"], redirects)
        self.assertEqual(body["groupMembershipClaims"], "ApplicationGroup")
        self.assertEqual(
            body["requiredResourceAccess"],
            [
                {
                    "resourceAppId": ENABLE_CONSOLE.ARM_APPLICATION,
                    "resourceAccess": [{"id": permission, "type": "Scope"}],
                }
            ],
        )
        # A console that cannot approve never asks Azure for anything, and a
        # registration that already looks that way is left as it is.
        patches.clear()
        with patch.object(
            ENABLE_CONSOLE,
            "az_json",
            side_effect=[[existing], [{"id": owner}]],
        ), patch.object(ENABLE_CONSOLE, "graph", side_effect=fake_graph):
            ENABLE_CONSOLE.ensure_application("console", ["login-address"], {owner}, False, None)
        self.assertEqual(patches, [])

    def test_administrator_consent_is_created_once_and_never_widened(self) -> None:
        client = "c" * 8 + ("-" + "c" * 4) * 3 + "-" + "c" * 12
        arm = "d" * 8 + ("-" + "d" * 4) * 3 + "-" + "d" * 12
        grant = "e" * 8 + ("-" + "e" * 4) * 3 + "-" + "e" * 12
        calls: list[tuple[str, str, object]] = []

        def graph_with(value: list[dict]):
            def fake(method: str, path: str, body=None):
                calls.append((method, path, body))
                return {"value": value} if method == "GET" else None

            return fake

        with patch.object(ENABLE_CONSOLE, "graph", side_effect=graph_with([])):
            ENABLE_CONSOLE.ensure_arm_consent(client, arm)
        self.assertEqual(
            calls[-1],
            (
                "POST",
                "/oauth2PermissionGrants",
                {
                    "clientId": client,
                    "consentType": "AllPrincipals",
                    "resourceId": arm,
                    "scope": "user_impersonation",
                },
            ),
        )
        calls.clear()
        present = {"id": grant, "resourceId": arm, "consentType": "AllPrincipals", "scope": "user_impersonation"}
        with patch.object(ENABLE_CONSOLE, "graph", side_effect=graph_with([present])):
            ENABLE_CONSOLE.ensure_arm_consent(client, arm)
        self.assertEqual([call[0] for call in calls], ["GET"])
        calls.clear()
        other = {**present, "scope": "other_scope"}
        with patch.object(ENABLE_CONSOLE, "graph", side_effect=graph_with([other])):
            ENABLE_CONSOLE.ensure_arm_consent(client, arm)
        self.assertEqual(
            calls[-1],
            ("PATCH", f"/oauth2PermissionGrants/{grant}", {"scope": "other_scope user_impersonation"}),
        )
        # A grant for some other person or another resource is not this one.
        calls.clear()
        elsewhere = {**present, "consentType": "Principal"}
        with patch.object(ENABLE_CONSOLE, "graph", side_effect=graph_with([elsewhere])):
            ENABLE_CONSOLE.ensure_arm_consent(client, arm)
        self.assertEqual(calls[-1][0], "POST")
        # Microsoft Graph names a consent with an opaque string, which is
        # used as it is, and an identifier that could carry more is refused.
        calls.clear()
        opaque = {**present, "id": "Y29uc2VudC1ncmFudC1pZA", "scope": "other_scope"}
        with patch.object(ENABLE_CONSOLE, "graph", side_effect=graph_with([opaque])):
            ENABLE_CONSOLE.ensure_arm_consent(client, arm)
        self.assertEqual(
            calls[-1],
            ("PATCH", "/oauth2PermissionGrants/Y29uc2VudC1ncmFudC1pZA", {"scope": "other_scope user_impersonation"}),
        )
        unsafe = {**present, "id": "bad id; calc", "scope": "other_scope"}
        with patch.object(ENABLE_CONSOLE, "graph", side_effect=graph_with([unsafe])):
            with self.assertRaises(ENABLE_CONSOLE.EnableError):
                ENABLE_CONSOLE.ensure_arm_consent(client, arm)

    def test_the_runtime_suffix_comes_from_exactly_one_runtime_network(
        self,
    ) -> None:
        for names, suffix in (
            (["vnet-monitoring-runtime-ab12cd34"], "ab12cd34"),
        ):
            with patch.object(ENABLE_CONSOLE, "az_json", return_value=names):
                self.assertEqual(ENABLE_CONSOLE.runtime_suffix("group"), suffix)
        for names in (
            [],
            ["vnet-monitoring-runtime-ab12cd34", "vnet-monitoring-runtime-ef56gh78"],
            ["vnet-monitoring-runtime-AB12&cd34"],
            ["vnet-monitoring-runtime-short"],
        ):
            with patch.object(ENABLE_CONSOLE, "az_json", return_value=names):
                with self.assertRaises(ENABLE_CONSOLE.EnableError):
                    ENABLE_CONSOLE.runtime_suffix("group")

    def test_a_console_is_found_only_by_its_exact_name_and_identity(
        self,
    ) -> None:
        principal = "b" * 8 + ("-" + "b" * 4) * 3 + "-" + "b" * 12
        suffix = "ab12cd34"

        def lookup(
            product: str,
            site: str,
            tag: str,
            identity: str,
            host: str,
        ):
            responses = [
                [
                    {
                        "name": site,
                        "tags": {"product": tag, "worker": "Console"},
                    }
                ],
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
                return ENABLE_CONSOLE.find_console("group", product, suffix)

        for product in ("augur", "herald"):
            site = f"func-{product}-console-{suffix}"
            self.assertEqual(
                lookup(
                    product,
                    site,
                    product,
                    f"id-{product}-console-{suffix}",
                    f"{site}.example.net",
                ),
                {
                    "consoleHostName": f"{site}.example.net",
                    "consoleIdentityPrincipalId": principal,
                },
            )

        herald_site = f"func-herald-console-{suffix}"
        herald_identity = f"id-herald-console-{suffix}"
        # Neither the other product's console nor a look-alike with another
        # suffix is ever mistaken for this one.
        for other in (
            f"func-augur-console-{suffix}",
            "func-herald-console-other999",
            f"func-herald-console-{suffix}-copy",
        ):
            self.assertIsNone(
                lookup(
                    "herald",
                    other,
                    "herald",
                    herald_identity,
                    f"{other}.example.net",
                )
            )
        for tag, identity, host in (
            ("augur", herald_identity, f"{herald_site}.example.net"),
            ("herald", f"id-augur-console-{suffix}", f"{herald_site}.example.net"),
            ("herald", "id-herald-console-other999", f"{herald_site}.example.net"),
            ("herald", herald_identity, "other.example.net"),
            ("herald", herald_identity, f"{herald_site}.example.net&calc"),
        ):
            with self.assertRaises(ENABLE_CONSOLE.EnableError):
                lookup("herald", herald_site, tag, identity, host)

    def test_the_allow_list_is_complete_users_not_on_it_lose_access(
        self,
    ) -> None:
        keep = "a" * 8 + ("-" + "a" * 4) * 3 + "-" + "a" * 12
        drop = "b" * 8 + ("-" + "b" * 4) * 3 + "-" + "b" * 12
        group = "c" * 8 + ("-" + "c" * 4) * 3 + "-" + "c" * 12
        extra = "e" * 8 + ("-" + "e" * 4) * 3 + "-" + "e" * 12
        principal = "d" * 8 + ("-" + "d" * 4) * 3 + "-" + "d" * 12
        default = ENABLE_CONSOLE.DEFAULT_ACCESS_ROLE
        other_role = "f" * 8 + ("-" + "f" * 4) * 3 + "-" + "f" * 12
        existing = [
            {"id": "keep-assignment-0000", "principalId": keep.upper(), "principalType": "User", "appRoleId": default},
            {"id": "drop-assignment-0000", "principalId": drop, "principalType": "User", "appRoleId": default},
            {"id": "group-assignment-000", "principalId": group, "principalType": "Group", "appRoleId": default},
            {"id": "other-assignment-000", "principalId": extra, "principalType": "User", "appRoleId": other_role},
        ]
        calls: list[tuple[str, str]] = []

        def fake_graph(method: str, path: str, body=None):
            calls.append((method, path))
            return {"value": existing} if method == "GET" else None

        with patch.object(ENABLE_CONSOLE, "graph", side_effect=fake_graph):
            ENABLE_CONSOLE.ensure_assignments(principal, [keep])
        # A person or group holding the default access role that is no longer
        # on the list loses it, so a dropped group cannot go on handing out its
        # claim. Assignments to other app roles are reported and left alone.
        self.assertEqual(
            [call for call in calls if call[0] != "GET"],
            [
                (
                    "DELETE",
                    f"/servicePrincipals/{principal}/appRoleAssignedTo/drop-assignment-0000",
                ),
                (
                    "DELETE",
                    f"/servicePrincipals/{principal}/appRoleAssignedTo/group-assignment-000",
                ),
            ],
        )
        self.assertIn("$top=999", calls[0][1])

        calls.clear()
        with patch.object(ENABLE_CONSOLE, "graph", side_effect=fake_graph):
            ENABLE_CONSOLE.ensure_assignments(principal, [keep], [group])
        self.assertEqual(
            [call for call in calls if call[0] != "GET"],
            [
                (
                    "DELETE",
                    f"/servicePrincipals/{principal}/appRoleAssignedTo/drop-assignment-0000",
                )
            ],
        )

        existing[1]["id"] = "bad id; calc"
        with patch.object(ENABLE_CONSOLE, "graph", side_effect=fake_graph):
            with self.assertRaises(ENABLE_CONSOLE.EnableError):
                ENABLE_CONSOLE.ensure_assignments(principal, [keep])

    def test_a_second_page_of_assignments_stops_the_script_instead_of_guessing(
        self,
    ) -> None:
        principal = "d" * 8 + ("-" + "d" * 4) * 3 + "-" + "d" * 12
        paged = {"value": [], "@odata.nextLink": "next-page"}
        with patch.object(ENABLE_CONSOLE, "graph", return_value=paged) as graph:
            with self.assertRaises(ENABLE_CONSOLE.EnableError):
                ENABLE_CONSOLE.ensure_assignments(principal, [principal])
            self.assertEqual(graph.call_count, 1)

    def test_roles_the_template_no_longer_declares_are_removed_inside_the_group(
        self,
    ) -> None:
        principal = "b" * 8 + ("-" + "b" * 4) * 3 + "-" + "b" * 12
        sub = "1" * 8 + ("-" + "1" * 4) * 3 + "-" + "1" * 12
        guid_a = "a" * 8 + ("-" + "a" * 4) * 3 + "-" + "a" * 12
        guid_b = "c" * 8 + ("-" + "c" * 4) * 3 + "-" + "c" * 12
        guid_c = "d" * 8 + ("-" + "d" * 4) * 3 + "-" + "d" * 12
        group_id = f"/subscriptions/{sub}/resourceGroups/rg-first"
        storage = f"{group_id}/providers/Microsoft.Storage/storageAccounts/stproduct"
        kept = f"{storage}/blobServices/default/containers/kept/providers/Microsoft.Authorization/roleAssignments/{guid_a}"
        stale = f"{storage}/blobServices/default/containers/stale/providers/Microsoft.Authorization/roleAssignments/{guid_b}"
        outside = f"/subscriptions/{sub}/providers/Microsoft.Authorization/roleAssignments/{guid_c}"

        def held(identifier: str, scope: str, role: str) -> dict[str, str]:
            return {"id": identifier, "scope": scope, "roleDefinitionName": role}

        listing = [
            held(kept.upper().replace("/SUBSCRIPTIONS/", "/subscriptions/"), storage, "Declared"),
            held(stale, storage, "Stale"),
            held(outside, f"/subscriptions/{sub}", "Outside"),
        ]
        commands: list[tuple[str, ...]] = []

        def fake_az(*arguments: str) -> str:
            commands.append(arguments)
            return group_id.upper() if arguments[:2] == ("group", "show") else ""

        with patch.object(ENABLE_CONSOLE, "az", side_effect=fake_az), patch.object(
            ENABLE_CONSOLE,
            "az_json",
            return_value=listing,
        ):
            ENABLE_CONSOLE.reconcile_role_assignments("rg-first", principal, [kept])
        deleted = [command for command in commands if command[:3] == ("role", "assignment", "delete")]
        self.assertEqual(deleted, [("role", "assignment", "delete", "--ids", stale)])

        listing.append(held("/subscriptions/x/not-an-assignment&calc", storage, "Odd"))
        with patch.object(ENABLE_CONSOLE, "az", side_effect=fake_az), patch.object(
            ENABLE_CONSOLE,
            "az_json",
            return_value=listing,
        ):
            with self.assertRaises(ENABLE_CONSOLE.EnableError):
                ENABLE_CONSOLE.reconcile_role_assignments("rg-first", principal, [kept])

    def test_a_role_definition_that_has_not_replicated_yet_is_retried(
        self,
    ) -> None:
        late = ENABLE_CONSOLE.EnableError(
            "az deployment group failed",
            "ERROR: RoleDefinitionDoesNotExist: The role definition does not exist",
        )
        outputs = {"consoleHostName": {"value": "host.example.net"}}
        with patch.object(
            ENABLE_CONSOLE,
            "az_json",
            side_effect=[late, outputs],
        ) as az_json, patch.object(ENABLE_CONSOLE.time, "sleep") as sleep:
            result = ENABLE_CONSOLE.deploy("rg-first", "console.bicep", "console-herald", {"product": "herald"})
        self.assertEqual(result, {"consoleHostName": "host.example.net"})
        self.assertEqual(az_json.call_count, 2)
        sleep.assert_called_once()
        other = ENABLE_CONSOLE.EnableError("az deployment group failed", "ERROR: QuotaExceeded")
        with patch.object(ENABLE_CONSOLE, "az_json", side_effect=[other]) as az_json, patch.object(
            ENABLE_CONSOLE.time,
            "sleep",
        ) as sleep:
            with self.assertRaises(ENABLE_CONSOLE.EnableError):
                ENABLE_CONSOLE.deploy("rg-first", "console.bicep", "console-herald", {})
        self.assertEqual(az_json.call_count, 1)
        sleep.assert_not_called()

    def test_approvers_are_named_separately_from_people_who_may_only_look(
        self,
    ) -> None:
        operator = "a" * 8 + ("-" + "a" * 4) * 3 + "-" + "a" * 12
        viewer = "b" * 8 + ("-" + "b" * 4) * 3 + "-" + "b" * 12
        helper = "c" * 8 + ("-" + "c" * 4) * 3 + "-" + "c" * 12
        identity = "f" * 8 + ("-" + "f" * 4) * 3 + "-" + "f" * 12
        console = {
            "consoleHostName": "func-augur-console-ab12cd34.example.net",
            "consoleIdentityPrincipalId": identity,
        }
        deployments: list[tuple[str, dict[str, str]]] = []

        def fake_deploy(group: str, template: str, name: str, parameters: dict[str, str]):
            deployments.append((template, parameters))
            if template != "console.bicep":
                return {}
            return {
                "singleRoleIds": ["declared-role"],
                "containerReaderRoleIds": [],
                "queueReaderRoleIds": [],
                "poisonQueueReaderRoleIds": [],
                "queueSenderRoleIds": [],
            }

        arguments = arguments_for(
            product="augur",
            allow=[viewer],
            approver=[helper],
            enable_autopilot=True,
            mail_domain=["mail.example.net"],
            teams_host=["flows.example.net"],
            notifier_principal_id=identity,
        )
        with patch.object(ENABLE_CONSOLE, "az", return_value=operator), patch.object(
            ENABLE_CONSOLE, "signed_in_user", return_value=operator
        ), patch.object(
            ENABLE_CONSOLE, "resolve_people", side_effect=lambda people: list(dict.fromkeys(people))
        ), patch.object(
            ENABLE_CONSOLE, "resolve_role_parameters", return_value={}
        ), patch.object(
            ENABLE_CONSOLE, "runtime_suffix", return_value="ab12cd34"
        ), patch.object(
            ENABLE_CONSOLE, "find_console", return_value=console
        ), patch.object(
            ENABLE_CONSOLE, "arm_permission", return_value=(helper, viewer)
        ), patch.object(
            ENABLE_CONSOLE, "ensure_application", return_value={"clientId": helper, "objectId": helper}
        ) as application, patch.object(
            ENABLE_CONSOLE, "ensure_service_principal", return_value=identity
        ), patch.object(
            ENABLE_CONSOLE, "ensure_federated_credential"
        ), patch.object(
            ENABLE_CONSOLE, "ensure_arm_consent"
        ) as consent, patch.object(
            ENABLE_CONSOLE, "ensure_assignments"
        ) as assignments, patch.object(
            ENABLE_CONSOLE, "deploy", side_effect=fake_deploy
        ), patch.object(
            ENABLE_CONSOLE, "reconcile_role_assignments"
        ):
            ENABLE_CONSOLE.enable(arguments)
        run = [parameters for template, parameters in deployments if template == "console.bicep"][-1]
        # The operator is always an approver; the helper is added; the viewer
        # can open the console but is not an approver. Approvers can also sign in.
        self.assertEqual(run["approverObjectIds"], f"{operator},{helper}")
        self.assertEqual(run["allowedObjectIds"], f"{operator},{viewer},{helper}")
        self.assertEqual(run["autopilotEnabled"], "true")
        self.assertEqual(run["allowedMailDomains"], "mail.example.net")
        self.assertEqual(run["teamsHosts"], "flows.example.net")
        self.assertEqual(run["notifierPrincipalId"], identity)
        assignments.assert_called_once_with(identity, [operator, viewer, helper], [])
        # An approval asks Azure for the person's own access, so the
        # registration gets the return address and one permission, and an
        # administrator consents to it.
        redirects, owners, arm_sign_in, permission = application.call_args.args[1:5]
        self.assertEqual(redirects[1], "https://func-augur-console-ab12cd34.example.net/arm/return")
        self.assertEqual(owners, {operator})
        self.assertTrue(arm_sign_in)
        self.assertEqual(permission, viewer)
        consent.assert_called_once_with(identity, helper)
    def test_a_run_always_allows_its_operator_and_trims_the_roles_afterwards(
        self,
    ) -> None:
        operator = "a" * 8 + ("-" + "a" * 4) * 3 + "-" + "a" * 12
        colleague = "b" * 8 + ("-" + "b" * 4) * 3 + "-" + "b" * 12
        client = "c" * 8 + ("-" + "c" * 4) * 3 + "-" + "c" * 12
        principal = "d" * 8 + ("-" + "d" * 4) * 3 + "-" + "d" * 12
        tenant = "e" * 8 + ("-" + "e" * 4) * 3 + "-" + "e" * 12
        identity = "f" * 8 + ("-" + "f" * 4) * 3 + "-" + "f" * 12
        console = {
            "consoleHostName": "func-herald-console-ab12cd34.example.net",
            "consoleIdentityPrincipalId": identity,
        }
        deployments: list[tuple[str, str, dict[str, str]]] = []

        def fake_deploy(group: str, template: str, name: str, parameters: dict[str, str]):
            deployments.append((template, name, parameters))
            if template != "console.bicep":
                return {}
            return {
                "singleRoleIds": ["declared-role"],
                "containerReaderRoleIds": ["declared-container"],
                "queueReaderRoleIds": [],
                "poisonQueueReaderRoleIds": [],
                "queueSenderRoleIds": [],
            }

        arguments = arguments_for(allow=[colleague])
        with patch.object(ENABLE_CONSOLE, "az", return_value=tenant), patch.object(
            ENABLE_CONSOLE, "signed_in_user", return_value=operator
        ), patch.object(
            ENABLE_CONSOLE, "resolve_people", side_effect=lambda people: list(dict.fromkeys(people))
        ) as people, patch.object(
            ENABLE_CONSOLE, "resolve_role_parameters", return_value={"storageBlobDataOwnerRoleId": operator}
        ), patch.object(
            ENABLE_CONSOLE, "runtime_suffix", return_value="ab12cd34"
        ), patch.object(
            ENABLE_CONSOLE, "find_console", return_value=console
        ), patch.object(
            ENABLE_CONSOLE, "ensure_application", return_value={"clientId": client, "objectId": client}
        ) as application, patch.object(
            ENABLE_CONSOLE, "ensure_service_principal", return_value=principal
        ), patch.object(
            ENABLE_CONSOLE, "ensure_federated_credential"
        ), patch.object(
            ENABLE_CONSOLE, "ensure_assignments"
        ) as assignments, patch.object(
            ENABLE_CONSOLE, "deploy", side_effect=fake_deploy
        ), patch.object(
            ENABLE_CONSOLE, "reconcile_role_assignments"
        ) as reconcile:
            host = ENABLE_CONSOLE.enable(arguments)
        self.assertEqual(host, console["consoleHostName"])
        # The operator is listed even though only a colleague was named, and
        # is the only person trusted to own an adopted app registration.
        people.assert_called_once_with([operator, colleague])
        self.assertEqual(application.call_args.args[2], {operator})
        assignments.assert_called_once_with(principal, [operator, colleague], [])
        console_run = [item for item in deployments if item[0] == "console.bicep"]
        self.assertEqual(len(console_run), 1)
        self.assertEqual(console_run[0][2]["allowedObjectIds"], f"{operator},{colleague}")
        self.assertEqual(console_run[0][2]["product"], "herald")
        self.assertEqual(console_run[0][2]["simulationEnabled"], "false")
        reconcile.assert_called_once_with(
            "rg-first",
            identity,
            ["declared-role", "declared-container"],
        )
        self.assertEqual(deployments[-1][:2], ("workbook.bicep", "workbook-herald"))

    def test_a_partial_role_report_never_trims_anything(self) -> None:
        operator = "a" * 8 + ("-" + "a" * 4) * 3 + "-" + "a" * 12
        client = "c" * 8 + ("-" + "c" * 4) * 3 + "-" + "c" * 12
        tenant = "e" * 8 + ("-" + "e" * 4) * 3 + "-" + "e" * 12
        console = {
            "consoleHostName": "func-augur-console-ab12cd34.example.net",
            "consoleIdentityPrincipalId": operator,
        }
        arguments = arguments_for(product="augur", enable_simulation=True)
        for report in (
            {},
            {"singleRoleIds": []},
            {name: [] for name in ENABLE_CONSOLE.ROLE_OUTPUTS[:-1]},
        ):
            with patch.object(ENABLE_CONSOLE, "az", return_value=tenant), patch.object(
                ENABLE_CONSOLE, "signed_in_user", return_value=operator
            ), patch.object(
                ENABLE_CONSOLE, "resolve_people", return_value=[operator]
            ), patch.object(
                ENABLE_CONSOLE, "resolve_role_parameters", return_value={}
            ), patch.object(
                ENABLE_CONSOLE, "runtime_suffix", return_value="ab12cd34"
            ), patch.object(
                ENABLE_CONSOLE, "find_console", return_value=console
            ), patch.object(
                ENABLE_CONSOLE, "ensure_application", return_value={"clientId": client, "objectId": client}
            ), patch.object(
                ENABLE_CONSOLE, "ensure_service_principal", return_value=client
            ), patch.object(
                ENABLE_CONSOLE, "ensure_federated_credential"
            ), patch.object(
                ENABLE_CONSOLE, "ensure_assignments"
            ), patch.object(
                ENABLE_CONSOLE, "deploy", return_value=report
            ), patch.object(
                ENABLE_CONSOLE, "reconcile_role_assignments"
            ) as reconcile:
                with self.assertRaises(ENABLE_CONSOLE.EnableError):
                    ENABLE_CONSOLE.enable(arguments)
            reconcile.assert_not_called()

    def test_simulation_can_only_be_requested_for_the_augur_console(self) -> None:
        with self.assertRaises(SystemExit):
            ENABLE_CONSOLE.main(
                [
                    "--product",
                    "herald",
                    "--resource-group",
                    "group",
                    "--enable-simulation",
                ]
            )
        with self.assertRaises(SystemExit):
            ENABLE_CONSOLE.main(["--resource-group", "group"])


if __name__ == "__main__":
    unittest.main()
