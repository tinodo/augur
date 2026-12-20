from __future__ import annotations

import argparse
import importlib.util
import re
import sys
import unittest
from pathlib import Path
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
IAC = ROOT / "iac/runtime"
ACCESS = (IAC / "autopilot-access.bicep").read_text(encoding="utf-8")
RULES_GROUP = (IAC / "rules-group.bicep").read_text(encoding="utf-8")
RULES_ACCESS = (IAC / "rules-access.bicep").read_text(encoding="utf-8")
UUID = re.compile(
    r"(?<![0-9a-f])[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-"
    r"[89ab][0-9a-f]{3}-[0-9a-f]{12}(?![0-9a-f])",
    re.IGNORECASE,
)


def load(name: str):
    sys.path.insert(0, str(IAC))
    spec = importlib.util.spec_from_file_location(name, IAC / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules.setdefault(name, module)
    spec.loader.exec_module(module)
    return module


ENABLE_AUTOPILOT = load("enable_autopilot")


def assignments(text: str) -> dict[str, tuple[str, str, str]]:
    found: dict[str, tuple[str, str, str]] = {}
    for block in re.split(r"(?m)^(?=(?:resource|module|output|var|param) )", text):
        header = re.match(
            r"resource (\w+) 'Microsoft\.Authorization/roleAssignments@[^']+' = ",
            block,
        )
        if header is None:
            continue
        scope = re.search(r"^  scope: (.+)$", block, re.MULTILINE)
        role = re.search(
            r"roleDefinitionId: subscriptionResourceId\("
            r"'Microsoft\.Authorization/roleDefinitions', (\w+)\)",
            block,
        )
        principal = re.search(r"principalId: (\w+)\.properties", block)
        assert role is not None and principal is not None, header.group(1)
        found[header.group(1)] = (
            scope.group(1).strip() if scope else "resourceGroup()",
            role.group(1),
            principal.group(1),
        )
    return found


class AccessTemplateTests(unittest.TestCase):
    def test_every_grant_is_as_narrow_as_what_it_enables(self) -> None:
        self.assertEqual(
            assignments(ACCESS),
            {
                "brainModelRole": (
                    "aiAccount",
                    "cognitiveServicesOpenAiUserRoleId",
                    "augurIdentity",
                ),
                "brainReaderRole": (
                    "resourceGroup()",
                    "readerRoleId",
                    "augurIdentity",
                ),
                "handsReaderRole": (
                    "resourceGroup()",
                    "readerRoleId",
                    "handsIdentity",
                ),
                "handsOperationsQueueRole": (
                    "approvedOperationsQueue",
                    "storageQueueDataContributorRoleId",
                    "handsIdentity",
                ),
                "handsOperationsPoisonQueueRole": (
                    "approvedOperationsPoisonQueue",
                    "storageQueueDataContributorRoleId",
                    "handsIdentity",
                ),
                "handsRequestsRole": (
                    "requestsContainer",
                    "storageBlobDataReaderRoleId",
                    "handsIdentity",
                ),
                "handsScopesRole": (
                    "scopesContainer",
                    "storageBlobDataReaderRoleId",
                    "handsIdentity",
                ),
                "handsApprovalsRole": (
                    "approvalsContainer",
                    "storageBlobDataReaderRoleId",
                    "handsIdentity",
                ),
                "handsOutcomesRole": (
                    "outcomesContainer",
                    "storageBlobDataContributorRoleId",
                    "handsIdentity",
                ),
                "brainOutcomesRole": (
                    "outcomesContainer",
                    "storageBlobDataReaderRoleId",
                    "augurIdentity",
                ),
            },
        )

    def test_nobody_but_the_console_can_write_an_approval(self) -> None:
        # Approvals, scopes and requests are readable by the executor and
        # written by the console alone: no role here writes to them, and the
        # only writable container is the executor's own outcome ledger.
        writers = [
            name
            for name, (_, role, _) in assignments(ACCESS).items()
            if role == "storageBlobDataContributorRoleId"
        ]
        self.assertEqual(writers, ["handsOutcomesRole"])
        for container in ("requestsContainer", "scopesContainer", "approvalsContainer"):
            for scope, role, principal in assignments(ACCESS).values():
                if scope == container:
                    self.assertEqual(role, "storageBlobDataReaderRoleId")
        for unwanted in ("storageBlobDataOwnerRoleId", "storageAccount.id"):
            self.assertNotIn(unwanted, ACCESS)

    def test_executor_and_model_are_not_reachable_through_account_wide_roles(
        self,
    ) -> None:
        for scope, role, principal in assignments(ACCESS).values():
            self.assertNotIn(scope, ("augurStorage", "consoleStorage"))
        self.assertIn("name: 'augur-approved-operations'", ACCESS)
        self.assertIn("name: 'augur-approved-operations-poison'", ACCESS)

    def test_all_role_parameters_are_declared_and_resolved_by_name(self) -> None:
        declared = set(re.findall(r"^param (\w+RoleId) string$", ACCESS, re.MULTILINE))
        self.assertEqual(declared, set(ENABLE_AUTOPILOT.ACCESS_ROLES))
        for parameter in declared:
            self.assertNotRegex(ACCESS, rf"{parameter}\s*=")

    def test_every_assignment_is_reported(self) -> None:
        output = re.search(
            r"output roleAssignmentIds array = \[(?P<items>.*?)\]",
            ACCESS,
            re.DOTALL,
        )
        self.assertIsNotNone(output)
        assert output is not None
        self.assertEqual(
            set(re.findall(r"(\w+)\.id", output.group("items"))),
            set(assignments(ACCESS)),
        )

    def test_rules_group_holds_only_one_narrow_custom_role(self) -> None:
        block = re.search(
            r"resource metricAlertWriterRole .*?\n\}\n",
            RULES_ACCESS,
            re.DOTALL,
        )
        self.assertIsNotNone(block)
        assert block is not None
        self.assertEqual(
            re.findall(
                r"'(Microsoft\.[^']+)'",
                re.search(r"actions: \[(?P<items>.*?)\]", block.group(0), re.DOTALL).group("items"),
            ),
            [
                "Microsoft.Insights/metricAlerts/read",
                "Microsoft.Insights/metricAlerts/write",
                "Microsoft.Insights/metricAlerts/delete",
            ],
        )
        self.assertIn("dataActions: []", block.group(0))
        self.assertIn("notActions: []", block.group(0))
        self.assertRegex(
            block.group(0),
            r"assignableScopes: \[\n\s+resourceGroup\(\)\.id\n\s+\]",
        )
        self.assertIn("roleDefinitionId: metricAlertWriterRole.id", RULES_ACCESS)
        self.assertEqual(RULES_ACCESS.count("Microsoft.Authorization/roleAssignments@"), 1)
        self.assertIn("principalId: handsPrincipalId", RULES_ACCESS)

    def test_rules_group_is_created_without_deleting_anything(self) -> None:
        self.assertIn("targetScope = 'subscription'", RULES_GROUP)
        self.assertEqual(RULES_GROUP.count("Microsoft.Resources/resourceGroups@"), 1)
        self.assertIn("scope: rulesGroup", RULES_GROUP)
        code = "\n".join(
            line for line in RULES_GROUP.splitlines() if not line.lstrip().startswith("//")
        )
        self.assertNotIn("delete", code.lower())

    def test_templates_contain_no_environment_identifiers(self) -> None:
        for text in (ACCESS, RULES_GROUP, RULES_ACCESS):
            self.assertIsNone(UUID.search(text))
            self.assertIsNone(re.search(r"/subscriptions/[0-9a-f]{8,}", text, re.IGNORECASE))


class EnableAutopilotScriptTests(unittest.TestCase):
    def arguments(self) -> argparse.Namespace:
        values: dict[str, object] = {
            "resource_group": "rg-first",
            "allow": [],
            "allow_group": [],
            "mail_domain": [],
            "mail_sender": None,
            "teams_host": [],
            "notifier_principal_id": None,
            "rule_allowance_usd": 5,
            "enable_simulation": False,
            "approver": [],
        }
        return argparse.Namespace(**values)

    def test_steps_run_in_the_order_that_keeps_every_dependency_in_place(self) -> None:
        calls: list[str] = []

        def az_json(*arguments: str):
            if arguments[:3] == ("deployment", "group", "what-if"):
                calls.append("what-if")
                return {"changes": [{"changeType": "Create"}, {"changeType": "Modify"}]}
            if arguments[:3] == ("deployment", "sub", "create"):
                calls.append("rules-group")
                return {"rulesResourceGroupName": {"value": "rg-rules-1"}}
            raise AssertionError(arguments)

        def deploy(group: str, template: str, name: str, parameters: dict[str, str]):
            calls.append(template)
            if template == "notifier.bicep":
                self.assertEqual(parameters["mailSender"], "")
                return {"notifierAppName": "func-augur-notifier-abcd1234"}
            return {}

        def enable_console(arguments: argparse.Namespace) -> str:
            calls.append("console")
            self.assertEqual(arguments.product, "augur")
            self.assertTrue(arguments.enable_autopilot)
            self.assertFalse(arguments.enable_simulation)
            return "host.example.test"

        role = "c" * 8 + ("-" + "c" * 4) * 3 + "-" + "c" * 12
        with (
            patch.object(ENABLE_AUTOPILOT.console, "runtime_suffix", return_value="abcd1234"),
            patch.object(ENABLE_AUTOPILOT.console, "az", return_value=role),
            patch.object(ENABLE_AUTOPILOT.console, "az_json", side_effect=az_json),
            patch.object(ENABLE_AUTOPILOT.console, "deploy", side_effect=deploy),
            patch.object(ENABLE_AUTOPILOT.console, "enable", side_effect=enable_console),
        ):
            host = ENABLE_AUTOPILOT.enable(self.arguments())

        self.assertEqual(host, "host.example.test")
        self.assertEqual(
            calls,
            [
                "what-if",
                "main.bicep",
                "rules-group",
                "console",
                "notifier.bicep",
                "autopilot-access.bicep",
            ],
        )

    def test_a_template_that_would_delete_something_applies_nothing(self) -> None:
        role = "c" * 8 + ("-" + "c" * 4) * 3 + "-" + "c" * 12
        with (
            patch.object(ENABLE_AUTOPILOT.console, "runtime_suffix", return_value="abcd1234"),
            patch.object(ENABLE_AUTOPILOT.console, "az", return_value=role),
            patch.object(
                ENABLE_AUTOPILOT.console,
                "az_json",
                return_value={"changes": [{"changeType": "Delete"}]},
            ),
            patch.object(ENABLE_AUTOPILOT.console, "deploy") as deploy,
        ):
            with self.assertRaises(ENABLE_AUTOPILOT.console.EnableError):
                ENABLE_AUTOPILOT.enable(self.arguments())
            deploy.assert_not_called()

    def test_every_role_is_resolved_by_name_and_must_exist(self) -> None:
        with patch.object(ENABLE_AUTOPILOT.console, "az", return_value="not found"):
            with self.assertRaises(ENABLE_AUTOPILOT.console.EnableError):
                ENABLE_AUTOPILOT.resolve_roles(ENABLE_AUTOPILOT.ACCESS_ROLES)

    def test_the_notifier_roles_match_the_notifier_template(self) -> None:
        template = (IAC / "notifier.bicep").read_text(encoding="utf-8")
        declared = set(re.findall(r"^param (\w+RoleId) string$", template, re.MULTILINE))
        self.assertEqual(declared, set(ENABLE_AUTOPILOT.NOTIFIER_ROLES))

    def test_runtime_role_parameters_match_the_runtime_template(self) -> None:
        template = (IAC / "main.bicep").read_text(encoding="utf-8")
        declared = set(re.findall(r"^param (\w+RoleId) string$", template, re.MULTILINE))
        self.assertEqual(declared, set(ENABLE_AUTOPILOT.RUNTIME_ROLES))


if __name__ == "__main__":
    unittest.main()
