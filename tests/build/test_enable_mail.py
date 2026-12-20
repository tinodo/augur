from __future__ import annotations

import importlib.util
import json
import sys
import unittest
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("enable_mail", ROOT / "iac/runtime/enable_mail.py")
assert SPEC is not None and SPEC.loader is not None
MAIL = importlib.util.module_from_spec(SPEC)
sys.modules["enable_mail"] = MAIL
SPEC.loader.exec_module(MAIL)

TENANT = "11111111" + "-1111-4111-8111-" + "111111111111"
CLIENT = "22222222" + "-2222-4222-8222-" + "222222222222"
PRINCIPAL = "33333333" + "-3333-4333-8333-" + "333333333333"
TOKEN = "eyJhbGciOiJub25lIn0." + "eyJzdWIiOiJ0ZXN0In0." + "c2lnbmF0dXJl"
SENDER = "augur-notifier" + "@" + "lab.example"
SCOPE = "Augur sender mailbox ab12cd34"
RULE = "Augur sender ab12cd34: only to allowed domains"
NOT_FOUND = {"error": {"code": "NotFound", "message": "The operation couldn't be performed because the object couldn't be found on this server."}}


def reply(status: int, body: Any) -> tuple[int, dict[str, str], bytes]:
    return status, {}, json.dumps(body).encode("utf-8")


class World:
    """A tiny Exchange Online and Microsoft Graph, with just enough behaviour for the tool."""

    def __init__(self) -> None:
        self.mailbox = False
        self.mailbox_kind = "SharedMailbox"
        self.mailbox_primary = SENDER
        self.sign_in_enabled = False
        self.pointer = False
        self.scopes: dict[str, str] = {}
        self.assignments: list[dict[str, Any]] = []
        self.rules: dict[str, dict[str, Any]] = {}
        self.new_rule_mode = "Enforce"
        self.consents: list[dict[str, Any]] = []
        self.sent: list[tuple[str, dict[str, Any]]] = []
        self.asked: list[str] = []

    @property
    def rule(self) -> dict[str, Any] | None:
        return self.rules.get(RULE)

    def az(self, args: list[str]) -> tuple[int, str, str]:
        if args[:2] == ["account", "show"]:
            return 0, TENANT + "\n", ""
        if args[:2] == ["account", "get-access-token"]:
            return 0, TOKEN + "\n", ""
        if args[:3] == ["network", "vnet", "list"]:
            return 0, "vnet-monitoring-runtime-ab12cd34\n", ""
        if args[:2] == ["identity", "show"]:
            return 0, f"{CLIENT}\t{PRINCIPAL}\n", ""
        return 1, "", "unexpected"

    def transport(self, method: str, url: str, headers: dict[str, str], body: bytes | None):
        if "InvokeCommand" in url:
            document = json.loads(body.decode("utf-8"))["CmdletInput"]
            return self.exchange(document["CmdletName"], document["Parameters"])
        if url.endswith("/domains?$select=id,isDefault,isVerified"):
            return reply(200, {"value": [{"id": "lab.example", "isDefault": True, "isVerified": True}]})
        if "/servicePrincipals/" in url:
            return reply(200, {"value": self.consents})
        if "/users/" in url:
            return reply(200, {"accountEnabled": self.sign_in_enabled}) if self.mailbox else reply(404, NOT_FOUND)
        return reply(404, NOT_FOUND)

    def exchange(self, cmdlet: str, parameters: dict[str, Any]):
        self.asked.append(cmdlet)
        if cmdlet == "Get-Mailbox":
            if not self.mailbox:
                return reply(400, NOT_FOUND)
            return reply(200, {"value": [{"Alias": "x", "RecipientTypeDetails": self.mailbox_kind, "PrimarySmtpAddress": self.mailbox_primary}]})
        if cmdlet == "Get-ServicePrincipal":
            return reply(200, {"value": [{"AppId": CLIENT}]}) if self.pointer else reply(400, NOT_FOUND)
        if cmdlet == "Get-ManagementScope":
            found = self.scopes.get(parameters["Identity"])
            return reply(200, {"value": [{"RecipientFilter": f"({found})"}]}) if found is not None else reply(400, NOT_FOUND)
        if cmdlet == "Get-ManagementRoleAssignment":
            return reply(200, {"value": self.assignments})
        if cmdlet == "Test-ServicePrincipalAuthorization":
            inside = parameters["Resource"].startswith("augur-notifier@")
            return reply(200, {"value": [{"RoleName": "Application Mail.Send", "InScope": inside}]})
        if cmdlet == "Get-TransportRule":
            found_rule = self.rules.get(parameters["Identity"])
            return reply(200, {"value": [found_rule]}) if found_rule else reply(400, NOT_FOUND)
        self.sent.append((cmdlet, parameters))
        if cmdlet == "New-Mailbox":
            self.mailbox = True
        elif cmdlet == "New-ServicePrincipal":
            self.pointer = True
        elif cmdlet == "New-ManagementScope":
            self.scopes[parameters["Name"]] = parameters["RecipientRestrictionFilter"]
        elif cmdlet == "Set-ManagementScope":
            self.scopes[parameters["Identity"]] = parameters["RecipientRestrictionFilter"]
        elif cmdlet == "New-ManagementRoleAssignment":
            self.assignments.append({"Role": parameters["Role"], "CustomResourceScope": parameters["CustomResourceScope"], "RoleAssigneeType": "ServicePrincipal"})
        elif cmdlet == "New-TransportRule":
            self.rules[parameters["Name"]] = {
                "State": "Enabled",
                "Mode": self.new_rule_mode,
                "From": [parameters["From"]],
                "ExceptIfRecipientDomainIs": parameters["ExceptIfRecipientDomainIs"],
                # Exchange's REST answers carry annotations next to the properties they describe.
                "ExceptIfRecipientDomainIs" + "@" + "odata.type": "#Collection(String)",
                "RejectMessageReasonText": parameters["RejectMessageReasonText"],
                "RejectMessageEnhancedStatusCode": parameters["RejectMessageEnhancedStatusCode"],
            }
        elif cmdlet == "Set-TransportRule":
            live = self.rules[parameters["Identity"]]
            for key, value in parameters.items():
                if key == "Identity":
                    continue
                if value is None:
                    live.pop(key, None)
                else:
                    live[key] = [value] if key == "From" else value
        return reply(200, {"value": []})


def run(world: World, *arguments: str, env: dict[str, str] | None = None) -> tuple[int, str]:
    lines: list[str] = []
    code = MAIL.main(
        [*arguments],
        az=world.az,
        transport=world.transport,
        env=env or {},
        out=lines.append,
        sleep=lambda seconds: None,
    )
    return code, "\n".join(lines)


COMMON = ("--resource-group", "rg-test", "--mail-domain", "Lab.Example", "--mail-domain", "other.example")


class EnableMailTests(unittest.TestCase):
    def test_check_reads_everything_and_sends_nothing_that_changes_anything(self) -> None:
        world = World()

        code, text = run(world, "check", *COMMON)

        self.assertEqual(code, 1)
        self.assertEqual(world.sent, [])
        for missing in ("Shared mailbox " + SENDER, "Management scope", "Mail-flow rule"):
            self.assertIn(missing, text)
        self.assertIn("MISSING", text)
        self.assertNotIn(TOKEN, text)

    def test_a_dry_run_lists_the_cmdlets_and_sends_none(self) -> None:
        world = World()

        code, text = run(world, "apply", *COMMON)

        self.assertEqual(code, 0)
        self.assertEqual(world.sent, [])
        self.assertIn("This was a dry run", text)
        for cmdlet in ("New-Mailbox", "New-ServicePrincipal", "New-ManagementScope", "New-ManagementRoleAssignment", "New-TransportRule"):
            self.assertIn(cmdlet, text)

    def test_apply_creates_what_is_missing_in_order_and_then_finds_it_in_order(self) -> None:
        world = World()

        code, text = run(world, "apply", *COMMON, "--apply")

        self.assertEqual(
            [name for name, _ in world.sent],
            [
                "New-Mailbox",
                "New-ServicePrincipal",
                "New-ManagementScope",
                "New-TransportRule",
                "New-ManagementRoleAssignment",
            ],
        )
        sent = dict(world.sent)
        self.assertEqual(sent["New-Mailbox"]["Shared"], True)
        self.assertEqual(sent["New-Mailbox"]["PrimarySmtpAddress"], SENDER)
        self.assertEqual(sent["New-ServicePrincipal"], {"AppId": CLIENT, "ObjectId": PRINCIPAL, "DisplayName": "id-augur-notifier-ab12cd34"})
        self.assertEqual(sent["New-ManagementScope"]["Name"], SCOPE)
        self.assertEqual(sent["New-ManagementScope"]["RecipientRestrictionFilter"], f"PrimarySmtpAddress -eq '{SENDER}'")
        self.assertEqual(
            sent["New-ManagementRoleAssignment"],
            {"App": PRINCIPAL, "Role": "Application Mail.Send", "CustomResourceScope": SCOPE},
        )
        self.assertEqual(sent["New-TransportRule"]["Name"], RULE)
        self.assertEqual(sent["New-TransportRule"]["From"], SENDER)
        self.assertEqual(sent["New-TransportRule"]["ExceptIfRecipientDomainIs"], ["lab.example", "other.example"])
        self.assertEqual(sent["New-TransportRule"]["RejectMessageEnhancedStatusCode"], "5.7.1")
        self.assertEqual(sent["New-TransportRule"]["Mode"], "Enforce")
        self.assertEqual(sent["New-TransportRule"]["Priority"], 0)
        self.assertEqual(code, 0, text)
        self.assertIn("enable_autopilot.py --mail-sender " + SENDER, text)
        self.assertNotIn(TOKEN, text)

    def test_a_second_run_finds_nothing_to_do(self) -> None:
        world = World()
        run(world, "apply", *COMMON, "--apply")
        world.sent.clear()

        code, text = run(world, "apply", *COMMON, "--apply")

        self.assertEqual(code, 0, text)
        self.assertEqual(world.sent, [])
        self.assertIn("Nothing to create or change.", text)

    def test_a_rule_that_lists_other_domains_is_corrected(self) -> None:
        world = World()
        run(world, "apply", *COMMON, "--apply")
        assert world.rule is not None
        world.rule["ExceptIfRecipientDomainIs"] = ["lab.example", "anywhere.example"]
        world.sent.clear()

        run(world, "apply", *COMMON, "--apply")

        self.assertEqual([name for name, _ in world.sent], ["Set-TransportRule"])
        self.assertEqual(world.rule["ExceptIfRecipientDomainIs"], ["lab.example", "other.example"])

    def test_a_rule_that_only_audits_is_put_in_enforcement_mode(self) -> None:
        world = World()
        run(world, "apply", *COMMON, "--apply")
        assert world.rule is not None
        world.rule["Mode"] = "Audit"
        world.sent.clear()

        code, text = run(world, "apply", *COMMON, "--apply")

        self.assertIn("does not stop mail", text)
        self.assertEqual([name for name, _ in world.sent], ["Set-TransportRule"])
        self.assertEqual(world.rule["Mode"], "Enforce")
        self.assertEqual(code, 0, text)

    def test_a_rule_with_another_exception_loses_it(self) -> None:
        world = World()
        run(world, "apply", *COMMON, "--apply")
        assert world.rule is not None
        world.rule["ExceptIfSentTo"] = ["somebody"]
        world.rule["ExceptIfFromScope"] = "InOrganization"
        world.sent.clear()

        code, text = run(world, "apply", *COMMON, "--apply")

        self.assertIn("other exceptions (ExceptIfFromScope, ExceptIfSentTo)", text)
        self.assertEqual([name for name, _ in world.sent], ["Set-TransportRule"])
        self.assertNotIn("ExceptIfSentTo", world.rule)
        self.assertNotIn("ExceptIfFromScope", world.rule)
        self.assertEqual(code, 0, text)

    def test_a_rule_that_does_not_reject_is_corrected(self) -> None:
        world = World()
        run(world, "apply", *COMMON, "--apply")
        assert world.rule is not None
        world.rule.pop("RejectMessageReasonText")
        world.sent.clear()

        run(world, "apply", *COMMON, "--apply")

        self.assertEqual([name for name, _ in world.sent], ["Set-TransportRule"])
        self.assertIn("RejectMessageReasonText", world.rule)

    def test_a_rule_that_is_switched_off_stops_everything_before_any_change(self) -> None:
        world = World()
        run(world, "apply", *COMMON, "--apply")
        assert world.rule is not None
        world.rule["State"] = "Disabled"
        world.assignments.clear()
        world.sent.clear()

        code, text = run(world, "apply", *COMMON, "--apply")

        self.assertEqual(code, 1)
        self.assertEqual(world.sent, [])
        self.assertIn("THE RULE IS NOT ENABLED", text)
        self.assertIn("Nothing was changed", text)

    def test_the_right_to_send_is_not_granted_while_the_rule_is_not_in_force(self) -> None:
        world = World()
        world.new_rule_mode = "Audit"

        code, text = run(world, "apply", *COMMON, "--apply")

        self.assertEqual(code, 1)
        self.assertNotIn("New-ManagementRoleAssignment", [name for name, _ in world.sent])
        self.assertEqual(world.assignments, [])
        self.assertIn("New-TransportRule", [name for name, _ in world.sent])

    def test_a_mailbox_that_is_not_the_shared_one_is_never_taken_for_it(self) -> None:
        for kind, primary in (("UserMailbox", SENDER), ("SharedMailbox", "someone.else" + "@" + "lab.example")):
            world = World()
            world.mailbox, world.mailbox_kind, world.mailbox_primary = True, kind, primary

            code, text = run(world, "apply", *COMMON, "--apply")

            self.assertEqual(code, 1, text)
            self.assertEqual(world.sent, [])
            self.assertIn("not a shared mailbox with the address " + SENDER, text)
            self.assertIn("Nothing was changed", text)

    def test_a_sign_in_that_is_not_blocked_stops_everything_before_any_change(self) -> None:
        world = World()
        world.mailbox, world.sign_in_enabled = True, True

        code, text = run(world, "apply", *COMMON, "--apply")

        self.assertEqual(code, 1)
        self.assertEqual(world.sent, [])
        self.assertIn("accountEnabled is TRUE", text)

    def test_another_deployments_scope_and_rule_are_never_touched(self) -> None:
        world = World()
        other_scope = "Augur sender mailbox zz99zz99"
        other_rule = "Augur sender zz99zz99: only to allowed domains"
        other_sender = "first" + "@" + "lab.example"
        world.scopes[other_scope] = f"PrimarySmtpAddress -eq '{other_sender}'"
        world.rules[other_rule] = {
            "State": "Enabled",
            "Mode": "Enforce",
            "From": [other_sender],
            "ExceptIfRecipientDomainIs": ["first.example"],
            "RejectMessageReasonText": MAIL.REJECT_TEXT,
            "RejectMessageEnhancedStatusCode": "5.7.1",
        }
        before = json.dumps([world.scopes[other_scope], world.rules[other_rule]], sort_keys=True)

        code, text = run(world, "apply", *COMMON, "--apply")

        self.assertEqual(code, 0, text)
        self.assertEqual(before, json.dumps([world.scopes[other_scope], world.rules[other_rule]], sort_keys=True))
        self.assertIn(SCOPE, world.scopes)
        self.assertIn(RULE, world.rules)

    def test_an_identity_with_a_stray_role_stops_everything_before_any_change(self) -> None:
        world = World()
        world.pointer = True
        world.assignments = [{"Name": "stray", "Role": "Mail Recipients", "RoleAssigneeType": "ServicePrincipal", "AssignmentMethod": "Direct"}]

        code, text = run(world, "apply", *COMMON, "--apply")

        self.assertEqual(code, 1)
        self.assertEqual(world.sent, [])
        self.assertIn("Nothing was changed", text)
        self.assertIn("MUST NOT HOLD", text)

    def test_an_entra_application_permission_stops_everything_before_any_change(self) -> None:
        world = World()
        world.consents = [{"resourceDisplayName": "Microsoft Graph", "appRoleId": "x"}]

        code, text = run(world, "apply", *COMMON, "--apply")

        self.assertEqual(code, 1)
        self.assertEqual(world.sent, [])
        self.assertIn("APPLICATION PERMISSIONS", text)

    def test_it_never_runs_in_a_pipeline_and_sends_only_listed_cmdlets(self) -> None:
        world = World()

        code, _ = run(world, "check", *COMMON, env={"GITHUB_ACTIONS": "true"})

        self.assertEqual(code, 1)
        self.assertEqual(world.asked, [])
        tokens = MAIL.Tokens(world.az, TENANT, MAIL.Hider())
        exchange = MAIL.Exchange(TENANT, "lab.example", tokens, world.transport)
        with self.assertRaises(MAIL.Problem):
            exchange.call("Remove-Mailbox", {})

    def test_the_mail_domains_are_required_and_checked(self) -> None:
        world = World()
        for arguments in (
            ("check", "--resource-group", "rg-test"),
            ("check", "--resource-group", "rg-test", "--mail-domain", "not a domain"),
        ):
            code, _ = run(world, *arguments)
            self.assertEqual(code, 1)
        with self.assertRaises(SystemExit):
            run(world, "check", "--resource-group", "g&calc", "--mail-domain", "lab.example")

    def test_a_token_is_never_shown(self) -> None:
        hide = MAIL.Hider()
        hide.add(TOKEN)

        self.assertEqual(hide("a " + TOKEN + " b"), "a [token hidden] b")
        self.assertNotIn("Bearer abcdefghij", hide("Authorization: Bearer abcdefghijklmno"))


if __name__ == "__main__":
    unittest.main()
