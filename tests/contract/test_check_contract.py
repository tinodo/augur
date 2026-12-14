#!/usr/bin/env python3
from __future__ import annotations

import copy
import hashlib
import json
import stat
import shutil
import sys
import tempfile
import unittest
import uuid
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "contract"))
import check_contract as contract  # noqa: E402


class ContractTests(unittest.TestCase):
    def approval(self) -> dict[str, object]:
        return {
            "schemaVersion": 1,
            "kind": "approval",
            "id": "approval-0001",
            "generation": 4,
            "scopeId": "scope-augur-brain",
            "artifactKind": "rule_operation",
            "artifactHash": "a" * 64,
            "operationHash": contract.document_hash(
                self.upsert()
            ),
            "operation": "upsert",
            "reviewer": "review-command",
            "approvedAt": "2026-01-01T00:00:00Z",
            "expiresAt": "2026-12-31T00:00:00Z",
            "revokedAt": None,
        }

    def card(self) -> dict[str, object]:
        value = {
            "schemaVersion": 1,
            "kind": "card",
            "id": "card-availability",
            "version": 2,
            "purpose": "availability_assessment",
            "scenario": "resource_availability",
            "signalTypes": ["availability", "latency"],
            "dimensions": [
                {
                    "name": "severity",
                    "values": ["high", "medium"],
                },
                {
                    "name": "window",
                    "values": [300, 600],
                },
            ],
            "evidenceHashes": ["b" * 64],
            "limitations": ["offline_fixture_only"],
            "epoch": "epoch-2026-01",
            "contentHash": "",
        }
        value["contentHash"] = contract.document_hash(
            value, excluded={"contentHash"}
        )
        return value

    def upsert(self) -> dict[str, object]:
        return {
            "schemaVersion": 1,
            "kind": "rule_operation",
            "operation": "upsert",
            "id": "operation-upsert-0001",
            "generation": 8,
            "scopeId": "scope-augur-brain",
            "target": {
                "resourceId": "resource:augur-brain",
                "incarnation": "incarnation-0001",
            },
            "modelRef": "model:availability-v1",
            "cardRef": "card-availability:2",
            "routeKey": "route:owner-default",
            "expectedRuleHashes": ["c" * 64],
            "proposedCostMicrosUsd": 0,
            "approvalRef": "approval-0001",
            "observedAt": "2026-01-02T03:00:00Z",
            "expiresAt": "2026-01-02T03:05:00Z",
            "idempotencyKey": "idempotency-upsert-0001",
        }

    def cleanup(self) -> dict[str, object]:
        return {
            "schemaVersion": 1,
            "kind": "rule_operation",
            "operation": "cleanup",
            "id": "operation-cleanup-0001",
            "generation": 9,
            "scopeId": "scope-augur-brain",
            "target": {
                "resourceId": "resource:augur-retired",
                "incarnation": "incarnation-0002",
            },
            "ownershipEvidenceHash": "d" * 64,
            "absenceEvidenceHash": "e" * 64,
            "reason": "verified_target_absence",
            "approvalRef": "approval-cleanup-0001",
            "observedAt": "2026-01-02T03:00:00Z",
            "expiresAt": "2026-01-02T03:05:00Z",
            "idempotencyKey": "idempotency-cleanup-0001",
        }

    def cost_hold(self) -> dict[str, object]:
        return {
            "schemaVersion": 1,
            "kind": "cost_hold",
            "id": "hold-0001",
            "operationId": "operation-upsert-0001",
            "scopeId": "scope-augur-brain",
            "amountMicrosUsd": 0,
            "month": "2026-01",
            "status": "reserved",
            "createdAt": "2026-01-02T03:00:00Z",
            "expiresAt": "2026-01-02T03:05:00Z",
        }

    def assert_invalid(
        self,
        value: dict[str, object],
        *,
        as_of: datetime | None = None,
    ) -> None:
        with self.assertRaises(contract.ContractError):
            contract.validate_document(value, as_of=as_of)

    def test_feed_bundle_pin_matches_herald_contract(self) -> None:
        verified = contract.verify_feed_pin(ROOT)
        self.assertEqual(verified["majorVersion"], 2)
        self.assertEqual(
            verified["bundleSha256"],
            "b0ddb57dde8d3eb0888cdd0b2029e28e2788fa06c201f13643d08d1489a75c24",
        )
        pin_schema = contract.load_json(
            ROOT
            / "config"
            / "schemas"
            / "feed-pin.schema.json"
        )
        pin_value = contract.load_json(
            ROOT / contract.PIN_PATH
        )
        contract.validate_schema_value(
            pin_value, pin_schema, root_schema=pin_schema
        )
        bool_pin = copy.deepcopy(pin_value)
        bool_pin["schemaVersion"] = True
        with self.assertRaises(contract.ContractError):
            contract.validate_schema_value(
                bool_pin, pin_schema, root_schema=pin_schema
            )

        with tempfile.TemporaryDirectory() as temporary:
            copied_root = Path(temporary)
            shutil.copytree(
                ROOT / "contracts" / "feed",
                copied_root / "contracts" / "feed",
            )
            pin = json.loads(
                (
                    copied_root
                    / "contracts"
                    / "feed"
                    / "herald-v2.pin.json"
                ).read_text(encoding="utf-8")
            )
            wrong_major = copy.deepcopy(pin)
            wrong_major["majorVersion"] = 1
            pin["bundleSha256"] = "0" * 64
            (
                copied_root
                / "contracts"
                / "feed"
                / "herald-v2.pin.json"
            ).write_text(
                json.dumps(pin), encoding="utf-8"
            )
            with self.assertRaises(contract.ContractError):
                contract.verify_feed_pin(copied_root)
            (
                copied_root
                / "contracts"
                / "feed"
                / "herald-v2.pin.json"
            ).write_text(
                json.dumps(wrong_major), encoding="utf-8"
            )
            with self.assertRaises(contract.ContractError):
                contract.verify_feed_pin(copied_root)
            pin["bundleSha256"] = (
                "b0ddb57dde8d3eb0888cdd0b2029e28e2788fa"
                "06c201f13643d08d1489a75c24"
            )
            (
                copied_root
                / "contracts"
                / "feed"
                / "herald-v2.pin.json"
            ).write_text(
                json.dumps(pin), encoding="utf-8"
            )
            (
                copied_root
                / "contracts"
                / "feed"
                / "herald-v2"
                / "unlisted.txt"
            ).write_text("extra", encoding="utf-8")
            with self.assertRaises(contract.ContractError):
                contract.verify_feed_pin(copied_root)

        drive_pin = contract.load_json(
            ROOT / contract.PIN_PATH
        )
        drive_pin["bundleRoot"] = "D:" + "/outside"
        with tempfile.TemporaryDirectory() as temporary:
            copied_root = Path(temporary)
            shutil.copytree(
                ROOT / "contracts" / "feed",
                copied_root / "contracts" / "feed",
            )
            (
                copied_root
                / "contracts"
                / "feed"
                / "herald-v2.pin.json"
            ).write_text(
                json.dumps(drive_pin), encoding="utf-8"
            )
            with self.assertRaises(contract.ContractError):
                contract.verify_feed_pin(copied_root)
            with self.assertRaises(contract.ContractError):
                contract.verify_feed_pin(
                    copied_root,
                    Path("D:" + "/outside.pin.json"),
                )
            alternate = copied_root / "real.pin.json"
            shutil.copy2(
                copied_root
                / "contracts"
                / "feed"
                / "herald-v2.pin.json",
                alternate,
            )
            with self.assertRaises(contract.ContractError):
                contract.verify_feed_pin(
                    copied_root, Path("real.pin.json")
                )

        subscription_id = str(uuid.UUID(int=1))
        event = {
            "specversion": "1.0",
            "id": "resource-changed-fixture",
            "source": (
                "urn:herald:subscription:"
                + subscription_id
            ),
            "type": "feed.resource.changed.v2",
            "subject": (
                f"/subscriptions/{subscription_id}/resourceGroups/"
                "augur-rg/providers/Microsoft.Storage/"
                "storageAccounts/state"
            ),
            "time": "2026-01-02T03:04:05Z",
            "datacontenttype": "application/json",
            "data": {
                "subscriptionId": subscription_id,
                "resourceType": (
                    "Microsoft.Storage/storageAccounts"
                ),
                "operation": "write",
                "outcome": "Succeeded",
                "occurredAt": "2026-01-02T03:03:55Z",
                "observedAt": "2026-01-02T03:04:05Z",
            },
        }
        self.assertEqual(
            contract.validate_pinned_feed_event(ROOT, event),
            event,
        )
        deeply_nested_event = copy.deepcopy(event)
        deeply_nested_event["extra"] = "x"
        for _ in range(contract.MAX_JSON_DEPTH + 100):
            deeply_nested_event["extra"] = [
                deeply_nested_event["extra"]
            ]
        with self.assertRaises(contract.ContractError):
            contract.validate_pinned_feed_event(
                ROOT, deeply_nested_event
            )
        deleted = copy.deepcopy(event)
        deleted["id"] = "resource-deleted-fixture"
        deleted["type"] = "feed.resource.deleted.v2"
        deleted["data"]["operation"] = "delete"
        self.assertEqual(
            contract.validate_pinned_feed_event(
                ROOT, deleted
            ),
            deleted,
        )
        wrong_major = copy.deepcopy(event)
        wrong_major["type"] = "feed.resource.changed.v1"
        with self.assertRaises(contract.ContractError):
            contract.validate_pinned_feed_event(
                ROOT, wrong_major
            )
        wrong_source = copy.deepcopy(event)
        wrong_source["source"] = (
            "urn:herald:subscription:"
            + str(uuid.UUID(int=2))
        )
        with self.assertRaises(contract.ContractError):
            contract.validate_pinned_feed_event(
                ROOT, wrong_source
            )
        wrong_type = copy.deepcopy(event)
        wrong_type["data"]["resourceType"] = (
            "Microsoft.Compute/virtualMachines"
        )
        with self.assertRaises(contract.ContractError):
            contract.validate_pinned_feed_event(
                ROOT, wrong_type
            )
        wrong_time = copy.deepcopy(event)
        wrong_time["data"]["occurredAt"] = (
            "2026-01-02T03:05:00Z"
        )
        with self.assertRaises(contract.ContractError):
            contract.validate_pinned_feed_event(
                ROOT, wrong_time
            )

        generation = 7
        connected_at = "2026-01-02T03:04:05Z"
        control = {
            "specversion": "1.0",
            "id": (
                "subscription-"
                + hashlib.sha256(
                    (
                        f"{subscription_id}|{generation}|"
                        f"{connected_at}"
                    ).encode("utf-8")
                ).hexdigest()[:32]
            ),
            "source": (
                "urn:herald:subscription:"
                + subscription_id
            ),
            "type": "feed.subscription.connected.v2",
            "time": connected_at,
            "datacontenttype": "application/json",
            "data": {
                "subscriptionId": subscription_id,
                "connectionGeneration": generation,
                "connectedAt": connected_at,
            },
        }
        self.assertEqual(
            contract.validate_pinned_feed_event(
                ROOT, control
            ),
            control,
        )
        bad_control_id = copy.deepcopy(control)
        bad_control_id["id"] = "subscription-wrong"
        with self.assertRaises(contract.ContractError):
            contract.validate_pinned_feed_event(
                ROOT, bad_control_id
            )
        bad_control_generation = copy.deepcopy(control)
        bad_control_generation["data"][
            "connectionGeneration"
        ] = contract.MAX_SAFE_INTEGER + 1
        bad_control_generation["id"] = (
            "subscription-"
            + hashlib.sha256(
                (
                    f"{subscription_id}|"
                    f"{bad_control_generation['data']['connectionGeneration']}|"
                    f"{connected_at}"
                ).encode("utf-8")
            ).hexdigest()[:32]
        )
        with self.assertRaises(contract.ContractError):
            contract.validate_pinned_feed_event(
                ROOT, bad_control_generation
            )
        bad_subject_group = copy.deepcopy(event)
        bad_subject_group["subject"] = (
            bad_subject_group["subject"].replace(
                "augur-rg", "!!!bad!!!"
            )
        )
        with self.assertRaises(contract.ContractError):
            contract.validate_pinned_feed_event(
                ROOT, bad_subject_group
            )

    def test_upsert_and_cleanup_are_separate_contracts(self) -> None:
        upsert = self.upsert()
        cleanup = self.cleanup()
        self.assertEqual(
            contract.validate_document(upsert), upsert
        )
        self.assertEqual(
            contract.validate_document(cleanup), cleanup
        )

        missing_card = copy.deepcopy(upsert)
        missing_card.pop("cardRef")
        self.assert_invalid(missing_card)
        huge_generation = copy.deepcopy(upsert)
        huge_generation["generation"] = 2 ** 80
        self.assert_invalid(huge_generation)
        cleanup_with_model = copy.deepcopy(cleanup)
        cleanup_with_model["modelRef"] = "model:forbidden"
        self.assert_invalid(cleanup_with_model)
        cleanup_with_route = copy.deepcopy(cleanup)
        cleanup_with_route["routeKey"] = "route:forbidden"
        self.assert_invalid(cleanup_with_route)

        extra_recipient = copy.deepcopy(upsert)
        extra_recipient["recipients"] = [
            "operator" + chr(64) + "example.invalid"
        ]
        self.assert_invalid(extra_recipient)
        executable = copy.deepcopy(upsert)
        executable["notes"] = "run command now"
        self.assert_invalid(executable)
        bad_route = copy.deepcopy(upsert)
        bad_route["routeKey"] = (
            "route:mailto:ops" + chr(64) + "example.invalid"
        )
        self.assert_invalid(bad_route)
        secondary_scheme_route = copy.deepcopy(upsert)
        secondary_scheme_route["routeKey"] = (
            "route:actionGroup:ag-1"
        )
        self.assert_invalid(secondary_scheme_route)
        executable_route = copy.deepcopy(upsert)
        executable_route["routeKey"] = "route:curl"
        self.assert_invalid(executable_route)
        for executable_ref in (
            "iex",
            "invoke_expression",
            "powershell7",
            "pwsh7",
            "python312",
            "powershellScript",
            "PowerShell",
            "PowerShellRun",
            "RunPowerShell",
            "WindowsPowerShell",
            "INVOKECommand",
            "POWERSHELLRun",
            "RUNScript",
            "CMDExe",
            "RUNINVOKE",
            "RUNSCRIPT",
            "MYSCRIPTRun",
            "RUNCMD",
            "MYCMDRun",
            "RUNPYTHON",
            "MYPYTHON3",
            "2python",
            "v2python",
            "3cmd",
            "v1invoke",
            "2script",
            "MY3script",
            "run2cmd",
            "ps1script",
            "RUNSCRIPTV1",
            "MYSCRIPTFILE",
            "GETSCRIPT",
            "CSCRIPT",
            "WSCRIPT",
            "RUNINVOKERESTMETHOD",
            "GETINVOKE",
            "MYCMDLINE",
            "WINCMD",
            "MYPYTHONAPP",
            "USEPYTHON3",
            "CPYTHON",
            "runpython312app",
            "mycmd2now",
            "RUNEXE",
            "RUNSH",
            "RUNSHELL",
            "RUNCURL",
            "RUNWGET",
            "RUNSSH",
            "RUNIEX",
            "GETEXE",
            "GETSH",
            "MYCURL",
            "azurerunsh",
            "r.u.n.e.x.e",
            "r.u.n.s.h",
            "r.u.n.s.h.e.l.l",
            "r.u.n.c.u.r.l",
            "e.x.e",
            "c.u.r.l",
            "p.y.t.h.o.n",
            "a.z",
            "runaz",
            "p1y1t1h1o1n",
            "s5h",
            "a.z.json",
            "a.z.csv",
            "a.z.x.y",
            "a.z.csv.gz",
            "r.u.n.a.z.json",
            "r.u.n.a.z.csv",
            "r.u.n.a.z.csv.gz",
            "a.z.x.y",
            "a.z.csv.gz",
            "s5h.json",
            "s5h.csv",
            "doaz1",
            "a1z1",
            "a.z1",
            "a.z.1",
            "x.a.z",
            "x.a.z.csv",
            "x.runaz.json",
            "x.doaz1.json",
            "x.s5h.json",
            "xAZ",
            "xS5h",
            "scopeXS5H",
            "az1.xAZ1",
            "az2-xAZ2",
            "xaz1",
            "az1.xaz1",
            "az2-xaz2",
            "run-script-substring",
            "run1-script-substring",
            "run-1-script-substring",
            "r.u.n1-script-substring",
            "d-o-script-substring",
            "d1o-script-substring",
            "d-1-o-script-substring",
            "r1un-script-substring",
            "route:actionGroup-1",
            "route:recipient",
        ):
            with self.subTest(executable_ref=executable_ref):
                token = copy.deepcopy(upsert)
                token["routeKey"] = (
                    executable_ref
                    if executable_ref.startswith("route:")
                    else "route:" + executable_ref
                )
                self.assert_invalid(token)
        bad_card_ref = copy.deepcopy(upsert)
        bad_card_ref["cardRef"] = "card-availability@2"
        self.assert_invalid(bad_card_ref)
        longest_card_ref = copy.deepcopy(upsert)
        longest_card_ref["cardRef"] = (
            "a" * 112
            + ":"
            + str(contract.MAX_SAFE_INTEGER)
        )
        self.assertEqual(
            contract.validate_document(longest_card_ref),
            longest_card_ref,
        )
        too_long_card_ref = copy.deepcopy(upsert)
        too_long_card_ref["cardRef"] = "a" * 113 + ":1"
        self.assert_invalid(too_long_card_ref)
        too_large_card_version = copy.deepcopy(upsert)
        too_large_card_version["cardRef"] = (
            "a:9007199254740992"
        )
        self.assert_invalid(too_large_card_version)
        bad_model_ref = copy.deepcopy(upsert)
        bad_model_ref["modelRef"] = "upstream:availability"
        self.assert_invalid(bad_model_ref)
        executable_dimension = copy.deepcopy(self.card())
        executable_dimension["dimensions"][0]["values"] = [
            "powershell.exe"
        ]
        executable_dimension["contentHash"] = (
            contract.document_hash(
                executable_dimension,
                excluded={"contentHash"},
            )
        )
        self.assert_invalid(executable_dimension)
        for executable_name in (
            "cmd.exe",
            "bash.exe",
            "python.exe",
            "actionGroup",
            "typeRecipe",
        ):
            with self.subTest(executable_name=executable_name):
                executable_value = copy.deepcopy(self.card())
                executable_value["dimensions"][0][
                    "values"
                ] = [executable_name]
                executable_value["contentHash"] = (
                    contract.document_hash(
                        executable_value,
                        excluded={"contentHash"},
                    )
                )
                self.assert_invalid(executable_value)
        with self.assertRaises(contract.ContractError):
            contract.reject_executable_content(
                {"type_recipe": "generated"}
            )
        with self.assertRaises(contract.ContractError):
            contract.reject_executable_content(
                {
                    "recipient": (
                        "ops" + chr(64) + "example.invalid"
                    )
                }
            )
        for forbidden_key in (
            "script",
            "my_recipient",
            "actionGroupRef",
            "typeRecipeRef",
            "resourceKindRecipeId",
            "RUNSCRIPT",
            "RUNCMD",
            "MYCMDRun",
            "script1",
            "exe1",
            "my_script",
            "inlineScript",
            "scriptRef",
            "powershell",
            "powershellScript",
            "pwsh",
            "invokeCommand",
            "pythonCode",
            "cmd",
            "code",
            "a.z",
            "s5h",
            "p1y1t1h1o1n",
            "a.z.json",
            "s5h.json",
            "doaz1",
            "a.z1",
            "a.z.1",
            "x.a.z",
            "x.runaz.json",
            "x.doaz1.json",
            "x.s5h.json",
            "xAZ",
            "xS5h",
            "scopeXS5H",
            "az1.xAZ1",
            "az2-xAZ2",
            "xaz1",
            "az1.xaz1",
            "az2-xaz2",
            "run-script-substring",
            "run1-script-substring",
            "run-1-script-substring",
            "r.u.n1-script-substring",
            "d-o-script-substring",
            "d1o-script-substring",
            "d-1-o-script-substring",
            "r1un-script-substring",
        ):
            with self.subTest(forbidden_key=forbidden_key):
                with self.assertRaises(
                    contract.ContractError
                ):
                    contract.reject_executable_content(
                        {forbidden_key: "x"}
                    )
        for allowed in (
            "azure",
            "azure-monitor",
            "shared",
            "show",
            "short",
            "shard",
            "shadow",
            "shutdown",
            "exempt",
            "example",
            "execution",
            "execute",
            "executable",
            "node",
            "nodepool",
            "topaz",
            "runazure",
            "publish",
            "exercise",
            "hash",
            "hashes",
            "bashful",
            "english",
            "finish",
            "fashion",
            "az1",
            "az2",
            "az1.csv",
            "az1.csv.gz",
            "scope-az1.csv.gz",
            "scope-az2.x.y",
            "subscription-description",
            "script-substring",
            "prefix-script-substring",
        ):
            with self.subTest(allowed=allowed):
                contract.reject_executable_content(allowed)
                contract.reject_executable_content(
                    {"subscription-description": allowed}
                )
        contract.reject_executable_content(
            {"reasonCode": "valid"}
        )
        benign_operation = self.upsert()
        benign_operation["scopeId"] = "scope-azure-prod"
        benign_operation["routeKey"] = "route:shared-default"
        self.assertEqual(
            contract.validate_document(benign_operation),
            benign_operation,
        )

    @unittest.skipUnless(
        contract.os.name == "nt",
        "Windows reparse attributes are required",
    )
    def test_native_reparse_attributes_are_rejected(self) -> None:
        details = SimpleNamespace(
            st_mode=stat.S_IFDIR,
            st_file_attributes=getattr(
                stat,
                "FILE_ATTRIBUTE_REPARSE_POINT",
                0x400,
            ),
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with (
                patch.object(
                    Path, "is_symlink", return_value=False
                ),
                patch.object(
                    Path, "is_junction", return_value=False
                ),
                patch.object(
                    Path, "stat", return_value=details
                ),
            ):
                with self.assertRaises(contract.ContractError):
                    contract.reject_link_components(
                        root,
                        Path("redirect"),
                        "feed-pin.redirect",
                        leaf_kind="directory",
                    )
        entry = Mock()
        entry.path = str(
            Path("C:") / "redirect"
            if contract.os.name == "nt"
            else Path("redirect")
        )
        entry.is_symlink.return_value = False
        entry.is_junction.return_value = False
        entry.stat.return_value = details
        with patch.object(
            contract.os, "scandir", return_value=[entry]
        ):
            with self.assertRaises(contract.ContractError):
                contract.scan_bundle_tree(
                    Path("C:") / "bundle"
                )

    def test_portable_operation_fixtures_match_contracts(
        self,
    ) -> None:
        for relative in (
            "contracts/fixtures/upsert.valid.json",
            "contracts/fixtures/cleanup.valid.json",
        ):
            with self.subTest(relative=relative):
                value = contract.load_json(
                    ROOT / Path(*relative.split("/"))
                )
                self.assertEqual(
                    contract.validate_document(value), value
                )
        invalid = contract.load_json(
            ROOT
            / "contracts"
            / "fixtures"
            / "upsert-missing-card.invalid.json"
        )
        self.assert_invalid(invalid)

    def test_published_schemas_match_portable_fixtures(
        self,
    ) -> None:
        schema = contract.load_json(
            ROOT
            / "config"
            / "schemas"
            / "autopilot-contracts.schema.json"
        )
        for relative in (
            "contracts/fixtures/upsert.valid.json",
            "contracts/fixtures/cleanup.valid.json",
        ):
            with self.subTest(relative=relative):
                value = contract.load_json(
                    ROOT / Path(*relative.split("/"))
                )
                contract.validate_schema_value(
                    value, schema, root_schema=schema
                )
                contract.validate_document(value)
        invalid = contract.load_json(
            ROOT
            / "contracts"
            / "fixtures"
            / "upsert-missing-card.invalid.json"
        )
        with self.assertRaises(contract.ContractError):
            contract.validate_schema_value(
                invalid, schema, root_schema=schema
            )
        bool_version = copy.deepcopy(
            contract.load_json(
                ROOT
                / "contracts"
                / "fixtures"
                / "upsert.valid.json"
            )
        )
        bool_version["schemaVersion"] = True
        with self.assertRaises(contract.ContractError):
            contract.validate_schema_value(
                bool_version, schema, root_schema=schema
            )
        for invalid_ref in (
            "a" * 113 + ":1",
            "a:9007199254740992",
        ):
            with self.subTest(invalid_ref=invalid_ref):
                malformed_ref = copy.deepcopy(
                    contract.load_json(
                        ROOT
                        / "contracts"
                        / "fixtures"
                        / "upsert.valid.json"
                    )
                )
                malformed_ref["cardRef"] = invalid_ref
                with self.assertRaises(
                    contract.ContractError
                ):
                    contract.validate_schema_value(
                        malformed_ref,
                        schema,
                        root_schema=schema,
                    )
        maximum_ref = contract.load_json(
            ROOT
            / "contracts"
            / "fixtures"
            / "upsert.valid.json"
        )
        maximum_ref["cardRef"] = (
            "a" * 112
            + ":"
            + str(contract.MAX_SAFE_INTEGER)
        )
        contract.validate_schema_value(
            maximum_ref, schema, root_schema=schema
        )
        contract.validate_document(maximum_ref)

    def test_pinned_registry_conditional_schema_is_evaluated(
        self,
    ) -> None:
        registry_schema = contract.load_json(
            ROOT
            / "contracts"
            / "feed"
            / "herald-v2"
            / "registry"
            / "schema"
            / "subscriber-registry.schema.json"
        )
        subscription_id = str(uuid.UUID(int=1))
        registry = {
            "schemaVersion": 1,
            "entryId": "augur-archive",
            "consumerId": "augur",
            "revision": 2,
            "reviewedAt": "2026-01-01T00:00:00Z",
            "reviewExpiresAt": "2026-12-31T00:00:00Z",
            "scope": {
                "subscriptionId": subscription_id,
                "resourceGroups": ["augur-rg"],
                "resourceTypes": [
                    "Microsoft.Storage/storageAccounts"
                ],
                "operations": ["write", "delete"],
                "eventTypes": [
                    "feed.resource.changed.v2",
                    "feed.resource.deleted.v2",
                ],
            },
            "destination": {
                "type": "storage_queue",
                "resourceId": (
                    f"/subscriptions/{subscription_id}/"
                    "resourceGroups/augur-rg/providers/"
                    "Microsoft.Storage/storageAccounts/state/"
                    "queueServices/default/queues/events"
                ),
            },
            "deliveryIdentityRef": "augur-delivery",
            "retry": {
                "maxAttempts": 5,
                "initialBackoffSeconds": 30,
            },
            "enabled": True,
        }
        contract.validate_schema_value(
            registry,
            registry_schema,
            root_schema=registry_schema,
        )
        wrong_destination = copy.deepcopy(registry)
        wrong_destination["destination"]["resourceId"] = (
            wrong_destination["destination"][
                "resourceId"
            ].replace("Microsoft.Storage", "Microsoft.Compute")
        )
        with self.assertRaises(contract.ContractError):
            contract.validate_schema_value(
                wrong_destination,
                registry_schema,
                root_schema=registry_schema,
            )
        contradictory = copy.deepcopy(registry)
        contradictory["scope"]["eventTypes"] = [
            "feed.resource.deleted.v2",
            "feed.subscription.connected.v2",
        ]
        contradictory["scope"]["operations"] = ["write"]
        with self.assertRaises(contract.ContractError):
            contract.validate_schema_value(
                contradictory,
                registry_schema,
                root_schema=registry_schema,
            )
        for value in ("text", None):
            contract.validate_schema_value(
                value,
                {"type": ["string", "null"]},
            )
        for invalid_number in (0.2, float("nan")):
            with self.assertRaises(
                contract.ContractError
            ):
                contract.validate_schema_value(
                    invalid_number,
                    {
                        "type": "number",
                        "minimum": 0.5,
                        "maximum": 1.5,
                    },
                )
        contract.validate_schema_value(
            1.4,
            {
                "type": "number",
                "minimum": 0.5,
                "maximum": 1.5,
            },
        )
        with self.assertRaises(contract.ContractError):
            contract.validate_schema_value(
                [1, 1.0],
                {
                    "type": "array",
                    "uniqueItems": True,
                },
            )
        with self.assertRaises(contract.ContractError):
            contract.validate_schema_value(
                {1: "mixed-key"},
                {"const": {"b": 2}},
            )
        huge_integer = 10 ** 4301
        with self.assertRaises(contract.ContractError):
            contract.validate_schema_value(
                huge_integer,
                {"const": 1},
            )
        for malformed_type in (None, 123, False, {}, []):
            with self.subTest(malformed_type=malformed_type):
                with self.assertRaises(
                    contract.SchemaDefinitionError
                ):
                    contract.validate_schema_value(
                        "x", {"type": malformed_type}
                    )
        malformed_schemas = (
            {"not": {"type": []}},
            {"anyOf": [{"type": []}, {"type": "string"}]},
            {"allOf": [{"type": "string"}], "enum": []},
            {"type": "array", "items": None},
            {"type": "object", "required": 123},
            {"type": "string", "pattern": "["},
            {
                "type": "object",
                "properties": {
                    "x": {chr(36) + "ref": None}
                },
            },
            {
                "$" + "defs": {
                    "bad": {chr(36) + "ref": None}
                },
                "type": "string",
            },
            {
                chr(36) + "ref": "https://example.invalid/schema"
            },
            {
                "type": "object",
                "unevaluatedProperties": {
                    chr(36) + "ref": None
                },
            },
            {
                "type": "object",
                "unevaluatedProperties": False,
            },
            {
                "type": "array",
                "unevaluatedItems": False,
            },
            {
                "type": "array",
                "prefixItems": [{"type": "string"}],
            },
            {
                "type": "object",
                "patternProperties": {
                    ".*": {"type": "string"}
                },
            },
            {
                "type": "object",
                "propertyNames": {"type": "string"},
            },
            {
                "type": "object",
                "dependentSchemas": {
                    "x": {"type": "string"}
                },
            },
            {
                "type": "object",
                "dependentRequired": {"x": ["y"]},
            },
            {
                "definitions": {
                    "x": {"type": "string"}
                }
            },
            {"type": "number", "exclusiveMinimum": 0},
            {"type": "number", "multipleOf": 2},
            {
                "type": "array",
                "contains": {},
                "minContains": 1,
            },
            {"type": ["string", "string"]},
            {
                "type": "object",
                "required": ["x", "x"],
            },
            {"$" + "defs": {1: {"type": "string"}}},
            {
                chr(36) + "defs": {
                    "a": {
                        chr(36) + "ref": "#/" + chr(36) + "defs/a"
                    }
                },
                chr(36) + "ref": "#/" + chr(36) + "defs/a",
            },
        )
        for malformed_schema in malformed_schemas:
            with self.subTest(schema=malformed_schema):
                with self.assertRaises(
                    contract.SchemaDefinitionError
                ):
                    contract.validate_schema_value(
                        "x", malformed_schema
                    )
        with self.assertRaises(
            contract.SchemaDefinitionError
        ):
            contract.validate_schema_value(
                "x",
                {"type": "array", "items": {"type": []}},
                root_schema={},
            )
        cyclic_schema: dict[str, object] = {
            "type": "array"
        }
        cyclic_schema["items"] = cyclic_schema
        with self.assertRaises(
            contract.SchemaDefinitionError
        ):
            contract.validate_schema_value([], cyclic_schema)

    def test_json_schema_validation_rejects_excessive_nesting(
        self,
    ) -> None:
        deeply_nested = "x"
        for _ in range(contract.MAX_JSON_DEPTH + 2):
            deeply_nested = [deeply_nested]
        with self.assertRaises(contract.ContractError):
            contract.validate_schema_value(
                deeply_nested, {"type": "array"}
            )

        deeply_nested_schema: dict[str, object] = {
            "type": "string"
        }
        for _ in range(contract.MAX_JSON_DEPTH + 2):
            deeply_nested_schema = {
                "not": deeply_nested_schema
            }
        with self.assertRaises(
            contract.SchemaDefinitionError
        ):
            contract.validate_schema_value(
                "x", deeply_nested_schema
            )
        with self.assertRaises(
            contract.SchemaDefinitionError
        ):
            contract.validate_schema_value(
                "x",
                {
                    "type": "string",
                    "unevaluatedProperties": False,
                },
                root_schema={},
            )

    def test_all_contract_kinds_match_published_schema(
        self,
    ) -> None:
        schema = contract.load_json(
            ROOT
            / "config"
            / "schemas"
            / "autopilot-contracts.schema.json"
        )
        documents = [
            self.approval(),
            self.card(),
            self.upsert(),
            self.cleanup(),
            self.cost_hold(),
            {
                "schemaVersion": 1,
                "kind": "outcome",
                "id": "outcome-observed",
                "operationId": "operation-upsert-0001",
                "scopeId": "scope-augur-brain",
                "primary": "observed",
                "reasonCode": "assessment_complete",
                "recordedAt": "2026-01-02T03:00:00Z",
            },
            {
                "schemaVersion": 1,
                "kind": "operator_command",
                "id": "command-stop-apply",
                "command": "stop_apply",
                "scopeId": "scope-augur-brain",
                "approvalRef": "approval-stop-apply",
                "requestedBy": "command:approved-stop",
                "requestedAt": "2026-01-02T03:00:00Z",
                "idempotencyKey": "idempotency-stop-apply",
            },
            {
                "schemaVersion": 1,
                "kind": "telemetry",
                "id": "telemetry-complete",
                "assessmentId": "assessment-0001",
                "scopeId": "scope-augur-brain",
                "outcome": "observed",
                "inputHashes": ["c" * 64],
                "recordedAt": "2026-01-02T03:00:00Z",
                "reasonCode": "assessment_complete",
                "measures": {
                    "admittedResources": 1,
                    "rulesPending": 0,
                    "lastObservedAgeSeconds": 60,
                },
            },
        ]
        for document in documents:
            with self.subTest(kind=document["kind"]):
                contract.validate_schema_value(
                    document, schema, root_schema=schema
                )
                if document["kind"] == "approval":
                    contract.validate_document(
                        document,
                        as_of=datetime(
                            2026, 1, 2,
                            tzinfo=timezone.utc,
                        ),
                    )
                else:
                    contract.validate_document(document)
        with self.assertRaises(contract.ContractError):
            contract.validate_document(
                self.card(), as_of="not-a-datetime"
            )

    def test_approvals_are_bounded_and_current(self) -> None:
        approval = self.approval()
        as_of = datetime(
            2026, 6, 1, tzinfo=timezone.utc
        )
        self.assertEqual(
            contract.validate_document(approval, as_of=as_of),
            approval,
        )
        expired = copy.deepcopy(approval)
        self.assert_invalid(
            expired,
            as_of=datetime(
                2027, 1, 1, tzinfo=timezone.utc
            ),
        )
        before_review = copy.deepcopy(approval)
        self.assert_invalid(
            before_review,
            as_of=datetime(
                2025, 12, 31, tzinfo=timezone.utc
            ),
        )
        revoked = copy.deepcopy(approval)
        revoked["revokedAt"] = "2026-05-01T00:00:00Z"
        self.assert_invalid(revoked, as_of=as_of)
        revoked_after_expiry = copy.deepcopy(approval)
        revoked_after_expiry["revokedAt"] = (
            "2030-01-01T00:00:00Z"
        )
        self.assert_invalid(
            revoked_after_expiry, as_of=as_of
        )
        mismatched = copy.deepcopy(approval)
        mismatched["artifactHash"] = "invalid"
        self.assert_invalid(mismatched, as_of=as_of)
        with self.assertRaises(contract.ContractError):
            contract.validate_document(approval)
        with self.assertRaises(contract.ContractError):
            contract.validate_document(
                approval, as_of="2026-06-01T00:00:00Z"
            )
        with self.assertRaises(contract.ContractError):
            contract.validate_document(
                revoked,
                as_of=datetime(2026, 6, 1),
            )

    def test_approval_binds_exact_card_or_cleanup_operation(
        self,
    ) -> None:
        as_of = datetime(
            2026, 1, 2, 3, 1, tzinfo=timezone.utc
        )
        card = self.card()
        upsert = self.upsert()
        approval = self.approval()
        approval["artifactKind"] = "card"
        approval["artifactHash"] = card["contentHash"]
        approval["approvedAt"] = "2026-01-02T03:00:00Z"
        approval["expiresAt"] = "2026-01-02T03:05:00Z"
        approval["generation"] = upsert["generation"]
        operation, bound_approval, bound_card = (
            contract.validate_operation_bundle(
                upsert,
                approval,
                card_value=card,
                as_of=as_of,
            )
        )
        self.assertEqual(operation, upsert)
        self.assertEqual(bound_approval, approval)
        self.assertEqual(bound_card, card)
        for field, value in (
            (
                "target",
                {
                    "resourceId": "resource:tampered",
                    "incarnation": "incarnation:tampered",
                },
            ),
            ("routeKey", "route:tampered"),
            ("modelRef", "model:tampered"),
            ("expectedRuleHashes", ["f" * 64]),
            ("proposedCostMicrosUsd", 100_000_000),
            ("idempotencyKey", "idempotency:tampered"),
        ):
            with self.subTest(field=field):
                tampered = copy.deepcopy(upsert)
                tampered[field] = value
                with self.assertRaises(contract.ContractError):
                    contract.validate_operation_bundle(
                        tampered,
                        approval,
                        card_value=card,
                        as_of=as_of,
                    )
        tampered_approval = copy.deepcopy(approval)
        tampered_approval["operationHash"] = "f" * 64
        with self.assertRaises(contract.ContractError):
            contract.validate_operation_bundle(
                upsert,
                tampered_approval,
                card_value=card,
                as_of=as_of,
            )

        wrong_card = copy.deepcopy(card)
        wrong_card["version"] = 3
        wrong_card["contentHash"] = contract.document_hash(
            wrong_card, excluded={"contentHash"}
        )
        with self.assertRaises(contract.ContractError):
            contract.validate_operation_bundle(
                upsert,
                approval,
                card_value=wrong_card,
                as_of=as_of,
            )

        cleanup = self.cleanup()
        cleanup_approval = self.approval()
        cleanup_approval["id"] = cleanup["approvalRef"]
        cleanup_approval["artifactKind"] = "rule_operation"
        cleanup_approval["operation"] = "cleanup"
        cleanup_approval["generation"] = cleanup["generation"]
        cleanup_approval["approvedAt"] = "2026-01-02T03:00:00Z"
        cleanup_approval["expiresAt"] = "2026-01-02T03:05:00Z"
        cleanup_approval["artifactHash"] = (
            contract.document_hash(cleanup)
        )
        cleanup_approval["operationHash"] = (
            cleanup_approval["artifactHash"]
        )
        self.assertEqual(
            contract.validate_operation_bundle(
                cleanup,
                cleanup_approval,
                as_of=as_of,
            )[0],
            cleanup,
        )

        stale_operation = copy.deepcopy(upsert)
        with self.assertRaises(contract.ContractError):
            contract.validate_document(
                stale_operation,
                as_of=datetime(
                    2030, 1, 1, tzinfo=timezone.utc
                ),
            )
        long_lived_approval = copy.deepcopy(approval)
        long_lived_approval["expiresAt"] = (
            "2031-01-01T00:00:00Z"
        )
        with self.assertRaises(contract.ContractError):
            contract.validate_operation_bundle(
                stale_operation,
                long_lived_approval,
                card_value=card,
                as_of=datetime(
                    2030, 1, 1, tzinfo=timezone.utc
                ),
            )

    def test_cards_canonical_hash_and_finite_dimensions(self) -> None:
        card = self.card()
        self.assertEqual(contract.validate_document(card), card)
        first = contract.canonical_json_bytes(card)
        reversed_order = dict(
            reversed(list(card.items()))
        )
        self.assertEqual(
            first,
            contract.canonical_json_bytes(reversed_order),
        )
        self.assertEqual(
            contract.document_hash(
                card, excluded={"contentHash"}
            ),
            card["contentHash"],
        )

        bad_hash = copy.deepcopy(card)
        bad_hash["contentHash"] = "f" * 64
        self.assert_invalid(bad_hash)
        bad_dimension = copy.deepcopy(card)
        bad_dimension["dimensions"][0]["values"] = list(
            range(26)
        )
        self.assert_invalid(bad_dimension)
        huge_dimension = copy.deepcopy(card)
        huge_dimension["dimensions"][0]["values"] = [
            2 ** 80
        ]
        self.assert_invalid(huge_dimension)
        bad_series = copy.deepcopy(card)
        bad_series["dimensions"] = [
            {
                "name": f"dimension-{index}",
                "values": list(range(25)),
            }
            for index in range(3)
        ]
        self.assert_invalid(bad_series)
        forbidden = copy.deepcopy(card)
        forbidden["resourceKindRecipe"] = {
            "type": "generated"
        }
        self.assert_invalid(forbidden)
        longest_card = copy.deepcopy(card)
        longest_card["id"] = "a" * 112
        longest_card["version"] = contract.MAX_SAFE_INTEGER
        longest_card["contentHash"] = (
            contract.document_hash(
                longest_card,
                excluded={"contentHash"},
            )
        )
        self.assertEqual(
            contract.validate_document(longest_card),
            longest_card,
        )
        too_long_card = copy.deepcopy(card)
        too_long_card["id"] = "a" * 113
        too_long_card["contentHash"] = (
            contract.document_hash(
                too_long_card,
                excluded={"contentHash"},
            )
        )
        self.assert_invalid(too_long_card)
        case_variant = copy.deepcopy(card)
        case_variant["dimensions"] = [
            {"name": "A", "values": ["one"]},
            {"name": "a", "values": ["two"]},
        ]
        case_variant["contentHash"] = (
            contract.document_hash(
                case_variant,
                excluded={"contentHash"},
            )
        )
        self.assertEqual(
            contract.validate_document(case_variant),
            case_variant,
        )
        case_signals = copy.deepcopy(card)
        case_signals["signalTypes"] = ["availability", "Availability"]
        case_signals["contentHash"] = (
            contract.document_hash(
                case_signals,
                excluded={"contentHash"},
            )
        )
        self.assertEqual(
            contract.validate_document(case_signals),
            case_signals,
        )
        benign_subscription_word = copy.deepcopy(card)
        benign_subscription_word["limitations"] = [
            "subscription-description"
        ]
        benign_subscription_word["contentHash"] = (
            contract.document_hash(
                benign_subscription_word,
                excluded={"contentHash"},
            )
        )
        self.assertEqual(
            contract.validate_document(
                benign_subscription_word
            ),
            benign_subscription_word,
        )
        duplicate_name = copy.deepcopy(case_variant)
        duplicate_name["dimensions"] = [
            {"name": "region", "values": ["one"]},
            {"name": "region", "values": ["two"]},
        ]
        duplicate_name["contentHash"] = (
            contract.document_hash(
                duplicate_name,
                excluded={"contentHash"},
            )
        )
        self.assert_invalid(duplicate_name)
        duplicate_dimension = copy.deepcopy(case_variant)
        duplicate_dimension["dimensions"].append(
            copy.deepcopy(
                duplicate_dimension["dimensions"][0]
            )
        )
        duplicate_dimension["contentHash"] = (
            contract.document_hash(
                duplicate_dimension,
                excluded={"contentHash"},
            )
        )
        self.assert_invalid(duplicate_dimension)

    def test_cost_holds_and_outcomes_are_bounded(self) -> None:
        hold = self.cost_hold()
        self.assertEqual(contract.validate_document(hold), hold)
        negative = copy.deepcopy(hold)
        negative["amountMicrosUsd"] = -1
        self.assert_invalid(negative)
        bad_status = copy.deepcopy(hold)
        bad_status["status"] = "released-without-evidence"
        self.assert_invalid(bad_status)
        bad_month = copy.deepcopy(hold)
        bad_month["month"] = "2026-99"
        self.assert_invalid(bad_month)
        zero_year_month = copy.deepcopy(hold)
        zero_year_month["month"] = "0000-01"
        self.assert_invalid(zero_year_month)
        wrong_created_month = copy.deepcopy(hold)
        wrong_created_month["month"] = "2026-02"
        self.assert_invalid(wrong_created_month)
        long_hold = copy.deepcopy(hold)
        long_hold["expiresAt"] = "2026-12-31T00:00:00Z"
        self.assert_invalid(long_hold)
        self.assert_invalid(
            hold,
            as_of=datetime(
                2030, 1, 1, tzinfo=timezone.utc
            ),
        )

        for outcome in contract.OUTCOMES:
            value = {
                "schemaVersion": 1,
                "kind": "outcome",
                "id": f"outcome-{outcome}",
                "operationId": "operation-upsert-0001",
                "scopeId": "scope-augur-brain",
                "primary": outcome,
                "reasonCode": "contract_test",
                "recordedAt": "2026-01-02T03:00:00Z",
            }
            self.assertEqual(
                contract.validate_document(value), value
            )
        unknown = {
            "schemaVersion": 1,
            "kind": "outcome",
            "id": "outcome-unknown",
            "operationId": "operation-upsert-0001",
            "scopeId": "scope-augur-brain",
            "primary": "invented",
            "reasonCode": "contract_test",
            "recordedAt": "2026-01-02T03:00:00Z",
        }
        self.assert_invalid(unknown)

    def test_operator_commands_and_telemetry_are_typed(self) -> None:
        command = {
            "schemaVersion": 1,
            "kind": "operator_command",
            "id": "command-stop-0001",
            "command": "stop_apply",
            "scopeId": "scope-augur-brain",
            "approvalRef": "approval-stop-0001",
            "requestedBy": "command:approved-stop",
            "requestedAt": "2026-01-02T03:00:00Z",
            "idempotencyKey": "idempotency-stop-0001",
        }
        telemetry = {
            "schemaVersion": 1,
            "kind": "telemetry",
            "id": "telemetry-0001",
            "assessmentId": "assessment-0001",
            "scopeId": "scope-augur-brain",
            "outcome": "observed",
            "inputHashes": ["c" * 64],
            "recordedAt": "2026-01-02T03:00:00Z",
            "reasonCode": "assessment_complete",
            "measures": {
                "admittedResources": 1,
                "rulesPending": 0,
                "lastObservedAgeSeconds": 60,
            },
        }
        self.assertEqual(
            contract.validate_document(command), command
        )
        self.assertEqual(
            contract.validate_document(telemetry), telemetry
        )
        bad_command = copy.deepcopy(command)
        bad_command["command"] = "select_recipient"
        self.assert_invalid(bad_command)
        bad_command_text = copy.deepcopy(command)
        bad_command_text["id"] = "invoke-expression"
        self.assert_invalid(bad_command_text)
        bad_telemetry = copy.deepcopy(telemetry)
        bad_telemetry["measures"]["rawClaims"] = ["secret"]
        self.assert_invalid(bad_telemetry)

    def test_canonical_ids_are_stable_and_fall_closed(self) -> None:
        first = contract.canonical_id(
            "approval",
            "scope-augur-brain",
            4,
            "a" * 64,
        )
        same = contract.canonical_id(
            "approval",
            "scope-augur-brain",
            4,
            "a" * 64,
        )
        different = contract.canonical_id(
            "approval",
            "scope-augur-brain",
            5,
            "a" * 64,
        )
        self.assertEqual(first, same)
        self.assertNotEqual(first, different)
        self.assertRegex(first, r"^approval:[0-9a-f]{32}$")
        with self.assertRaises(contract.ContractError):
            contract.canonical_id("approval")
        with self.assertRaises(contract.ContractError):
            contract.canonical_id(
                "approval", {"unserializable": {1, 2}}
            )
        with self.assertRaises(contract.ContractError):
            contract.canonical_id("approval", True)
        with self.assertRaises(contract.ContractError):
            contract.canonical_id("bad prefix", "value")
        with self.assertRaises(contract.ContractError):
            contract.canonical_id("a" * 100, "value")
        cyclic: list[object] = []
        cyclic.append(cyclic)
        with self.assertRaises(contract.ContractError):
            contract.canonical_json_bytes(cyclic)

    def test_unhashable_fields_fail_as_contract_errors(
        self,
    ) -> None:
        mutations = (
            (
                {"kind": []},
                "kind",
            ),
            (
                {1: "non-string-key"},
                "object-key",
            ),
            (
                {
                    **self.approval(),
                    "artifactKind": [],
                },
                "artifactKind",
            ),
            (
                {
                    **self.approval(),
                    "operation": {},
                },
                "operation",
            ),
            (
                {
                    **self.cleanup(),
                    "reason": [],
                },
                "reason",
            ),
            (
                {
                    **self.cost_hold(),
                    "status": {},
                },
                "status",
            ),
            (
                {
                    "schemaVersion": 1,
                    "kind": "outcome",
                    "id": "outcome-malformed",
                    "operationId": "operation-upsert-0001",
                    "scopeId": "scope-augur-brain",
                    "primary": [],
                    "reasonCode": "malformed",
                    "recordedAt": "2026-01-02T03:00:00Z",
                },
                "primary",
            ),
            (
                {
                    "schemaVersion": 1,
                    "kind": "operator_command",
                    "id": "command-malformed",
                    "command": [],
                    "scopeId": "scope-augur-brain",
                    "approvalRef": "approval-command",
                    "requestedBy": "command:approved",
                    "requestedAt": "2026-01-02T03:00:00Z",
                    "idempotencyKey": "idempotency-command",
                },
                "command",
            ),
            (
                {
                    "schemaVersion": 1,
                    "kind": "telemetry",
                    "id": "telemetry-malformed",
                    "assessmentId": "assessment-malformed",
                    "scopeId": "scope-augur-brain",
                    "outcome": {},
                    "inputHashes": ["c" * 64],
                    "recordedAt": "2026-01-02T03:00:00Z",
                    "reasonCode": "malformed",
                    "measures": {
                        "admittedResources": 1,
                        "rulesPending": 0,
                        "lastObservedAgeSeconds": 60,
                    },
                },
                "outcome",
            ),
        )
        for document, label in mutations:
            with self.subTest(label=label):
                with self.assertRaises(
                    contract.ContractError
                ):
                    contract.validate_document(
                        document,
                        as_of=datetime(
                            2026, 1, 2, 3, 1,
                            tzinfo=timezone.utc,
                        ),
                    )
