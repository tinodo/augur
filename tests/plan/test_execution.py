#!/usr/bin/env python3
from __future__ import annotations

import copy
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from argparse import Namespace
from contextlib import redirect_stdout
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path, PurePosixPath
from typing import Any
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "plan"))
import check_execution as checker  # noqa: E402


NOW = datetime(2026, 12, 8, 18, 0, tzinfo=timezone.utc)
SCHEMA_RECORDS = {
    "package_test": "package-evidence.schema.json",
    "approval": "approval.schema.json",
    "artifact_manifest": "artifact-manifest.schema.json",
}
ACTION_FOR_FIXTURE_MODE = {
    "repository": "github_admin",
    "read_only": "read_only_azure",
    "live": "mutate_azure",
}
AUTHORIZED_SCOPE = "authorized-development-fixture"


def canonical_digest(value: dict[str, Any]) -> str:
    return hashlib.sha256(checker.canonical_bytes(value)).hexdigest()


def timestamp(value: datetime) -> str:
    return value.isoformat().replace("+00:00", "Z")


def git(path: Path, *arguments: str, binary: bool = False) -> str | bytes:
    result = subprocess.run(
        ["git", *arguments],
        cwd=path,
        capture_output=True,
        check=False,
    )
    if result.returncode:
        raise AssertionError(
            f"git {' '.join(arguments)} failed: "
            f"{result.stderr.decode('utf-8', errors='replace')}"
        )
    return result.stdout if binary else result.stdout.decode().strip()


def git_blob(path: Path, commit: str, relative: str) -> bytes:
    raw = git(path, "show", f"{commit}:{relative}", binary=True)
    if not isinstance(raw, bytes):
        raise AssertionError("git show returned text")
    return raw


class Fixture:
    PACKAGE_FIXTURE_IDS = {
        "WP-012",
        "WP-001",
        "WP-002",
        "WP-003",
        "WP-004",
        "WP-005",
        "WP-006",
        "WP-007",
        "WP-008",
        "WP-009",
        "WP-010",
        "WP-013",
    }
    PACKAGE_FIXTURE_ORDER = (
        "WP-012",
        "WP-001",
        "WP-002",
        "WP-003",
        "WP-004",
        "WP-005",
        "WP-006",
        "WP-008",
        "WP-009",
        "WP-013",
        "WP-010",
        "WP-007",
    )

    def __init__(self, temporary: str) -> None:
        self.root = Path(temporary)
        self.workspace = self.root / "workspace"
        self.records_root = self.root / "records"
        self.workspace.mkdir()
        self.records_root.mkdir()
        self.config = checker.load_config()
        self.packages = {
            row["id"]: row for row in self.config.catalog["packages"]
        }
        self.paths = {
            "autopilot": self.workspace / "augur",
            "feed": self.workspace / "herald",
        }
        self.commits: dict[str, str] = {}
        self.package_commits: dict[
            tuple[str, str], tuple[str | None, str]
        ] = {}
        self.manifests: dict[str, tuple[dict[str, Any], str]] = {}
        self.record_ids: set[str] = set()
        self._init_repositories()

    @classmethod
    def from_template(cls, template: "Fixture", temporary: str) -> "Fixture":
        result = cls.__new__(cls)
        result.root = Path(temporary)
        result.workspace = result.root / "workspace"
        result.records_root = result.root / "records"
        result.workspace.mkdir()
        result.records_root.mkdir()
        result.config = template.config
        result.packages = template.packages
        result.paths = {
            repository: result.workspace / checkout.name
            for repository, checkout in template.paths.items()
        }
        for repository, source in template.paths.items():
            shutil.copytree(source, result.paths[repository])
        result.commits = dict(template.commits)
        result.package_commits = dict(template.package_commits)
        result.selected_paths = dict(template.selected_paths)
        result.manifests = {}
        result.record_ids = set()
        return result

    def synthetic_governance(
        self,
    ) -> tuple[checker.Config, Path]:
        governance = self.root / "private-governance"
        governance.mkdir(exist_ok=True)
        pins = copy.deepcopy(self.config.pins)
        source_documents = []
        for original in pins["source_documents"]:
            relative_path = (
                f"synthetic/{original['role'].casefold()}.txt"
            )
            target = governance / relative_path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(
                f"synthetic pinned source for {original['role']}\n",
                encoding="utf-8",
            )
            source_documents.append(
                {
                    "role": original["role"],
                    "relative_path": relative_path,
                    "sha256": hashlib.sha256(target.read_bytes()).hexdigest(),
                }
            )
        pins["source_documents"] = source_documents
        hashes = {
            item["role"]: item["sha256"] for item in source_documents
        }
        catalog = copy.deepcopy(self.config.catalog)
        catalog["plan_sha256"] = hashes["PLAN"]
        catalog["work_packages_sha256"] = hashes["WORK_PACKAGES"]
        pins["execution_files"]["package_catalog"]["sha256"] = hashlib.sha256(
            checker.canonical_bytes(catalog)
        ).hexdigest()
        config = replace(
            self.config,
            pins=pins,
            catalog=catalog,
            pins_sha256=hashlib.sha256(
                checker.canonical_bytes(pins)
            ).hexdigest(),
        )
        checker.validate_catalog(catalog, pins)
        return config, governance

    def _init_repositories(self) -> None:
        selected: dict[tuple[str, str], list[str]] = {}
        for repository, checkout in self.paths.items():
            checkout.mkdir(parents=True)
            git(checkout, "init", "-b", "main")
            git(checkout, "config", "user.name", "Fixture")
            git(
                checkout,
                "config",
                "user.email",
                "fixture" + chr(64) + "example.invalid",
            )
            git(checkout, "commit", "--allow-empty", "-m", "base")
            owner = "ti" + "nodo"
            repository_name = "herald" if repository == "feed" else "augur"
            git(
                checkout,
                "remote",
                "add",
                "origin",
                f"https://github.com/{owner}/{repository_name}.git",
            )
            git(checkout, "update-ref", "refs/remotes/origin/main", "HEAD")
            self.commits[repository] = git(checkout, "rev-parse", "HEAD")
        for package_id in self.PACKAGE_FIXTURE_ORDER:
            package = self.packages[package_id]
            relative = self.fixture_path(package["allowed_paths"][0])
            relatives = [relative]
            if package["mode"] == "live":
                relatives.append(
                    str(PurePosixPath(relative).with_name("parameters.fixture.json"))
                )
            repositories = (
                ["feed", "autopilot"]
                if package["repository"] == "both"
                else [self.repository_for(package_id)]
            )
            for repository in repositories:
                checkout = self.paths[repository]
                selected[(package_id, repository)] = relatives
                for index, item in enumerate(relatives):
                    target = checkout / item
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_text(
                        f"fixture {index + 1} for {item}\n", encoding="utf-8"
                    )
                base = git(checkout, "rev-parse", "HEAD")
                git(checkout, "add", "--", *relatives)
                git(checkout, "commit", "-m", f"fixture {package_id}")
                commit = git(checkout, "rev-parse", "HEAD")
                self.commits[repository] = commit
                self.package_commits[(package_id, repository)] = base, commit
        for repository, checkout in self.paths.items():
            git(
                checkout,
                "update-ref",
                "refs/remotes/origin/main",
                self.commits[repository],
            )
        self.selected_paths = selected

    @staticmethod
    def fixture_path(pattern: str) -> str:
        value = pattern.replace("\\", "/")
        value = value.replace("*", "fixture").replace("[", "x").replace("]", "x")
        name = PurePosixPath(value)
        files = {
            "LICENSE",
            "README.md",
            "SECURITY.md",
            "AGENTS.md",
            ".gitignore",
            ".gitattributes",
            "CODEOWNERS",
            "CONTRIBUTING.md",
            "global.json",
            "Directory.Build.props",
            "Directory.Packages.props",
            "packages.lock.json",
        }
        if name.name in files or "." in name.name:
            return str(name)
        return str(name / "fixture.txt")

    def repository_for(self, package_id: str) -> str:
        package = self.packages[package_id]
        return "feed" if package["repository"] == "feed" else "autopilot"

    def write(self, value: dict[str, Any]) -> Path:
        record_id = value.get("record_id", value.get("ticket_id"))
        if not isinstance(record_id, str):
            raise AssertionError("record has no ID")
        if record_id in self.record_ids:
            raise AssertionError(f"duplicate fixture record ID: {record_id}")
        self.record_ids.add(record_id)
        path = self.records_root / f"{record_id}.json"
        path.write_text(
            json.dumps(value, indent=2, ensure_ascii=True) + "\n",
            encoding="utf-8",
        )
        return path

    def artifact(
        self, package_id: str, repository: str | None = None
    ) -> tuple[dict[str, Any], str]:
        repository = repository or self.repository_for(package_id)
        cache_key = f"{package_id}/{repository}"
        if cache_key in self.manifests:
            return self.manifests[cache_key]
        checkout = self.paths[repository]
        relatives = self.selected_paths[(package_id, repository)]
        base_commit, commit = self.package_commits[(package_id, repository)]
        package = self.packages[package_id]
        files = []
        execution_inputs = []
        for index, relative in enumerate(relatives):
            raw = git(
                checkout,
                "show",
                f"{commit}:{relative}",
                binary=True,
            )
            if not isinstance(raw, bytes):
                raise AssertionError("git show returned text")
            digest = hashlib.sha256(raw).hexdigest()
            file_entry = {
                "path": relative,
                "operation": "write",
                "role": "source",
                "sha256": digest,
                "bytes": len(raw),
            }
            files.append(file_entry)
            if package["mode"] == "live":
                execution_inputs.append(
                    {
                        "path": relative,
                        "role": "template" if index == 0 else "parameter",
                        "sha256": digest,
                        "bytes": len(raw),
                    }
                )
        suffix = (
            f"-{repository}" if package["repository"] == "both" else ""
        )
        value = {
            "record_type": "artifact_manifest",
            "schema_version": 1,
            "record_id": f"artifact-{package_id.lower()}{suffix}",
            "plan_version": "1.4",
            "package_id": package_id,
            "repository": repository,
            "commit": commit,
            "base_commit": base_commit,
            "created_at": timestamp(NOW - timedelta(hours=1)),
            "files": files,
        }
        if package["mode"] == "live":
            value["execution_inputs"] = execution_inputs
        path = self.write(value)
        result = value, checker.sha256_bytes(checker.canonical_bytes(value))
        self.manifests[cache_key] = result
        return result

    def evidence(
        self,
        package_id: str,
        *,
        status: str = "passed",
        plan_version: str = "1.4",
    ) -> list[Path]:
        package = self.packages[package_id]
        repositories = (
            ["feed", "autopilot"]
            if package["repository"] == "both"
            else [package["repository"]]
        )
        paths = []
        for repository in repositories:
            artifact, artifact_digest = self.artifact(package_id, repository)
            for index, test_id in enumerate(
                package["expected_test_ids"], start=1
            ):
                suffix = (
                    f"-{repository}" if package["repository"] == "both" else ""
                )
                value = {
                    "record_type": "package_test",
                    "schema_version": 1,
                    "record_id": (
                        f"evidence-{package_id.lower()}{suffix}-{index:02d}"
                    ),
                    "plan_version": plan_version,
                    "node_id": package_id,
                    "repository": repository,
                    "test_id": test_id,
                    "status": status,
                    "evidence_class": (
                        "live"
                        if package["mode"] in {"live", "repository"}
                        else (
                            "read_only"
                            if package["mode"] == "read_only"
                            else "offline"
                        )
                    ),
                    "recorded_at": timestamp(NOW - timedelta(minutes=30)),
                    "source_commit": artifact["commit"],
                    "source_pins_sha256": self.config.pins_sha256,
                    "artifact_manifest_sha256": artifact_digest,
                    "expected_result": "The package witness passes.",
                    "observed_result": f"The fixture reports {status}.",
                    "scopes": [AUTHORIZED_SCOPE],
                    "identity_references": [],
                    "reviewed_by": "WP-001 unit test",
                }
                paths.append(self.write(value))
        return paths

    def owner_approval(
        self,
        owner_item: str,
        scope: str,
        *,
        decision: str = "approved",
        expires: datetime | None = None,
        repository: str | None = None,
    ) -> Path:
        suffix = f"-{repository}" if repository is not None else ""
        value: dict[str, Any] = {
            "record_type": "approval",
            "schema_version": 1,
            "record_id": (
                f"approval-{owner_item.lower()}-{scope.lower()}{suffix}"
            ),
            "plan_version": "1.4",
            "kind": "owner_item",
            "subject_id": owner_item,
            "scope_id": scope,
            "decision": decision,
            "source_pins_sha256": self.config.pins_sha256,
            "evidence_digests": [],
            "signed_at": timestamp(NOW - timedelta(hours=1)),
            "valid_until": timestamp(expires or NOW + timedelta(days=1)),
            "signed_by": "owner",
        }
        if scope.startswith("WP-"):
            repository = repository or self.repository_for(scope)
            artifact, artifact_digest = self.artifact(scope, repository)
            package = self.packages[scope]
            action = {
                "repository": "github_admin",
                "read_only": "read_only_azure",
                "live": "mutate_azure",
            }[package["mode"]]
            operation: dict[str, Any] = {
                "action": action,
                "repository": artifact["repository"],
                "scope_reference": AUTHORIZED_SCOPE,
                "source_commit": artifact["commit"],
                "artifact_manifest_sha256": artifact_digest,
            }
            if package["mode"] == "live":
                operation["parameter_manifest_sha256"] = next(
                    item["sha256"]
                    for item in artifact["execution_inputs"]
                    if item["role"] == "parameter"
                )
                operation["template_manifest_sha256"] = next(
                    item["sha256"]
                    for item in artifact["execution_inputs"]
                    if item["role"] == "template"
                )
            value["operation_binding"] = operation
        return self.write(value)

    def operation_approval(
        self,
        package_id: str,
        *,
        repository: str | None = None,
        decision: str = "approved",
        artifact_record: tuple[dict[str, Any], str] | None = None,
    ) -> Path:
        package = self.packages[package_id]
        if package["owner_needs"]:
            raise AssertionError("operation approval belongs to ownerless packages")
        repository = repository or self.repository_for(package_id)
        artifact, artifact_digest = (
            artifact_record
            or self.artifact(package_id, repository)
        )
        binding = {
            "action": ACTION_FOR_FIXTURE_MODE[package["mode"]],
            "repository": artifact["repository"],
            "scope_reference": AUTHORIZED_SCOPE,
            "source_commit": artifact["commit"],
            "artifact_manifest_sha256": artifact_digest,
        }
        if package["mode"] == "live":
            binding["parameter_manifest_sha256"] = next(
                item["sha256"]
                for item in artifact["execution_inputs"]
                if item["role"] == "parameter"
            )
            binding["template_manifest_sha256"] = next(
                item["sha256"]
                for item in artifact["execution_inputs"]
                if item["role"] == "template"
            )
        value = {
            "record_type": "approval",
            "schema_version": 1,
            "record_id": (
                f"operation-{package_id.lower()}-{repository}"
            ),
            "plan_version": "1.4",
            "kind": "operation_approval",
            "subject_id": "OWNER",
            "scope_id": package_id,
            "decision": decision,
            "source_pins_sha256": self.config.pins_sha256,
            "evidence_digests": [],
            "operation_binding": binding,
            "signed_at": timestamp(NOW),
            "valid_until": timestamp(NOW + timedelta(days=1)),
            "signed_by": "owner",
        }
        return self.write(value)

    def signing_trust(self) -> tuple[Path, str, str]:
        identity = "owner"
        namespace = "augur-execution-approval"
        private_key = self.root / "owner-signing-key"
        allowed_signers = self.root / "allowed-signers"
        subprocess.run(
            [
                checker.find_ssh_keygen(),
                "-q",
                "-t",
                "ed25519",
                "-N",
                "",
                "-f",
                str(private_key),
            ],
            capture_output=True,
            check=True,
        )
        public_key_parts = (
            Path(str(private_key) + ".pub")
            .read_text(encoding="utf-8")
            .split()
        )
        allowed_signers.write_text(
            f"{identity} {public_key_parts[0]} "
            f"{public_key_parts[1]}\n",
            encoding="utf-8",
        )
        records = self.records()
        for record in records.approvals:
            message = self.root / f"signature-{record.value['record_id']}"
            message.write_bytes(checker.canonical_bytes(record.value))
            subprocess.run(
                [
                    checker.find_ssh_keygen(),
                    "-Y",
                    "sign",
                    "-f",
                    str(private_key),
                    "-n",
                    namespace,
                    str(message),
                ],
                capture_output=True,
                check=True,
            )
            Path(str(message) + ".sig").replace(
                record.path.with_name(record.path.name + ".sig")
            )
        return allowed_signers, identity, namespace

    def gate_decision(
        self, gate: str, evidence_paths: list[Path] | None = None
    ) -> Path:
        digests = [
            checker.sha256_bytes(
                checker.canonical_bytes(
                    json.loads(path.read_text(encoding="utf-8"))
                )
            )
            for path in evidence_paths or []
        ]
        value = {
            "record_type": "approval",
            "schema_version": 1,
            "record_id": f"gate-{gate.lower()}-passed",
            "plan_version": "1.4",
            "kind": "gate_decision",
            "subject_id": gate,
            "scope_id": gate,
            "decision": "passed",
            "source_pins_sha256": self.config.pins_sha256,
            "evidence_digests": digests,
            "scope_references": [AUTHORIZED_SCOPE],
            "signed_at": timestamp(NOW),
            "valid_until": timestamp(NOW + timedelta(days=1)),
            "signed_by": "owner",
        }
        return self.write(value)

    def records(self) -> checker.RecordSet:
        return checker.load_records(self.config, self.records_root)

    def verified_approval_ids(
        self, records: checker.RecordSet
    ) -> set[str]:
        return {record.value["record_id"] for record in records.approvals}

    def pass_g0_and_wp012(self) -> Path:
        wp12 = self.evidence("WP-012")
        self.owner_approval("O01", "G0")
        self.owner_approval("O11", "G0")
        self.gate_decision("G0")
        return wp12[0]

    def pass_g1(self) -> None:
        self.pass_g0_and_wp012()
        for package_id in (
            "WP-001",
            "WP-002",
            "WP-003",
            "WP-004",
            "WP-005",
            "WP-006",
            "WP-008",
            "WP-013",
        ):
            self.evidence(package_id)
        self.owner_approval("O11", "G1")
        self.owner_approval("O03", "G1")
        witnesses = []
        g1 = next(
            gate for gate in self.config.catalog["gates"] if gate["id"] == "G1"
        )
        for dependency in g1["requires"]:
            if dependency.startswith("G"):
                witnesses.append(
                    self.records_root
                    / f"gate-{dependency.lower()}-passed.json"
                )
                continue
            if not dependency.startswith("WP-"):
                continue
            package = self.packages[dependency]
            repositories = (
                ["feed", "autopilot"]
                if package["repository"] == "both"
                else [package["repository"]]
            )
            for repository in repositories:
                suffix = (
                    f"-{repository}" if package["repository"] == "both" else ""
                )
                for index in range(1, len(package["expected_test_ids"]) + 1):
                    witnesses.append(
                        self.records_root
                        / (
                            f"evidence-{dependency.lower()}"
                            f"{suffix}-{index:02d}.json"
                        )
                    )
        self.gate_decision("G1", witnesses)

    def ticket(
        self,
        package_id: str,
        *,
        approval_ids: list[str] | None = None,
        dirty: bool = False,
    ) -> tuple[dict[str, Any], Path]:
        artifact, artifact_digest = self.artifact(package_id)
        if dirty:
            checkout = self.paths[artifact["repository"]]
            path = checkout / artifact["files"][0]["path"]
            path.write_text(path.read_text(encoding="utf-8") + "dirty\n", encoding="utf-8")
        package = self.packages[package_id]
        mode = package["mode"]
        action = {
            "repository": "github_admin",
            "read_only": "read_only_azure",
            "live": "mutate_azure",
        }.get(mode, "read_only_azure")
        value = {
            "record_type": "live_ticket",
            "schema_version": 1,
            "ticket_id": f"ticket-{package_id.lower()}",
            "plan_version": "1.4",
            "package_id": package_id,
            "repository": artifact["repository"],
            "mode": mode,
            "action": action,
            "azure_changes": mode == "live",
            "workload_alert_mutations": package["workload_alert_mutations"],
            "environment_class": "development",
            "source_commit": artifact["commit"],
            "source_pins_sha256": self.config.pins_sha256,
            "artifact_manifest_sha256": artifact_digest,
            "approval_ids": approval_ids or [],
            "scope_reference": AUTHORIZED_SCOPE,
            "created_at": timestamp(NOW),
            "expires_at": timestamp(NOW + timedelta(hours=1)),
        }
        if mode == "live":
            value["parameter_manifest_sha256"] = next(
                item["sha256"]
                for item in artifact["execution_inputs"]
                if item["role"] == "parameter"
            )
            value["template_manifest_sha256"] = next(
                item["sha256"]
                for item in artifact["execution_inputs"]
                if item["role"] == "template"
            )
        path = self.root / f"{package_id.lower()}-ticket.json"
        path.write_text(
            json.dumps(value, indent=2, ensure_ascii=True) + "\n",
            encoding="utf-8",
        )
        return value, path


class CheckExecutionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.template_temporary = tempfile.TemporaryDirectory()
        cls.template_fixture = Fixture(cls.template_temporary.name)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.template_temporary.cleanup()

    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.fixture = Fixture.from_template(
            self.template_fixture, self.temporary.name
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def evaluate(self) -> dict[str, checker.NodeState]:
        records = self.fixture.records()
        return checker.evaluate_records(
            self.fixture.config,
            records,
            self.fixture.workspace,
            NOW,
            verified_approval_ids=self.fixture.verified_approval_ids(records),
        )

    def test_evaluation_uses_captured_checkout_tips(self) -> None:
        self.fixture.artifact("WP-001")
        records = self.fixture.records()
        trusted_tips = {
            row["id"]: row["head"]
            for row in checker.verify_checkouts(
                self.fixture.config,
                self.fixture.workspace,
            )
        }
        with (
            patch.object(
                checker,
                "verify_checkouts",
                side_effect=AssertionError("fresh checkout read"),
            ),
            patch.object(
                checker,
                "verify_artifact_manifest",
                wraps=checker.verify_artifact_manifest,
            ) as verifier,
        ):
            checker.evaluate_records(
                self.fixture.config,
                records,
                self.fixture.workspace,
                NOW,
                verified_approval_ids=self.fixture.verified_approval_ids(
                    records
                ),
                trusted_checkout_tips=trusted_tips,
            )
        self.assertGreater(verifier.call_count, 0)
        for call in verifier.call_args_list:
            repository = call.args[0].value["repository"]
            self.assertEqual(
                call.kwargs["trusted_tip"],
                trusted_tips[repository],
            )

    def verify_ticket(
        self,
        ticket: dict[str, Any],
        *,
        states: dict[str, checker.NodeState] | None = None,
        final_states: dict[str, checker.NodeState] | None = None,
        return_states: dict[str, checker.NodeState] | None = None,
        now_values: list[datetime] | None = None,
        monotonic_values: list[float] | None = None,
    ) -> dict[str, Any]:
        records = self.fixture.records()
        verified = self.fixture.verified_approval_ids(records)
        nodes = checker.catalog_nodes(self.fixture.config)
        evaluated_states = states or {
            ident: checker.NodeState("passed", []) for ident in nodes
        }
        state_evaluation = (
            patch.object(
                checker,
                "evaluate_records",
                side_effect=[
                    evaluated_states,
                    final_states,
                    return_states or final_states,
                ],
            )
            if final_states is not None
            else patch.object(
                checker,
                "evaluate_records",
                return_value=evaluated_states,
            )
        )
        clock = (
            patch.object(checker, "utc_now", side_effect=now_values)
            if now_values is not None
            else patch.object(checker, "utc_now", return_value=NOW)
        )
        if monotonic_values is None and now_values is not None:
            monotonic_values = [
                (value - NOW).total_seconds()
                for value in now_values
            ]
        monotonic = (
            patch.object(
                checker,
                "monotonic_now",
                side_effect=monotonic_values,
            )
            if monotonic_values is not None
            else patch.object(checker, "monotonic_now", return_value=0.0)
        )
        allowed_signers = self.fixture.root / "allowed-signers"
        allowed_signers.write_bytes(b"fixture allowed signers\n")
        with (
            clock,
            monotonic,
            state_evaluation,
            patch.object(
                checker,
                "verify_approval_signatures",
                return_value=(verified, {}),
            ),
            patch.object(
                checker,
                "verify_gate_scope",
                return_value=[],
            ),
        ):
            return checker.verify_ticket(
                self.fixture.config,
                ticket,
                records,
                self.fixture.workspace,
                allowed_signers,
                "owner",
                "augur-execution-approval",
            )

    def test_config_pins_match_committed_execution_files(self) -> None:
        config = self.fixture.config
        for item in config.pins["execution_files"]["schemas"]:
            path = ROOT / item["relative_path"]
            self.assertEqual(
                checker.sha256_bytes(
                    checker.canonical_bytes(checker.load_json(path))
                ),
                item["sha256"],
            )
        self.assertEqual(
            checker.sha256_bytes(
                checker.canonical_bytes(
                    checker.load_json(
                        ROOT / "config/execution/package-catalog.json"
                    )
                )
            ),
            config.pins["execution_files"]["package_catalog"]["sha256"],
        )
        self.assertEqual(
            checker.sha256_bytes(checker.canonical_bytes(config.pins)),
            config.pins_sha256,
        )

    def test_changed_source_pin_is_rejected(self) -> None:
        governance = self.fixture.root / "governance"
        governance.mkdir()
        source = self.fixture.config.pins["source_documents"][0]
        target = governance / source["relative_path"]
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(b"changed")
        with self.assertRaisesRegex(checker.CheckError, "SHA-256 differs"):
            checker.verify_sources(
                self.fixture.config, governance
            )

    def test_private_paths_cannot_cross_checkout_boundary(self) -> None:
        with self.assertRaisesRegex(
            checker.CheckError, "enclose a public checkout"
        ):
            checker.require_private_path(
                self.fixture.config,
                self.fixture.root,
                self.fixture.workspace,
                "records directory",
            )
        with self.assertRaisesRegex(
            checker.CheckError, "public checkouts"
        ):
            checker.require_private_path(
                self.fixture.config,
                ROOT / "local",
                self.fixture.workspace,
                "records directory",
            )
        config, governance = self.fixture.synthetic_governance()
        checkout_governance = (
            self.fixture.paths["autopilot"] / "private-governance"
        )
        shutil.copytree(governance, checkout_governance)
        with self.assertRaisesRegex(
            checker.CheckError, "outside the public checkouts"
        ):
            checker.verify_sources(
                config,
                checkout_governance,
                self.fixture.workspace,
            )

    def test_remote_error_never_echoes_userinfo(self) -> None:
        secret = "credential-marker"
        with self.assertRaises(checker.CheckError) as captured:
            checker.parse_remote(
                f"https://{secret}@github.com/example/repository.git"
            )
        self.assertNotIn(secret, str(captured.exception))
        with self.assertRaises(checker.CheckError) as captured:
            checker.parse_remote(
                f"https://github.com/example/repository.git?token={secret}"
            )
        self.assertNotIn(secret, str(captured.exception))

    def test_raw_commit_parents_reject_nonstructural_parent_headers(self) -> None:
        raw = (
            b"tree " + b"2" * 40 + b"\n"
            b"author Fixture <fixture" + bytes([64])
            + b"example.invalid> 0 +0000\n"
            b"committer Fixture <fixture" + bytes([64])
            + b"example.invalid> 0 +0000\n"
            b"parent " + b"1" * 40 + b"\n\n"
            b"fixture commit\n"
        )
        with (
            patch.object(
                checker, "run_git_bytes", return_value=raw
            ),
            self.assertRaisesRegex(
                checker.CheckError,
                "outside the structural parent block",
            ),
        ):
            checker.raw_commit_parents(
                self.fixture.paths["autopilot"], "3" * 40
            )

    @unittest.skipUnless(os.name == "nt", "Windows junction regression")
    def test_link_detection_does_not_require_path_is_junction(self) -> None:
        target = self.fixture.root / "junction-target"
        target.mkdir()
        junction = self.fixture.root / "junction"
        completed = subprocess.run(
            [
                "cmd.exe",
                "/d",
                "/c",
                "mklink",
                "/J",
                str(junction),
                str(target),
            ],
            capture_output=True,
            check=False,
        )
        self.assertEqual(
            completed.returncode,
            0,
            completed.stderr.decode("utf-8", errors="replace"),
        )
        with patch.object(Path, "is_junction", return_value=False):
            self.assertTrue(checker.is_link(junction))

    def test_policy_files_are_parsed_from_the_hashed_bytes(self) -> None:
        with patch.object(
            checker, "load_json", wraps=checker.load_json
        ) as loader:
            config = checker.load_config()
        reopened = [Path(call.args[0]) for call in loader.call_args_list]
        execution = {
            (
                ROOT / config.pins["execution_files"]["package_catalog"][
                    "relative_path"
                ]
            ).resolve(),
            (
                ROOT / config.pins["execution_files"]["checkouts"][
                    "relative_path"
                ]
            ).resolve(),
            *{
                (ROOT / item["relative_path"]).resolve()
                for item in config.pins["execution_files"]["schemas"]
            },
        }
        self.assertTrue(
            execution.isdisjoint({path.resolve() for path in reopened})
        )

    def test_ordinary_git_disables_host_hooks_and_replacements(self) -> None:
        completed = subprocess.CompletedProcess(
            args=[],
            returncode=0,
            stdout=b"",
            stderr=b"",
        )
        with (
            patch.object(
                checker, "find_git", return_value=str(Path(sys.executable))
            ),
            patch.object(
                checker.subprocess, "run", return_value=completed
            ) as invocation,
        ):
            checker.run_git_ordinary_bytes(
                self.fixture.paths["autopilot"], "checkout-index"
            )
        command = invocation.call_args.args[0]
        environment = invocation.call_args.kwargs["env"]
        self.assertIn("core.fsmonitor=false", command)
        self.assertIn("core.untrackedCache=false", command)
        self.assertEqual(
            environment["GIT_NO_REPLACE_OBJECTS"],
            "1",
        )
        self.assertEqual(environment["GIT_OPTIONAL_LOCKS"], "0")

    def test_ordinary_git_rejects_policy_redirection(self) -> None:
        with patch.dict(
            os.environ,
            {"GIT_CONFIG": str(self.fixture.root / "redirected-config")},
            clear=False,
        ):
            with self.assertRaisesRegex(
                checker.CheckError, "GIT_CONFIG"
            ):
                checker.run_git_ordinary_bytes(
                    self.fixture.paths["autopilot"],
                    "config",
                    "--get",
                    "core.autocrlf",
                    check=False,
                )

    def test_materialization_normalizes_git_boolean_autocrlf(self) -> None:
        checkout = self.fixture.paths["autopilot"]
        for configured, expected in (
            ("yes", "true"),
            ("on", "true"),
            ("1", "true"),
            ("no", "false"),
            ("off", "false"),
            ("0", "false"),
            ("2", "true"),
            ("-2", "true"),
            ("1k", "true"),
            ("", "false"),
            ("input", "input"),
        ):
            with self.subTest(configured=configured):
                git(checkout, "config", "core.autocrlf", configured)
                self.assertIn(
                    f"core.autocrlf={expected}",
                    checker.ordinary_materialization_config(checkout),
                )
        git(checkout, "config", "core.eol", "CRLF")
        self.assertIn(
            "core.eol=crlf",
            checker.ordinary_materialization_config(checkout),
        )

    def test_materialization_rejects_invalid_git_boolean(self) -> None:
        checkout = self.fixture.paths["autopilot"]
        git(checkout, "config", "core.autocrlf", "09")
        with self.assertRaisesRegex(
            checker.CheckError,
            "ordinary core.autocrlf is unsupported",
        ):
            checker.ordinary_materialization_config(checkout)

    @unittest.skipUnless(os.name == "nt", "Windows attributes regression")
    def test_checkout_materializes_case_alias_gitattributes(self) -> None:
        checkout = self.fixture.paths["autopilot"]
        selected = self.fixture.selected_paths[
            ("WP-001", "autopilot")
        ][0]
        attributes = checkout / ".GITATTRIBUTES"
        attributes.write_text(
            f"{selected} ident\n", encoding="utf-8"
        )
        git(checkout, "add", "--", str(attributes.relative_to(checkout)))
        git(checkout, "commit", "-m", "uppercase attributes")
        with self.assertRaisesRegex(
            checker.CheckError,
            "tracked path uses forbidden Git attribute ident",
        ):
            checker.checkout_changes(checkout)

    def test_checkout_preserves_effective_ignorecase_policy(self) -> None:
        checkout = self.fixture.paths["autopilot"]
        target = checkout / "sample-ignorecase.txt"
        target.write_text("sample\n", encoding="utf-8")
        attributes = checkout / ".gitattributes"
        attributes.write_text(
            "SAMPLE-IGNORECASE.TXT ident\n", encoding="utf-8"
        )
        git(
            checkout,
            "add",
            "--",
            "sample-ignorecase.txt",
            ".gitattributes",
        )
        git(checkout, "commit", "-m", "case-sensitive attributes")
        git(checkout, "config", "core.ignorecase", "true")
        with self.assertRaisesRegex(
            checker.CheckError,
            "tracked path uses forbidden Git attribute ident",
        ):
            checker.checkout_changes(checkout)
        git(checkout, "config", "core.ignorecase", "false")
        self.assertEqual(checker.checkout_changes(checkout), [])
        git(checkout, "config", "--unset", "core.ignorecase")
        self.assertIn(
            "core.ignorecase=false",
            checker.ordinary_materialization_config(checkout),
        )
        self.assertEqual(checker.checkout_changes(checkout), [])

    @unittest.skipUnless(os.name == "nt", "Windows ignore policy regression")
    def test_checkout_untracked_scan_uses_effective_ignorecase(self) -> None:
        checkout = self.fixture.paths["autopilot"]
        git(checkout, "config", "core.ignorecase", "true")
        ignore = checkout / ".gitignore"
        ignore.write_text("bin/\n", encoding="utf-8")
        git(checkout, "add", "--", ".gitignore")
        git(checkout, "commit", "-m", "ignore bin")
        target = checkout / "BIN" / "probe.txt"
        target.parent.mkdir()
        target.write_text("untracked\n", encoding="utf-8")
        environment = {
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": "core.ignorecase",
            "GIT_CONFIG_VALUE_0": "false",
        }
        with patch.dict(os.environ, environment, clear=False):
            ordinary = git(
                checkout,
                "ls-files",
                "--others",
                "--exclude-standard",
                "-z",
                binary=True,
            )
            self.assertIsInstance(ordinary, bytes)
            self.assertIn(b"BIN/probe.txt", ordinary)
            self.assertIn(
                b"BIN/probe.txt",
                checker.checkout_changes(checkout),
            )

    def test_checkout_untracked_scan_uses_effective_excludes_file(self) -> None:
        checkout = self.fixture.paths["autopilot"]
        excludes = self.fixture.root / f"caf{chr(233)}-excludes"
        excludes.write_text("probe.txt\n", encoding="utf-8")
        git(
            checkout,
            "config",
            "core.excludesFile",
            str(excludes),
        )
        (checkout / "probe.txt").write_text(
            "untracked\n", encoding="utf-8"
        )
        empty_excludes = self.fixture.root / f"caf{chr(233)}-empty-excludes"
        empty_excludes.write_text("", encoding="utf-8")
        environment = {
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": "core.excludesFile",
            "GIT_CONFIG_VALUE_0": str(empty_excludes),
        }
        with patch.dict(os.environ, environment, clear=False):
            ordinary = git(
                checkout,
                "ls-files",
                "--others",
                "--exclude-standard",
                "-z",
                binary=True,
            )
            self.assertIsInstance(ordinary, bytes)
            self.assertIn(b"probe.txt", ordinary)
            self.assertIn(
                b"probe.txt",
                checker.checkout_changes(checkout),
            )

    def test_checkout_rejects_ignored_untracked_gitattributes(self) -> None:
        checkout = self.fixture.paths["autopilot"]
        selected = self.fixture.selected_paths[
            ("WP-001", "autopilot")
        ][0]
        git_dir = Path(git(checkout, "rev-parse", "--git-dir"))
        if not git_dir.is_absolute():
            git_dir = checkout / git_dir
        exclude = git_dir / "info" / "exclude"
        exclude.parent.mkdir(parents=True, exist_ok=True)
        with exclude.open("ab") as entries:
            entries.write(b"\n.gitattributes\n")
        (checkout / ".gitattributes").write_text(
            f"{selected} text eol=lf\n",
            encoding="utf-8",
        )
        self.assertIn(
            b".gitattributes",
            checker.checkout_changes(checkout),
        )

    def test_checkout_ignores_nested_ignored_repositories(self) -> None:
        checkout = self.fixture.paths["autopilot"]
        git_dir = Path(git(checkout, "rev-parse", "--git-dir"))
        if not git_dir.is_absolute():
            git_dir = checkout / git_dir
        exclude = git_dir / "info" / "exclude"
        exclude.parent.mkdir(parents=True, exist_ok=True)
        with exclude.open("ab") as entries:
            entries.write(b"\nnested/\n")
        nested = checkout / "nested"
        nested.mkdir()
        git(nested, "init", "-b", "main")
        self.assertEqual(checker.checkout_changes(checkout), [])

    def test_materialization_treats_bare_autocrlf_as_true(self) -> None:
        checkout = self.fixture.paths["autopilot"]
        subprocess.run(
            ["git", "config", "--unset-all", "core.autocrlf"],
            cwd=checkout,
            capture_output=True,
            check=False,
        )
        config_path = Path(
            git(checkout, "rev-parse", "--git-path", "config")
        )
        if not config_path.is_absolute():
            config_path = checkout / config_path
        with config_path.open("ab") as config:
            config.write(b"\n[core]\n\tautocrlf\n")
        self.assertIn(
            "core.autocrlf=true",
            checker.ordinary_materialization_config(checkout),
        )

    def test_materialization_uses_winning_autocrlf_value(self) -> None:
        checkout = self.fixture.paths["autopilot"]
        git(
            checkout,
            "config",
            "--add",
            "core.autocrlf",
            "input",
        )
        git(
            checkout,
            "config",
            "--add",
            "core.autocrlf",
            "yes",
        )
        self.assertEqual(
            git(checkout, "config", "--get", "core.autocrlf"),
            "yes",
        )
        self.assertIn(
            "core.autocrlf=true",
            checker.ordinary_materialization_config(checkout),
        )

    def test_checkout_registration_rejects_dirty_work_and_wrong_repo(self) -> None:
        owner = "ti" + "nodo"
        for row in self.fixture.config.checkouts["checkouts"]:
            checkout = self.fixture.paths[row["id"]]
            git(
                checkout,
                "remote",
                "set-url",
                "origin",
                f"https://github.com/{owner}/{row['repository_name']}.git",
            )
            git(
                checkout,
                "update-ref",
                f"refs/remotes/origin/{row['default_branch']}",
                "HEAD",
            )
        results = checker.verify_checkouts(
            self.fixture.config,
            self.fixture.workspace,
            expected_owner=owner,
        )
        self.assertTrue(all(row["clean"] for row in results))
        dirty = self.fixture.paths["autopilot"] / "dirty.txt"
        dirty.write_text("not committed\n", encoding="utf-8")
        with self.assertRaisesRegex(checker.CheckError, "dirty checkout"):
            checker.verify_checkouts(
                self.fixture.config,
                self.fixture.workspace,
                expected_owner=owner,
                require_clean=True,
            )

    def test_checkout_compares_index_entries_to_pinned_tree(self) -> None:
        checkout = self.fixture.paths["autopilot"]
        selected = self.fixture.selected_paths[
            ("WP-001", "autopilot")
        ][0]
        (checkout / selected).write_text(
            "staged but not committed\n", encoding="utf-8"
        )
        git(checkout, "add", "--", selected)
        with self.assertRaisesRegex(checker.CheckError, "dirty checkout"):
            checker.verify_checkouts(
                self.fixture.config,
                self.fixture.workspace,
                require_clean=True,
            )

    def test_checkout_rejects_hidden_index_and_filter_changes(self) -> None:
        checkout = self.fixture.paths["autopilot"]
        selected = self.fixture.selected_paths[
            ("WP-001", "autopilot")
        ][0]
        (checkout / selected).write_text(
            "hidden tracked change\n", encoding="utf-8"
        )
        git(checkout, "update-index", "--assume-unchanged", selected)
        with self.assertRaisesRegex(
            checker.CheckError, "hides worktree changes"
        ):
            checker.verify_checkouts(
                self.fixture.config,
                self.fixture.workspace,
                require_clean=True,
            )
        git(checkout, "update-index", "--no-assume-unchanged", selected)
        git(checkout, "restore", "--worktree", "--", selected)
        if os.name != "nt":
            (checkout / selected).chmod(
                (checkout / selected).stat().st_mode | 0o100
            )
            with self.assertRaisesRegex(
                checker.CheckError, "dirty checkout"
            ):
                checker.verify_checkouts(
                    self.fixture.config,
                    self.fixture.workspace,
                    require_clean=True,
                )
            (checkout / selected).chmod(
                (checkout / selected).stat().st_mode & ~0o100
            )
        git_dir = Path(git(checkout, "rev-parse", "--git-dir"))
        if not git_dir.is_absolute():
            git_dir = checkout / git_dir
        info_attributes = git_dir / "info" / "attributes"
        info_attributes.parent.mkdir(parents=True, exist_ok=True)
        info_attributes.write_text(
            f"{selected} ident\n", encoding="utf-8"
        )
        with self.assertRaisesRegex(
            checker.CheckError, "info attributes"
        ):
            checker.verify_checkouts(
                self.fixture.config,
                self.fixture.workspace,
                require_clean=True,
            )
        info_attributes.unlink()
        git(
            checkout,
            "config",
            "--local",
            "filter.private.clean",
            "external-filter",
        )
        with self.assertRaisesRegex(
            checker.CheckError, "effective Git filters"
        ):
            checker.verify_checkouts(
                self.fixture.config,
                self.fixture.workspace,
                require_clean=True,
            )
        git(
            checkout,
            "config",
            "--local",
            "--remove-section",
            "filter.private",
        )
        git(
            checkout,
            "config",
            "--local",
            "extensions.worktreeConfig",
            "true",
        )
        git(
            checkout,
            "config",
            "--worktree",
            "filter.private.clean",
            "external-worktree-filter",
        )
        with self.assertRaisesRegex(
            checker.CheckError, "effective Git filters"
        ):
            checker.verify_checkouts(
                self.fixture.config,
                self.fixture.workspace,
                require_clean=True,
            )

    def test_checkout_rejects_split_index_snapshot(self) -> None:
        checkout = self.fixture.paths["autopilot"]
        git(checkout, "config", "core.splitIndex", "true")
        git(checkout, "update-index", "--split-index")
        git_dir = Path(git(checkout, "rev-parse", "--git-dir"))
        if not git_dir.is_absolute():
            git_dir = checkout / git_dir
        self.assertTrue(list(git_dir.glob("sharedindex.*")))
        with self.assertRaisesRegex(
            checker.CheckError,
            "split indexes are not a self-contained snapshot",
        ):
            checker.verify_checkouts(
                self.fixture.config,
                self.fixture.workspace,
                require_clean=True,
            )
        git(checkout, "update-index", "--no-split-index")
        git(checkout, "update-index", "--index-version=4")
        stale_shared_index = next(
            iter(git_dir.glob("sharedindex.*")), None
        )
        if stale_shared_index is None:
            stale_shared_index = git_dir / "sharedindex.stale"
            stale_shared_index.write_bytes(b"unused sidecar")
        self.assertEqual(
            checker.index_uses_split_link(
                (git_dir / "index").read_bytes()
            ),
            False,
        )
        self.assertTrue(
            all(
                row["clean"]
                for row in checker.verify_checkouts(
                    self.fixture.config,
                    self.fixture.workspace,
                )
            )
        )

    def test_checkout_materialization_ignores_replacement_objects(self) -> None:
        checkout = self.fixture.paths["autopilot"]
        selected = self.fixture.selected_paths[
            ("WP-001", "autopilot")
        ][0]
        original = git(checkout, "rev-parse", f"HEAD:{selected}")
        replacement_path = self.fixture.root / "replacement-blob"
        replacement = b"replacement object contents\n"
        replacement_path.write_bytes(replacement)
        replacement_id = git(
            checkout, "hash-object", "-w", str(replacement_path)
        )
        git(checkout, "config", "core.autocrlf", "false")
        git(checkout, "replace", original, replacement_id)
        (checkout / selected).write_bytes(replacement)
        with self.assertRaisesRegex(checker.CheckError, "dirty checkout"):
            checker.verify_checkouts(
                self.fixture.config,
                self.fixture.workspace,
                require_clean=True,
            )

    def test_checkout_materialization_uses_isolated_filter_policy(self) -> None:
        checkout = self.fixture.paths["autopilot"]
        selected = self.fixture.selected_paths[
            ("WP-001", "autopilot")
        ][0]
        original_run_git = checker.run_git_bytes
        materialization_checkout: Path | None = None

        def inject_live_filter_policy(
            current: Path, *arguments: str, **kwargs: Any
        ) -> bytes:
            nonlocal materialization_checkout
            if "checkout-index" in arguments:
                materialization_checkout = current.resolve()
                git(
                    checkout,
                    "config",
                    "--local",
                    "filter.inflight.smudge",
                    "cat",
                )
                (checkout / ".gitattributes").write_text(
                    f"{selected} filter=inflight\n",
                    encoding="utf-8",
                )
            return original_run_git(current, *arguments, **kwargs)

        with patch.object(
            checker,
            "run_git_bytes",
            side_effect=inject_live_filter_policy,
        ):
            changes = checker.checkout_changes(checkout)
        self.assertIsNotNone(materialization_checkout)
        self.assertNotEqual(materialization_checkout, checkout.resolve())
        self.assertIn(b".gitattributes", changes)

    def test_checkout_rejects_escaping_index_path_before_snapshot(self) -> None:
        checkout = self.fixture.paths["autopilot"]
        selected = self.fixture.selected_paths[
            ("WP-001", "autopilot")
        ][0]
        object_id = git(checkout, "rev-parse", f"HEAD:{selected}")
        original_run_git = checker.run_git_bytes

        def inject_escaping_stage(
            current: Path, *arguments: str, **kwargs: Any
        ) -> bytes:
            if arguments[:2] == ("ls-files", "--stage"):
                return (
                    f"100644 {object_id} 0\t../outside.gitattributes\0"
                ).encode("ascii")
            return original_run_git(current, *arguments, **kwargs)

        with patch.object(
            checker,
            "run_git_bytes",
            side_effect=inject_escaping_stage,
        ):
            with self.assertRaisesRegex(
                checker.CheckError,
                "path must be relative and contained",
            ):
                checker.checkout_changes(checkout)

    @unittest.skipUnless(os.name == "nt", "Windows namespace regression")
    def test_checkout_rejects_windows_case_path_collisions(self) -> None:
        checkout = self.fixture.paths["autopilot"]
        selected = self.fixture.selected_paths[
            ("WP-001", "autopilot")
        ][0]
        object_id = git(checkout, "rev-parse", f"HEAD:{selected}")
        original_run_git = checker.run_git_bytes

        def inject_case_collision(
            current: Path, *arguments: str, **kwargs: Any
        ) -> bytes:
            if arguments[:2] == ("ls-files", "--stage"):
                return (
                    f"100644 {object_id} 0\tReport.txt\0"
                    f"100644 {object_id} 0\treport.txt\0"
                ).encode("ascii")
            return original_run_git(current, *arguments, **kwargs)

        with patch.object(
            checker,
            "run_git_bytes",
            side_effect=inject_case_collision,
        ):
            with self.assertRaisesRegex(
                checker.CheckError,
                "tracked paths collide on the Windows filesystem",
            ):
                checker.checkout_changes(checkout)

    def test_checkout_cached_diff_does_not_ignore_staged_submodule(self) -> None:
        submodule_source = self.fixture.root / "submodule-source"
        submodule_source.mkdir()
        git(submodule_source, "init", "-b", "main")
        git(submodule_source, "config", "user.name", "Fixture")
        git(
            submodule_source,
            "config",
            "user.email",
            "fixture" + chr(64) + "example.invalid",
        )
        (submodule_source / "tracked.txt").write_text(
            "first\n", encoding="utf-8"
        )
        git(submodule_source, "add", "tracked.txt")
        git(submodule_source, "commit", "-m", "first")
        first_commit = git(submodule_source, "rev-parse", "HEAD")

        checkout = self.fixture.paths["autopilot"]
        submodule_path = "private-submodule-fixture"
        git(
            checkout,
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            str(submodule_source),
            submodule_path,
        )
        git(
            checkout,
            "config",
            "-f",
            ".gitmodules",
            f"submodule.{submodule_path}.ignore",
            "all",
        )
        git(checkout, "add", ".gitmodules", submodule_path)
        git(checkout, "commit", "-m", "add ignored submodule")
        git(
            checkout,
            "config",
            f"submodule.{submodule_path}.ignore",
            "all",
        )
        git(checkout, "update-ref", "refs/remotes/origin/main", "HEAD")

        (submodule_source / "tracked.txt").write_text(
            "second\n", encoding="utf-8"
        )
        git(submodule_source, "add", "tracked.txt")
        git(submodule_source, "commit", "-m", "second")
        second_commit = git(submodule_source, "rev-parse", "HEAD")
        checked_submodule = checkout / submodule_path
        git(checked_submodule, "fetch")
        original_run_git = checker.run_git
        moved_during_scan = False

        def move_submodule_after_head_read(
            current: Path, *arguments: str, **kwargs: Any
        ) -> str:
            nonlocal moved_during_scan
            result = original_run_git(current, *arguments, **kwargs)
            if (
                not moved_during_scan
                and current.resolve() == checked_submodule.resolve()
                and arguments == ("rev-parse", "HEAD")
            ):
                moved_during_scan = True
                git(checked_submodule, "checkout", second_commit)
            return result

        with patch.object(
            checker,
            "run_git",
            side_effect=move_submodule_after_head_read,
        ):
            with self.assertRaisesRegex(
                checker.CheckError,
                "HEAD changed during verification",
            ):
                checker.verify_checkouts(
                    self.fixture.config,
                    self.fixture.workspace,
                    require_clean=True,
                )
        self.assertTrue(moved_during_scan)
        git(checked_submodule, "checkout", first_commit)
        git(checked_submodule, "checkout", second_commit)
        git(checkout, "add", "--", submodule_path)

        with self.assertRaisesRegex(checker.CheckError, "dirty checkout"):
            checker.verify_checkouts(
                self.fixture.config,
                self.fixture.workspace,
                require_clean=True,
            )

    def test_checkout_rejects_gitlink_without_submodule_root(self) -> None:
        checkout = self.fixture.paths["autopilot"]
        submodule_path = "private-gitlink-fixture"
        git(
            checkout,
            "update-index",
            "--add",
            "--cacheinfo",
            f"160000,{git(checkout, 'rev-parse', 'HEAD')},{submodule_path}",
        )
        git(checkout, "commit", "-m", "add fixture gitlink")
        git(checkout, "update-ref", "refs/remotes/origin/main", "HEAD")
        nested = checkout / submodule_path
        nested.mkdir()
        (nested / "tracked.txt").write_text("orphan\n", encoding="utf-8")
        with self.assertRaisesRegex(checker.CheckError, "dirty checkout"):
            checker.verify_checkouts(
                self.fixture.config,
                self.fixture.workspace,
                require_clean=True,
            )

    def test_checkout_does_not_normalize_binary_line_endings(self) -> None:
        if os.name != "nt":
            self.skipTest("Windows-only CRLF normalization regression")
        checkout = self.fixture.paths["autopilot"]
        relative = "tests/plan/binary-eol.fixture"
        target = checkout / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(b"first\n\x00second")
        git(checkout, "add", "--", relative)
        git(checkout, "commit", "-m", "binary line ending fixture")
        target.write_bytes(b"first\r\n\x00second")
        with self.assertRaisesRegex(
            checker.CheckError, "dirty checkout"
        ):
            checker.verify_checkouts(
                self.fixture.config,
                self.fixture.workspace,
                require_clean=True,
            )

    def test_checkout_does_not_normalize_lone_carriage_returns(self) -> None:
        if os.name != "nt":
            self.skipTest("Windows-only CRLF normalization regression")
        checkout = self.fixture.paths["autopilot"]
        relative = "tests/plan/lone-carriage.fixture"
        target = checkout / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(b"alpha\rbeta\n")
        git(checkout, "add", "--", relative)
        git(checkout, "commit", "-m", "lone carriage fixture")
        target.write_bytes(b"alpha\rbeta\r\n")
        with self.assertRaisesRegex(
            checker.CheckError, "dirty checkout"
        ):
            checker.verify_checkouts(
                self.fixture.config,
                self.fixture.workspace,
                require_clean=True,
            )

    def test_checkout_honors_explicit_crlf_attributes(self) -> None:
        if os.name != "nt":
            self.skipTest("Windows-only CRLF normalization regression")
        checkout = self.fixture.paths["autopilot"]
        relative = "tests/plan/eol-crlf.fixture"
        target = checkout / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(b"first\nsecond\n")
        attributes = checkout / ".gitattributes"
        attributes.write_text(
            f"{relative} text eol=crlf\n", encoding="utf-8"
        )
        git(checkout, "add", "--", relative, ".gitattributes")
        git(checkout, "commit", "-m", "explicit CRLF attribute")
        tracked = git(
            checkout, "ls-files", "-z", binary=True
        ).split(b"\0")
        for encoded in filter(None, tracked):
            path = encoded.decode("utf-8")
            blob = git(
                checkout, "show", f":{path}", binary=True
            )
            if not isinstance(blob, bytes):
                raise AssertionError("git show returned text")
            destination = checkout / path
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(blob)
        target.write_bytes(b"first\r\nsecond\r\n")
        environment = {
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": "core.autocrlf",
            "GIT_CONFIG_VALUE_0": "false",
        }
        with patch.dict(os.environ, environment, clear=False):
            self.assertEqual(
                checker.checkout_changes(checkout), []
            )

    def test_checkout_rejects_legacy_crlf_input(self) -> None:
        if os.name != "nt":
            self.skipTest("Windows-only CRLF normalization regression")
        checkout = self.fixture.paths["autopilot"]
        relative = "tests/plan/crlf-input.fixture"
        target = checkout / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(b"first\nsecond\n")
        attributes = checkout / ".gitattributes"
        attributes.write_text(
            f"{relative} crlf=input\n", encoding="utf-8"
        )
        git(checkout, "add", "--", relative, ".gitattributes")
        git(checkout, "commit", "-m", "CRLF input attribute")
        tracked = git(
            checkout, "ls-files", "-z", binary=True
        ).split(b"\0")
        for encoded in filter(None, tracked):
            path = encoded.decode("utf-8")
            destination = checkout / path
            blob = git(checkout, "show", f":{path}", binary=True)
            if not isinstance(blob, bytes):
                raise AssertionError("git show returned text")
            destination.write_bytes(blob)
        target.write_bytes(b"first\r\nsecond\r\n")
        self.assertIn(
            relative.encode("utf-8"),
            checker.checkout_changes(checkout),
        )

    def test_checkout_owner_hash_rejects_another_owner(self) -> None:
        checkout = self.fixture.paths["autopilot"]
        git(
            checkout,
            "remote",
            "set-url",
            "origin",
            "https://github.com/another-owner/augur.git",
        )
        with self.assertRaisesRegex(
            checker.CheckError, "origin owner differs from registration"
        ):
            checker.verify_checkouts(
                self.fixture.config,
                self.fixture.workspace,
                require_clean=True,
            )

    def test_checkout_rejects_effective_origin_url_rewriting(self) -> None:
        checkout = self.fixture.paths["autopilot"]
        git(
            checkout,
            "config",
            "--local",
            "url.https://rewrite.invalid/.insteadOf",
            "https://github.com/",
        )
        with self.assertRaisesRegex(
            checker.CheckError, "URL rewriting of origin is not allowed"
        ):
            checker.verify_checkouts(
                self.fixture.config,
                self.fixture.workspace,
            )

    def test_checkout_rejects_effective_push_url_rewriting(self) -> None:
        checkout = self.fixture.paths["autopilot"]
        git(
            checkout,
            "config",
            "--local",
            "url.https://push-rewrite.invalid/.pushInsteadOf",
            "https://github.com/",
        )
        with self.assertRaisesRegex(
            checker.CheckError, "push URL rewriting of origin is not allowed"
        ):
            checker.verify_checkouts(
                self.fixture.config,
                self.fixture.workspace,
            )

    def test_checkout_rejects_distinct_raw_push_url(self) -> None:
        checkout = self.fixture.paths["autopilot"]
        raw_push = (
            "https://raw-push.invalid/" + "ti" + "nodo/augur.git"
        )
        git(
            checkout,
            "config",
            "--local",
            "remote.origin.pushurl",
            raw_push,
        )
        git(
            checkout,
            "config",
            "--local",
            "url.https://github.com/.insteadOf",
            "https://raw-push.invalid/",
        )
        with self.assertRaisesRegex(
            checker.CheckError,
            "configured origin push URL differs",
        ):
            checker.verify_checkouts(
                self.fixture.config,
                self.fixture.workspace,
            )

    def test_checkout_rejects_process_git_push_override(self) -> None:
        environment = {
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": (
                "url.https://process-rewrite.invalid/.pushInsteadOf"
            ),
            "GIT_CONFIG_VALUE_0": "https://github.com/",
        }
        with patch.dict(os.environ, environment, clear=False):
            with self.assertRaisesRegex(
                checker.CheckError,
                "ordinary Git resolves a different origin URL",
            ):
                checker.verify_checkouts(
                    self.fixture.config,
                    self.fixture.workspace,
                )

    def test_checkout_rejects_process_raw_push_url(self) -> None:
        environment = {
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": "remote.origin.pushurl",
            "GIT_CONFIG_VALUE_0": (
                "https://process-raw.invalid/"
                + "ti"
                + "nodo/augur.git"
            ),
        }
        with patch.dict(os.environ, environment, clear=False):
            with self.assertRaisesRegex(
                checker.CheckError,
                "ordinary Git raw origin URLs differ",
            ):
                checker.verify_checkouts(
                    self.fixture.config,
                    self.fixture.workspace,
                )

    def test_checkout_rejects_process_autocrlf_override(self) -> None:
        if os.name != "nt":
            self.skipTest("Windows-only CRLF policy regression")
        environment = {
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": "core.autocrlf",
            "GIT_CONFIG_VALUE_0": "false",
        }
        with patch.dict(os.environ, environment, clear=False):
            with self.assertRaisesRegex(
                checker.CheckError, "dirty checkout"
            ):
                checker.verify_checkouts(
                    self.fixture.config,
                    self.fixture.workspace,
                    require_clean=True,
                )

    def test_checkout_compares_effective_url_bytes_exactly(self) -> None:
        original = checker.run_git_ordinary_bytes

        def padded_push(
            checkout: Path, *arguments: str, **kwargs: Any
        ) -> bytes:
            result = original(checkout, *arguments, **kwargs)
            if "--push" in arguments:
                return result.rstrip(b"\r\n") + b" \n"
            return result

        with patch.object(
            checker,
            "run_git_ordinary_bytes",
            side_effect=padded_push,
        ):
            with self.assertRaisesRegex(
                checker.CheckError,
                "ordinary Git resolves a different origin URL",
            ):
                checker.verify_checkouts(
                    self.fixture.config,
                    self.fixture.workspace,
                )

    def test_unknown_package_is_rejected(self) -> None:
        paths = self.fixture.evidence("WP-001")
        value = json.loads(paths[0].read_text(encoding="utf-8"))
        value["record_id"] = "unknown-package"
        value["node_id"] = "WP-999"
        value["test_id"] = "WP-999.T01"
        self.fixture.write(value)
        with self.assertRaisesRegex(checker.CheckError, "unknown package"):
            self.fixture.records()

    def test_stale_source_pins_are_rejected(self) -> None:
        paths = self.fixture.evidence("WP-001")
        value = json.loads(paths[0].read_text(encoding="utf-8"))
        value["source_pins_sha256"] = "0" * 64
        paths[0].write_text(json.dumps(value), encoding="utf-8")
        with self.assertRaisesRegex(checker.CheckError, "stale source pins"):
            self.fixture.records()

    def test_disallowed_artifact_scope_is_rejected(self) -> None:
        repository = "autopilot"
        checkout = self.fixture.paths[repository]
        outside = checkout / "outside.txt"
        outside.write_text("outside\n", encoding="utf-8")
        base_commit = git(checkout, "rev-parse", "HEAD")
        git(checkout, "add", "outside.txt")
        git(checkout, "commit", "-m", "outside")
        commit = git(checkout, "rev-parse", "HEAD")
        raw = git_blob(checkout, commit, "outside.txt")
        value = {
            "record_type": "artifact_manifest",
            "schema_version": 1,
            "record_id": "artifact-wrong-scope",
            "plan_version": "1.4",
            "package_id": "WP-001",
            "repository": repository,
            "commit": commit,
            "base_commit": base_commit,
            "created_at": timestamp(NOW),
            "files": [
                {
                    "path": "outside.txt",
                    "operation": "write",
                    "role": "source",
                    "sha256": hashlib.sha256(raw).hexdigest(),
                    "bytes": len(raw),
                }
            ],
        }
        path = self.fixture.write(value)
        with self.assertRaisesRegex(checker.CheckError, "outside package file boundaries"):
            checker.verify_artifact_manifest(
                checker.Record(path, checker.sha256_file(path), value),
                self.fixture.packages["WP-001"],
                checkout,
            )

    def test_artifact_rejects_tag_and_unmerged_commit(self) -> None:
        checkout = self.fixture.paths["autopilot"]
        base_commit = git(checkout, "rev-parse", "HEAD")
        trusted_tip = git(
            checkout, "rev-parse", "refs/remotes/origin/main"
        )
        git(checkout, "switch", "-c", "abandoned-witness")
        relative = "docs/plan/abandoned.txt"
        (checkout / relative).write_text("abandoned\n", encoding="utf-8")
        git(checkout, "add", "--", relative)
        git(checkout, "commit", "-m", "abandoned witness")
        commit = git(checkout, "rev-parse", "HEAD")
        raw = git_blob(checkout, commit, relative)
        value = {
            "record_type": "artifact_manifest",
            "schema_version": 1,
            "record_id": "artifact-abandoned",
            "plan_version": "1.4",
            "package_id": "WP-001",
            "repository": "autopilot",
            "commit": commit,
            "base_commit": base_commit,
            "created_at": timestamp(NOW),
            "files": [
                {
                    "path": relative,
                    "operation": "write",
                    "role": "source",
                    "sha256": hashlib.sha256(raw).hexdigest(),
                    "bytes": len(raw),
                }
            ],
        }
        record = checker.Record(
            self.fixture.root / "abandoned.json",
            canonical_digest(value),
            value,
        )
        with self.assertRaises(checker.CheckError):
            checker.verify_artifact_manifest(
                record,
                self.fixture.packages["WP-001"],
                checkout,
                trusted_tip=trusted_tip,
            )
        git(checkout, "switch", "main")
        git(checkout, "branch", "-D", "abandoned-witness")
        git(checkout, "tag", "-a", "abandoned-tag", "-m", "abandoned", commit)
        tag = git(checkout, "rev-parse", "refs/tags/abandoned-tag")
        tagged = dict(value)
        tagged["commit"] = tag
        with self.assertRaises(checker.CheckError):
            checker.verify_artifact_manifest(
                checker.Record(
                    self.fixture.root / "tagged.json",
                    canonical_digest(tagged),
                    tagged,
                ),
                self.fixture.packages["WP-001"],
                checkout,
            )

    def test_artifact_rejects_shallow_and_false_root_history(self) -> None:
        checkout = self.fixture.paths["autopilot"]
        artifact, digest = self.fixture.artifact("WP-001", "autopilot")
        record_path = (
            self.fixture.records_root / "artifact-wp-001.json"
        )
        record = checker.Record(record_path, digest, artifact)

        false_root = copy.deepcopy(artifact)
        false_root["record_id"] = "artifact-false-root"
        false_root["base_commit"] = None
        with self.assertRaisesRegex(
            checker.CheckError, "non-root commit"
        ):
            checker.verify_artifact_manifest(
                checker.Record(
                    self.fixture.root / "false-root.json",
                    canonical_digest(false_root),
                    false_root,
                ),
                self.fixture.packages["WP-001"],
                checkout,
            )

        git_dir = Path(git(checkout, "rev-parse", "--git-dir"))
        if not git_dir.is_absolute():
            git_dir = checkout / git_dir
        (git_dir / "shallow").write_text(
            f"{git(checkout, 'rev-parse', 'HEAD')}\n",
            encoding="utf-8",
        )
        with self.assertRaisesRegex(
            checker.CheckError, "shallow repositories"
        ):
            checker.verify_artifact_manifest(
                record,
                self.fixture.packages["WP-001"],
                checkout,
            )

    def test_artifact_ancestry_uses_raw_commit_parents(self) -> None:
        checkout = self.fixture.paths["autopilot"]
        artifact, digest = self.fixture.artifact("WP-001", "autopilot")
        tree = git(checkout, "rev-parse", f"{artifact['commit']}^{{tree}}")
        created = subprocess.run(
            ["git", "commit-tree", tree],
            cwd=checkout,
            input=b"orphan fixture commit\n",
            capture_output=True,
            check=False,
        )
        self.assertEqual(
            created.returncode,
            0,
            created.stderr.decode("utf-8", errors="replace"),
        )
        orphan = created.stdout.decode("ascii").strip()
        value = copy.deepcopy(artifact)
        value["record_id"] = "artifact-grafted-ancestry"
        value["commit"] = orphan
        value["base_commit"] = None
        trusted_tip = git(checkout, "rev-parse", "HEAD")
        git_dir = Path(git(checkout, "rev-parse", "--git-dir"))
        if not git_dir.is_absolute():
            git_dir = checkout / git_dir
        grafts = git_dir / "info" / "grafts"
        grafts.parent.mkdir(parents=True, exist_ok=True)
        original_graph_check = checker.verify_full_git_graph
        injected = False

        def inject_graft_after_precheck(
            current: Path, label: str
        ) -> None:
            nonlocal injected
            original_graph_check(current, label)
            if not injected:
                injected = True
                grafts.write_text(
                    f"{trusted_tip} {orphan}\n", encoding="ascii"
                )

        with patch.object(
            checker,
            "verify_full_git_graph",
            side_effect=inject_graft_after_precheck,
        ):
            with self.assertRaisesRegex(
                checker.CheckError,
                "not reachable from the trusted tip",
            ):
                checker.verify_artifact_manifest(
                    checker.Record(
                        self.fixture.root / "grafted-artifact.json",
                        canonical_digest(value),
                        value,
                    ),
                    self.fixture.packages["WP-001"],
                    checkout,
                    trusted_tip=trusted_tip,
                )
        self.assertTrue(injected)
        self.assertEqual(digest, canonical_digest(artifact))

    def test_submodule_change_cannot_be_hidden_by_ignore_setting(self) -> None:
        checkout = self.fixture.paths["autopilot"]
        git(
            checkout,
            "config",
            "diff.ignoreSubmodules",
            "all",
        )
        gitmodules = checkout / ".gitmodules"
        gitmodules.write_text(
            "[submodule \"fixture\"]\n"
            "\tpath = docs/plan/submodule\n"
            "\turl = fixture.invalid/repository\n"
            "\tignore = all\n",
            encoding="utf-8",
        )
        git(checkout, "add", "--", ".gitmodules")
        git(checkout, "commit", "-m", "register fixture submodule")
        base_commit = git(checkout, "rev-parse", "HEAD")
        git(
            checkout,
            "update-index",
            "--add",
            "--cacheinfo",
            f"160000,{base_commit},docs/plan/submodule",
        )
        marker = checkout / "docs/plan/submodule-marker.txt"
        marker.write_text("marker\n", encoding="utf-8")
        git(checkout, "add", "--", "docs/plan/submodule-marker.txt")
        git(checkout, "commit", "-m", "change hidden submodule")
        commit = git(checkout, "rev-parse", "HEAD")
        raw = git_blob(checkout, commit, marker.relative_to(checkout).as_posix())
        value = {
            "record_type": "artifact_manifest",
            "schema_version": 1,
            "record_id": "artifact-hidden-submodule",
            "plan_version": "1.4",
            "package_id": "WP-001",
            "repository": "autopilot",
            "commit": commit,
            "base_commit": base_commit,
            "created_at": timestamp(NOW),
            "files": [
                {
                    "path": "docs/plan/submodule-marker.txt",
                    "operation": "write",
                    "role": "source",
                    "sha256": hashlib.sha256(raw).hexdigest(),
                    "bytes": len(raw),
                }
            ],
        }
        with self.assertRaisesRegex(checker.CheckError, "change set differs"):
            checker.verify_artifact_manifest(
                checker.Record(
                    self.fixture.root / "submodule.json",
                    canonical_digest(value),
                    value,
                ),
                self.fixture.packages["WP-001"],
                checkout,
            )

    def test_manifest_rejects_forbidden_base_object_on_deletion(self) -> None:
        checkout = self.fixture.paths["autopilot"]
        relative = "docs/plan/base-gitlink"
        gitlink_commit = git(checkout, "rev-parse", "HEAD")
        git(
            checkout,
            "update-index",
            "--add",
            "--cacheinfo",
            f"160000,{gitlink_commit},{relative}",
        )
        git(checkout, "commit", "-m", "add forbidden base gitlink")
        base_commit = git(checkout, "rev-parse", "HEAD")
        git(checkout, "update-index", "--force-remove", relative)
        git(checkout, "commit", "-m", "delete forbidden base gitlink")
        commit = git(checkout, "rev-parse", "HEAD")
        value = {
            "record_type": "artifact_manifest",
            "schema_version": 1,
            "record_id": "artifact-delete-gitlink",
            "plan_version": "1.4",
            "package_id": "WP-001",
            "repository": "autopilot",
            "commit": commit,
            "base_commit": base_commit,
            "created_at": timestamp(NOW),
            "files": [
                {
                    "path": f"./{relative}",
                    "operation": "delete",
                    "role": "source",
                }
            ],
        }
        with self.assertRaisesRegex(
            checker.CheckError, "not a regular blob"
        ):
            checker.verify_artifact_manifest(
                checker.Record(
                    self.fixture.root / "delete-gitlink.json",
                    canonical_digest(value),
                    value,
                ),
                self.fixture.packages["WP-001"],
                checkout,
            )

    def test_manifest_rejects_binary_base_blob_on_deletion(self) -> None:
        checkout = self.fixture.paths["autopilot"]
        relative = "docs/plan/binary-data.fixture"
        payload = b"P6\r\n1 1\r\n255\r\n!!!"
        (checkout / relative).write_bytes(payload)
        git(checkout, "add", "--", relative)
        git(checkout, "commit", "-m", "add binary base fixture")
        base_commit = git(checkout, "rev-parse", "HEAD")
        (checkout / relative).unlink()
        git(checkout, "add", "-u", "--", relative)
        git(checkout, "commit", "-m", "delete binary base fixture")
        commit = git(checkout, "rev-parse", "HEAD")
        value = {
            "record_type": "artifact_manifest",
            "schema_version": 1,
            "record_id": "artifact-delete-binary-base",
            "plan_version": "1.4",
            "package_id": "WP-001",
            "repository": "autopilot",
            "commit": commit,
            "base_commit": base_commit,
            "created_at": timestamp(NOW),
            "files": [
                {
                    "path": relative,
                    "operation": "delete",
                    "role": "source",
                }
            ],
        }
        with self.assertRaisesRegex(
            checker.CheckError, "not trusted text"
        ):
            checker.verify_artifact_manifest(
                checker.Record(
                    self.fixture.root / "delete-binary-base.json",
                    canonical_digest(value),
                    value,
                ),
                self.fixture.packages["WP-001"],
                checkout,
            )

    def test_artifact_manifest_covers_complete_change_set(self) -> None:
        checkout = self.fixture.paths["autopilot"]
        base_commit = git(checkout, "rev-parse", "HEAD")
        first = checkout / "docs/plan/first.txt"
        second = checkout / "docs/plan/second.txt"
        first.write_text("first\n", encoding="utf-8")
        second.write_text("second\n", encoding="utf-8")
        git(
            checkout,
            "add",
            "--",
            "docs/plan/first.txt",
            "docs/plan/second.txt",
        )
        git(checkout, "commit", "-m", "two package files")
        commit = git(checkout, "rev-parse", "HEAD")
        raw = git_blob(
            checkout, commit, first.relative_to(checkout).as_posix()
        )
        value = {
            "record_type": "artifact_manifest",
            "schema_version": 1,
            "record_id": "artifact-incomplete-change-set",
            "plan_version": "1.4",
            "package_id": "WP-001",
            "repository": "autopilot",
            "commit": commit,
            "base_commit": base_commit,
            "created_at": timestamp(NOW),
            "files": [
                {
                    "path": "docs/plan/first.txt",
                    "operation": "write",
                    "role": "source",
                    "sha256": hashlib.sha256(raw).hexdigest(),
                    "bytes": len(raw),
                }
            ],
        }
        path = self.fixture.write(value)
        with self.assertRaisesRegex(checker.CheckError, "change set differs"):
            checker.verify_artifact_manifest(
                checker.Record(
                    path,
                    checker.sha256_bytes(checker.canonical_bytes(value)),
                    value,
                ),
                self.fixture.packages["WP-001"],
                checkout,
            )

    def test_live_inputs_can_be_unchanged_immutable_files(self) -> None:
        checkout = self.fixture.paths["autopilot"]
        artifact, _ = self.fixture.artifact("WP-010", "autopilot")
        base_commit = git(checkout, "rev-parse", "HEAD")
        changed = checkout / "iac/proof/flex/change.fixture.txt"
        changed.write_text("approved change\n", encoding="utf-8")
        git(checkout, "add", "--", "iac/proof/flex/change.fixture.txt")
        git(checkout, "commit", "-m", "package change")
        commit = git(checkout, "rev-parse", "HEAD")
        raw_changed = git_blob(
            checkout, commit, "iac/proof/flex/change.fixture.txt"
        )
        value = {
            "record_type": "artifact_manifest",
            "schema_version": 1,
            "record_id": "artifact-unchanged-live-inputs",
            "plan_version": "1.4",
            "package_id": "WP-010",
            "repository": "autopilot",
            "commit": commit,
            "base_commit": base_commit,
            "created_at": timestamp(NOW),
            "files": [
                {
                    "path": "iac/proof/flex/change.fixture.txt",
                    "operation": "write",
                    "role": "source",
                    "sha256": hashlib.sha256(raw_changed).hexdigest(),
                    "bytes": len(raw_changed),
                }
            ],
            "execution_inputs": copy.deepcopy(
                artifact["execution_inputs"]
            ),
        }
        checker.verify_artifact_manifest(
            checker.Record(
                self.fixture.root / "unchanged-live-inputs.json",
                canonical_digest(value),
                value,
            ),
            self.fixture.packages["WP-010"],
            checkout,
        )

    def test_live_inputs_allow_only_authorized_prerequisite_paths(self) -> None:
        checkout = self.fixture.paths["autopilot"]
        package = self.fixture.packages["WP-010"]
        prerequisite = self.fixture.selected_paths[
            ("WP-006", "autopilot")
        ][0]
        parameter = self.fixture.selected_paths[
            ("WP-010", "autopilot")
        ][1]
        base_commit = git(checkout, "rev-parse", "HEAD")
        changed_path = "iac/proof/flex/prerequisite-input-change.txt"
        (checkout / changed_path).write_text(
            "authorized prerequisite input witness\n",
            encoding="utf-8",
        )
        git(checkout, "add", "--", changed_path)
        git(checkout, "commit", "-m", "approved input consumption")
        commit = git(checkout, "rev-parse", "HEAD")
        changed_raw = git_blob(checkout, commit, changed_path)
        template_raw = git_blob(checkout, commit, prerequisite)
        parameter_raw = git_blob(checkout, commit, parameter)
        value = {
            "record_type": "artifact_manifest",
            "schema_version": 1,
            "record_id": "artifact-prerequisite-input-paths",
            "plan_version": "1.4",
            "package_id": "WP-010",
            "repository": "autopilot",
            "commit": commit,
            "base_commit": base_commit,
            "created_at": timestamp(NOW),
            "files": [
                {
                    "path": changed_path,
                    "operation": "write",
                    "role": "source",
                    "sha256": hashlib.sha256(changed_raw).hexdigest(),
                    "bytes": len(changed_raw),
                }
            ],
            "execution_inputs": [
                {
                    "path": prerequisite,
                    "role": "template",
                    "sha256": hashlib.sha256(template_raw).hexdigest(),
                    "bytes": len(template_raw),
                },
                {
                    "path": parameter,
                    "role": "parameter",
                    "sha256": hashlib.sha256(parameter_raw).hexdigest(),
                    "bytes": len(parameter_raw),
                },
            ],
        }
        record = checker.Record(
            self.fixture.root / "artifact-prerequisite-input-paths.json",
            canonical_digest(value),
            value,
        )
        with self.assertRaisesRegex(
            checker.CheckError, "outside package file boundaries"
        ):
            checker.verify_artifact_manifest(
                record, package, checkout
            )
        checker.verify_artifact_manifest(
            record,
            package,
            checkout,
            execution_input_paths=(
                checker.authorized_execution_input_paths(
                    self.fixture.config, package, "autopilot"
                )
            ),
        )

    def test_live_inputs_reject_equal_digests(self) -> None:
        artifact_path = (
            self.fixture.records_root / "artifact-wp-010-autopilot.json"
        )
        artifact, _ = self.fixture.artifact("WP-010", "autopilot")
        changed = copy.deepcopy(artifact)
        changed["execution_inputs"][1]["sha256"] = changed[
            "execution_inputs"
        ][0]["sha256"]
        changed["execution_inputs"][1]["bytes"] = changed[
            "execution_inputs"
        ][0]["bytes"]
        artifact_path.write_text(json.dumps(changed), encoding="utf-8")
        with self.assertRaisesRegex(
            checker.CheckError, "execution inputs must be distinct"
        ):
            self.fixture.records()

    def test_evidence_class_cannot_downgrade_read_only_proof(self) -> None:
        paths = self.fixture.evidence("WP-007")
        evidence = json.loads(paths[0].read_text(encoding="utf-8"))
        evidence["evidence_class"] = "offline"
        paths[0].write_text(json.dumps(evidence), encoding="utf-8")
        with self.assertRaisesRegex(checker.CheckError, "evidence_class"):
            self.fixture.records()

    def test_owner_approval_requires_valid_detached_signature(self) -> None:
        approval_path = self.fixture.owner_approval("O01", "G0")
        records = self.fixture.records()
        allowed_signers = self.fixture.root / "allowed-signers"
        private_key = self.fixture.root / "owner-key"
        identity = "owner"
        namespace = "augur-execution-approval"
        allowed_signers.write_text(
            "owner ssh-ed25519 AAAA\n", encoding="utf-8"
        )
        verified, failures = checker.verify_approval_signatures(
            records, allowed_signers, identity, namespace
        )
        self.assertFalse(verified)
        self.assertIn("missing", failures[next(iter(failures))])
        allowed_signers.write_text(
            "owner valid-before=2099-01-01T00:00:00Z "
            "ssh-ed25519 AAAA\n",
            encoding="utf-8",
        )
        with self.assertRaisesRegex(
            checker.CheckError, "time-limited or unsupported"
        ):
            checker.verify_approval_signatures(
                records, allowed_signers, identity, namespace
            )

        subprocess.run(
            [
                checker.find_ssh_keygen(),
                "-q",
                "-t",
                "ed25519",
                "-N",
                "",
                "-f",
                str(private_key),
            ],
            capture_output=True,
            check=True,
        )
        public_key_parts = (
            Path(str(private_key) + ".pub")
            .read_text(encoding="utf-8")
            .split()
        )
        allowed_signers.write_text(
            f"{identity} {public_key_parts[0]} "
            f"{public_key_parts[1]}\n",
            encoding="utf-8",
        )
        message = self.fixture.root / "approval-message"
        message.write_bytes(
            checker.canonical_bytes(
                json.loads(approval_path.read_text(encoding="utf-8"))
            )
        )
        subprocess.run(
            [
                checker.find_ssh_keygen(),
                "-Y",
                "sign",
                "-f",
                str(private_key),
                "-n",
                namespace,
                str(message),
            ],
            capture_output=True,
            check=True,
        )
        Path(str(message) + ".sig").replace(
            approval_path.with_name(approval_path.name + ".sig")
        )
        records = self.fixture.records()
        signature_path = approval_path.with_name(
            approval_path.name + ".sig"
        )
        valid_signature = signature_path.read_bytes()
        verified, failures = checker.verify_approval_signatures(
            records, allowed_signers, identity, namespace
        )
        self.assertEqual(verified, {json.loads(approval_path.read_text())["record_id"]})
        self.assertFalse(failures)
        signature_path.write_bytes(b"invalid replacement")
        verified, failures = checker.verify_approval_signatures(
            records, allowed_signers, identity, namespace
        )
        self.assertTrue(verified)
        self.assertFalse(failures)
        with self.assertRaisesRegex(
            checker.CheckError, "records changed"
        ):
            checker.verify_record_snapshot(records)
        signature_path.write_bytes(valid_signature)

    def test_blocked_package_does_not_unblock_later_package(self) -> None:
        self.fixture.pass_g0_and_wp012()
        self.fixture.evidence("WP-001", status="blocked")
        self.fixture.evidence("WP-002", status="passed")
        states = self.evaluate()
        self.assertEqual(states["WP-001"].status, "blocked")
        self.assertEqual(states["WP-002"].status, "blocked")
        records = self.fixture.records()
        self.assertNotIn(
            "WP-002",
            checker.ready_packages(
                self.fixture.config,
                records,
                states,
                NOW,
                self.fixture.verified_approval_ids(records),
            ),
        )

    def test_partial_blocked_evidence_is_not_in_progress(self) -> None:
        self.fixture.pass_g0_and_wp012()
        paths = self.fixture.evidence("WP-001")
        first = json.loads(paths[0].read_text(encoding="utf-8"))
        first["status"] = "blocked"
        paths[0].write_text(json.dumps(first), encoding="utf-8")
        paths[1].unlink()
        states = self.evaluate()
        self.assertEqual(states["WP-001"].status, "blocked")
        self.assertNotIn(
            "WP-001",
            checker.ready_packages(
                self.fixture.config,
                self.fixture.records(),
                states,
                NOW,
                self.fixture.verified_approval_ids(self.fixture.records()),
            ),
        )

    def test_explicit_retry_supersedes_blocked_evidence(self) -> None:
        self.fixture.pass_g0_and_wp012()
        blocked = self.fixture.evidence("WP-001", status="blocked")
        for index, path in enumerate(blocked, start=1):
            old = json.loads(path.read_text(encoding="utf-8"))
            retry = dict(old)
            retry["record_id"] = f"evidence-wp-001-retry-{index:02d}"
            retry["supersedes"] = old["record_id"]
            retry["recorded_at"] = timestamp(NOW - timedelta(minutes=10))
            retry["status"] = "passed"
            self.fixture.write(retry)
        self.assertEqual(self.evaluate()["WP-001"].status, "passed")

    def test_package_tests_must_share_one_commit_and_manifest(self) -> None:
        self.fixture.pass_g0_and_wp012()
        evidence_paths = self.fixture.evidence("WP-001")
        checkout = self.fixture.paths["autopilot"]
        selected = self.fixture.selected_paths[("WP-001", "autopilot")][0]
        base_commit = git(checkout, "rev-parse", "HEAD")
        (checkout / selected).write_text("changed for second test\n", encoding="utf-8")
        git(checkout, "add", "--", selected)
        git(checkout, "commit", "-m", "WP-001 second witness")
        commit = git(checkout, "rev-parse", "HEAD")
        git(checkout, "update-ref", "refs/remotes/origin/main", commit)
        raw = git_blob(checkout, commit, selected)
        manifest = {
            "record_type": "artifact_manifest",
            "schema_version": 1,
            "record_id": "artifact-wp-001-second",
            "plan_version": "1.4",
            "package_id": "WP-001",
            "repository": "autopilot",
            "commit": commit,
            "base_commit": base_commit,
            "created_at": timestamp(NOW - timedelta(minutes=20)),
            "files": [
                {
                    "path": selected,
                    "operation": "write",
                    "role": "source",
                    "sha256": hashlib.sha256(raw).hexdigest(),
                    "bytes": len(raw),
                }
            ],
        }
        self.fixture.write(manifest)
        manifest_digest = canonical_digest(manifest)
        evidence = json.loads(evidence_paths[1].read_text(encoding="utf-8"))
        evidence["record_id"] = "evidence-wp-001-second-commit"
        evidence["supersedes"] = "evidence-wp-001-02"
        evidence["recorded_at"] = timestamp(NOW - timedelta(minutes=10))
        evidence["source_commit"] = commit
        evidence["artifact_manifest_sha256"] = manifest_digest
        self.fixture.write(evidence)
        self.assertEqual(self.evaluate()["WP-001"].status, "failed")

    def test_both_repository_package_requires_both_witnesses(self) -> None:
        self.fixture.pass_g0_and_wp012()
        feed_evidence = self.fixture.records_root / "evidence-wp-012-feed-01.json"
        feed_evidence.unlink()
        states = self.evaluate()
        self.assertEqual(states["WP-012"].status, "in_progress")
        self.assertIn("missing evidence", states["WP-012"].reasons[0])

    def test_gate_rejects_unrelated_evidence_digest(self) -> None:
        self.fixture.pass_g0_and_wp012()
        gate_path = self.fixture.records_root / "gate-g0-passed.json"
        gate = json.loads(gate_path.read_text(encoding="utf-8"))
        evidence = json.loads(
            (
                self.fixture.records_root
                / "evidence-wp-012-autopilot-01.json"
            ).read_text(encoding="utf-8")
        )
        gate["evidence_digests"] = [canonical_digest(evidence)]
        gate_path.write_text(json.dumps(gate), encoding="utf-8")
        self.assertEqual(self.evaluate()["G0"].status, "blocked")

    def test_gate_scope_must_be_supported_and_admitted(self) -> None:
        self.fixture.pass_g1()
        gate_path = self.fixture.records_root / "gate-g1-passed.json"
        gate = json.loads(gate_path.read_text(encoding="utf-8"))
        gate["scope_references"] = ["another-scope"]
        gate_path.write_text(json.dumps(gate), encoding="utf-8")
        states = self.evaluate()
        self.assertEqual(states["G1"].status, "blocked")
        self.assertTrue(
            any(
                "admitted scopes lack cited evidence" in reason
                for reason in states["G1"].reasons
            )
        )

        records = self.fixture.records()
        active = checker.active_record_versions(
            records.approvals,
            checker.approval_version_key,
            "signed_at",
            "approval",
        )
        package = self.fixture.packages["WP-007"]
        ticket = {
            "scope_reference": AUTHORIZED_SCOPE,
        }
        problems = checker.verify_gate_scope(
            self.fixture.config,
            package,
            ticket,
            active,
            self.fixture.verified_approval_ids(records),
            NOW,
        )
        self.assertTrue(
            any("does not admit ticket scope" in problem for problem in problems)
        )

    def test_g2_scope_must_come_from_cloud_preflight_evidence(self) -> None:
        self.fixture.pass_g1()
        wp7 = self.fixture.evidence("WP-007")
        self.fixture.owner_approval(
            "O02", "WP-007", repository="autopilot"
        )
        wp9 = self.fixture.evidence("WP-009")
        cloud_only_scope = "cloud-only-scope"
        for path in wp9:
            value = json.loads(path.read_text(encoding="utf-8"))
            value["scopes"] = [
                AUTHORIZED_SCOPE,
                cloud_only_scope,
            ]
            path.write_text(json.dumps(value), encoding="utf-8")
        self.fixture.owner_approval("O02", "G2")
        self.fixture.owner_approval("O11", "G2")
        witnesses = [
            self.fixture.records_root / "gate-g1-passed.json",
            *wp7,
            *wp9,
        ]
        gate_path = self.fixture.gate_decision("G2", witnesses)
        gate = json.loads(gate_path.read_text(encoding="utf-8"))
        gate["scope_references"] = [
            AUTHORIZED_SCOPE,
            cloud_only_scope,
        ]
        gate_path.write_text(json.dumps(gate), encoding="utf-8")
        states = self.evaluate()
        self.assertEqual(states["G2"].status, "blocked")
        self.assertTrue(
            any(
                cloud_only_scope in reason
                for reason in states["G2"].reasons
            )
        )

    def test_g2_rejects_retroactive_preflight_approval(self) -> None:
        self.fixture.pass_g1()
        wp7 = self.fixture.evidence("WP-007")
        approval_path = self.fixture.owner_approval(
            "O02", "WP-007", repository="autopilot"
        )
        approval = json.loads(approval_path.read_text(encoding="utf-8"))
        approval["signed_at"] = timestamp(
            NOW + timedelta(minutes=1)
        )
        approval_path.write_text(json.dumps(approval), encoding="utf-8")
        wp9 = self.fixture.evidence("WP-009")
        self.fixture.owner_approval("O02", "G2")
        self.fixture.owner_approval("O11", "G2")
        self.fixture.gate_decision(
            "G2",
            [
                self.fixture.records_root / "gate-g1-passed.json",
                *wp7,
                *wp9,
            ],
        )
        records = self.fixture.records()
        states = checker.evaluate_records(
            self.fixture.config,
            records,
            self.fixture.workspace,
            NOW + timedelta(minutes=5),
            self.fixture.verified_approval_ids(records),
        )
        self.assertEqual(states["WP-007"].status, "not_authorized")
        self.assertTrue(
            any(
                "not valid when package evidence" in reason
                for reason in states["WP-007"].reasons
            )
        )
        self.assertEqual(states["G2"].status, "blocked")

    def test_gate_cannot_predate_its_witnesses(self) -> None:
        self.fixture.pass_g1()
        gate_path = self.fixture.records_root / "gate-g1-passed.json"
        gate = json.loads(gate_path.read_text(encoding="utf-8"))
        gate["signed_at"] = timestamp(NOW - timedelta(hours=2))
        gate_path.write_text(json.dumps(gate), encoding="utf-8")
        states = self.evaluate()
        self.assertEqual(states["G1"].status, "blocked")
        self.assertTrue(
            any("predates witness" in reason for reason in states["G1"].reasons)
        )

    def test_unsigned_owner_decision_does_not_pass_a_gate(self) -> None:
        self.fixture.pass_g0_and_wp012()
        states = checker.evaluate_records(
            self.fixture.config,
            self.fixture.records(),
            self.fixture.workspace,
            NOW,
            verified_approval_ids=set(),
        )
        self.assertNotEqual(states["G0"].status, "passed")
        self.assertNotEqual(states["WP-012"].status, "passed")

    def test_required_owner_approvals_must_agree(self) -> None:
        for repository in ("feed", "autopilot"):
            for owner in ("O03", "O04", "O12"):
                self.fixture.owner_approval(
                    owner, "WP-010", repository=repository
                )
        o12_path = (
            self.fixture.records_root
            / "approval-o12-wp-010-autopilot.json"
        )
        o12 = json.loads(o12_path.read_text(encoding="utf-8"))
        o12["operation_binding"]["scope_reference"] = (
            "different-approved-scope"
        )
        o12_path.write_text(json.dumps(o12), encoding="utf-8")
        records = self.fixture.records()
        states = {
            ident: checker.NodeState("passed", [])
            for ident in checker.catalog_nodes(self.fixture.config)
        }
        states["WP-010"] = checker.NodeState(
            "not_started", ["ready for scoped approval"]
        )
        ready = checker.ready_packages(
            self.fixture.config,
            records,
            states,
            NOW,
            self.fixture.verified_approval_ids(records),
        )
        self.assertNotIn("WP-010", ready)

    def test_ready_package_must_have_gate_admitted_operation_scope(self) -> None:
        self.fixture.pass_g1()
        approval_path = self.fixture.owner_approval(
            "O02", "WP-007", repository="autopilot"
        )
        approval = json.loads(
            approval_path.read_text(encoding="utf-8")
        )
        approval["operation_binding"]["scope_reference"] = (
            "scope-not-admitted-by-g1"
        )
        approval_path.write_text(
            json.dumps(approval), encoding="utf-8"
        )
        records = self.fixture.records()
        states = {
            ident: checker.NodeState("passed", [])
            for ident in checker.catalog_nodes(self.fixture.config)
        }
        states["WP-007"] = checker.NodeState(
            "not_started", ["ready for scoped approval"]
        )
        ready = checker.ready_packages(
            self.fixture.config,
            records,
            states,
            NOW,
            self.fixture.verified_approval_ids(records),
        )
        self.assertNotIn("WP-007", ready)

    def test_ready_ticketed_package_requires_clean_workspace(self) -> None:
        self.fixture.pass_g1()
        approval_path = self.fixture.owner_approval(
            "O02", "WP-007", repository="autopilot"
        )
        approval = json.loads(
            approval_path.read_text(encoding="utf-8")
        )
        commit = approval["operation_binding"]["source_commit"]
        checkout_snapshot = [
            {
                "id": "feed",
                "clean": False,
                "current_branch": "main",
                "default_branch": "main",
                "head": "a" * 40,
                "default_ref": "a" * 40,
            },
            {
                "id": "autopilot",
                "clean": True,
                "current_branch": "main",
                "default_branch": "main",
                "head": commit,
                "default_ref": commit,
            },
        ]
        records = self.fixture.records()
        states = {
            ident: checker.NodeState("passed", [])
            for ident in checker.catalog_nodes(self.fixture.config)
        }
        states["WP-007"] = checker.NodeState(
            "not_started", ["ready for scoped approval"]
        )
        self.assertNotIn(
            "WP-007",
            checker.ready_packages(
                self.fixture.config,
                records,
                states,
                NOW,
                self.fixture.verified_approval_ids(records),
                checkout_snapshot,
            ),
        )
        checkout_snapshot[0]["clean"] = True
        self.assertIn(
            "WP-007",
            checker.ready_packages(
                self.fixture.config,
                records,
                states,
                NOW,
                self.fixture.verified_approval_ids(records),
                checkout_snapshot,
            ),
        )

    def test_ownerless_ready_package_needs_admitted_operation_approvals(
        self,
    ) -> None:
        self.fixture.pass_g0_and_wp012()
        states = {
            ident: checker.NodeState("passed", [])
            for ident in checker.catalog_nodes(self.fixture.config)
        }
        states["WP-012"] = checker.NodeState(
            "not_started", ["ready for scoped approval"]
        )
        records = self.fixture.records()
        self.assertNotIn(
            "WP-012",
            checker.ready_packages(
                self.fixture.config,
                records,
                states,
                NOW,
                self.fixture.verified_approval_ids(records),
            ),
        )
        approval_paths = [
            self.fixture.operation_approval(
                "WP-012", repository=repository
            )
            for repository in ("feed", "autopilot")
        ]
        records = self.fixture.records()
        self.assertIn(
            "WP-012",
            checker.ready_packages(
                self.fixture.config,
                records,
                states,
                NOW,
                self.fixture.verified_approval_ids(records),
            ),
        )
        checkout_snapshot = []
        for repository, approval_path in zip(
            ("feed", "autopilot"), approval_paths
        ):
            approval = json.loads(
                approval_path.read_text(encoding="utf-8")
            )
            commit = approval["operation_binding"]["source_commit"]
            checkout_snapshot.append(
                {
                    "id": repository,
                    "clean": True,
                    "current_branch": "main",
                    "default_branch": "main",
                    "head": commit,
                    "default_ref": commit,
                }
            )
        self.assertIn(
            "WP-012",
            checker.ready_packages(
                self.fixture.config,
                records,
                states,
                NOW,
                self.fixture.verified_approval_ids(records),
                checkout_snapshot,
            ),
        )
        stale_snapshot = copy.deepcopy(checkout_snapshot)
        stale_snapshot[0]["head"] = "f" * 40
        stale_snapshot[0]["default_ref"] = "f" * 40
        self.assertNotIn(
            "WP-012",
            checker.ready_packages(
                self.fixture.config,
                records,
                states,
                NOW,
                self.fixture.verified_approval_ids(records),
                stale_snapshot,
            ),
        )
        denied = json.loads(
            approval_paths[0].read_text(encoding="utf-8")
        )
        denied["decision"] = "denied"
        approval_paths[0].write_text(
            json.dumps(denied), encoding="utf-8"
        )
        records = self.fixture.records()
        self.assertNotIn(
            "WP-012",
            checker.ready_packages(
                self.fixture.config,
                records,
                states,
                NOW,
                self.fixture.verified_approval_ids(records),
            ),
        )
        denied["decision"] = "approved"
        denied["operation_binding"]["scope_reference"] = (
            "scope-not-admitted-by-g0"
        )
        approval_paths[0].write_text(
            json.dumps(denied), encoding="utf-8"
        )
        records = self.fixture.records()
        self.assertNotIn(
            "WP-012",
            checker.ready_packages(
                self.fixture.config,
                records,
                states,
                NOW,
                self.fixture.verified_approval_ids(records),
            ),
        )

    def test_ready_package_rejects_scope_invalid_for_tickets(self) -> None:
        self.fixture.pass_g0_and_wp012()
        absolute_scope = "/absolute-scope"
        gate_path = (
            self.fixture.records_root / "gate-g0-passed.json"
        )
        gate = json.loads(gate_path.read_text(encoding="utf-8"))
        gate["scope_references"] = [absolute_scope]
        gate_path.write_text(json.dumps(gate), encoding="utf-8")
        for repository in ("feed", "autopilot"):
            path = self.fixture.operation_approval(
                "WP-012", repository=repository
            )
            approval = json.loads(path.read_text(encoding="utf-8"))
            approval["operation_binding"]["scope_reference"] = (
                absolute_scope
            )
            path.write_text(json.dumps(approval), encoding="utf-8")
        records = self.fixture.records()
        states = {
            ident: checker.NodeState("passed", [])
            for ident in checker.catalog_nodes(self.fixture.config)
        }
        states["WP-012"] = checker.NodeState(
            "not_started", ["ready for scoped approval"]
        )
        self.assertNotIn(
            "WP-012",
            checker.ready_packages(
                self.fixture.config,
                records,
                states,
                NOW,
                self.fixture.verified_approval_ids(records),
            ),
        )
        self.assertFalse(checker.valid_scope_reference(absolute_scope))

    def test_fixture_or_old_plan_cannot_pass_live_gate(self) -> None:
        self.fixture.pass_g0_and_wp012()
        self.fixture.evidence("WP-001", plan_version="1.3")
        with self.assertRaises(checker.CheckError):
            self.fixture.records()

    def test_wp001_is_ready_only_after_g0_and_wp012(self) -> None:
        self.fixture.evidence("WP-012")
        states = self.evaluate()
        records = self.fixture.records()
        self.assertNotIn(
            "WP-001",
            checker.ready_packages(
                self.fixture.config,
                records,
                states,
                NOW,
                self.fixture.verified_approval_ids(records),
            ),
        )
        self.fixture.owner_approval("O01", "G0")
        self.fixture.owner_approval("O11", "G0")
        self.fixture.gate_decision("G0")
        states = self.evaluate()
        self.assertEqual(states["G0"].status, "passed")
        self.assertEqual(states["WP-012"].status, "passed")
        records = self.fixture.records()
        self.assertIn(
            "WP-001",
            checker.ready_packages(
                self.fixture.config,
                records,
                states,
                NOW,
                self.fixture.verified_approval_ids(records),
            ),
        )

    def test_ticket_requires_live_approval_and_clean_artifact(self) -> None:
        ticket, ticket_path = self.fixture.ticket("WP-007")
        records = self.fixture.records()
        result = self.verify_ticket(ticket)
        self.assertFalse(result["runnable"])
        self.assertTrue(any("O02" in problem for problem in result["problems"]))

        approval = self.fixture.owner_approval("O02", "WP-007")
        ticket["approval_ids"] = [json.loads(approval.read_text())["record_id"]]
        ticket_path.write_text(json.dumps(ticket), encoding="utf-8")
        records = self.fixture.records()
        result = self.verify_ticket(ticket)
        self.assertTrue(result["runnable"], result["problems"])

        ticket["parameter_manifest_sha256"] = "c" * 64
        result = self.verify_ticket(ticket)
        self.assertFalse(result["runnable"])
        self.assertTrue(
            any("non-live ticket contains" in problem for problem in result["problems"])
        )
        ticket.pop("parameter_manifest_sha256")

        ticket["scope_reference"] = "another-authorized-scope"
        result = self.verify_ticket(ticket)
        self.assertFalse(result["runnable"])
        self.assertTrue(
            any("operation binding differs" in problem for problem in result["problems"])
        )
        ticket["scope_reference"] = "authorized-development-fixture"

        unrelated = self.fixture.owner_approval(
            "O04", "WP-010", decision="denied", repository="autopilot"
        )
        ticket["approval_ids"].append(
            json.loads(unrelated.read_text(encoding="utf-8"))["record_id"]
        )
        result = self.verify_ticket(ticket)
        self.assertFalse(result["runnable"])
        self.assertTrue(
            any("not a valid approval" in problem for problem in result["problems"])
        )
        ticket["approval_ids"].pop()

        ticket["expires_at"] = timestamp(NOW + timedelta(days=2))
        result = self.verify_ticket(ticket)
        self.assertFalse(result["runnable"])
        self.assertTrue(
            any("expires before the ticket" in problem for problem in result["problems"])
        )
        ticket["expires_at"] = timestamp(NOW + timedelta(hours=1))
        ticket["created_at"] = timestamp(NOW - timedelta(hours=2))
        result = self.verify_ticket(ticket)
        self.assertFalse(result["runnable"])
        self.assertTrue(
            any("signed after ticket creation" in problem for problem in result["problems"])
        )
        ticket["created_at"] = timestamp(NOW)

        ticket["scope_reference"] = "../broader-scope"
        result = self.verify_ticket(ticket)
        self.assertFalse(result["runnable"])
        self.assertTrue(
            any("scope reference" in problem for problem in result["problems"])
        )
        ticket["scope_reference"] = "authorized-development-fixture"
        expired = json.loads(approval.read_text(encoding="utf-8"))
        expired["valid_until"] = timestamp(NOW - timedelta(seconds=1))
        approval.write_text(json.dumps(expired), encoding="utf-8")
        result = self.verify_ticket(ticket)
        self.assertFalse(result["runnable"])
        self.assertTrue(any("O02" in problem for problem in result["problems"]))

    def test_dirty_ticket_checkout_is_not_runnable(self) -> None:
        approval = self.fixture.owner_approval("O02", "WP-007")
        ticket, ticket_path = self.fixture.ticket(
            "WP-007",
            approval_ids=[json.loads(approval.read_text())["record_id"]],
            dirty=True,
        )
        result = self.verify_ticket(ticket)
        self.assertFalse(result["runnable"])
        self.assertTrue(any("dirty" in problem for problem in result["problems"]))

    def test_ticket_checkout_heads_must_equal_signed_commit(self) -> None:
        ticket, _ = self.fixture.ticket("WP-007")
        ticket["source_commit"] = "f" * 40
        result = self.verify_ticket(ticket)
        self.assertFalse(result["runnable"])
        self.assertTrue(
            any(
                "initial ticket checkout HEAD differs" in problem
                for problem in result["problems"]
            )
        )

    def test_ticket_rejects_blocked_package_state(self) -> None:
        ticket, _ = self.fixture.ticket("WP-007")
        states = {
            ident: checker.NodeState("passed", [])
            for ident in checker.catalog_nodes(self.fixture.config)
        }
        states["WP-007"] = checker.NodeState(
            "blocked", ["current package witness is blocked"]
        )
        result = self.verify_ticket(ticket, states=states)
        self.assertFalse(result["runnable"])
        self.assertTrue(
            any("package WP-007 is blocked" in problem for problem in result["problems"])
        )

    def test_ticket_rechecks_clock_before_returning_runnable(self) -> None:
        approval = self.fixture.owner_approval("O02", "WP-007")
        ticket, _ = self.fixture.ticket(
            "WP-007",
            approval_ids=[json.loads(approval.read_text())["record_id"]],
        )
        result = self.verify_ticket(
            ticket,
            now_values=[
                NOW,
                NOW + timedelta(hours=2),
                NOW + timedelta(hours=2),
                NOW + timedelta(hours=2),
                NOW + timedelta(hours=2),
            ],
        )
        self.assertFalse(result["runnable"])
        self.assertTrue(
            any("expired" in problem for problem in result["problems"])
        )

    def test_ticket_rejects_clock_rollback_between_attempts(self) -> None:
        approval = self.fixture.owner_approval("O02", "WP-007")
        ticket, _ = self.fixture.ticket(
            "WP-007",
            approval_ids=[json.loads(approval.read_text())["record_id"]],
        )
        result = self.verify_ticket(
            ticket,
            now_values=[
                NOW,
                NOW,
                NOW + timedelta(seconds=1),
                NOW + timedelta(seconds=60),
                NOW + timedelta(seconds=2),
            ],
        )
        self.assertFalse(result["runnable"])
        self.assertTrue(
            any(
                "clock moved backwards" in problem
                for problem in result["problems"]
            ),
            result["problems"],
        )

    def test_ticket_rejects_monotonic_clock_divergence(self) -> None:
        approval = self.fixture.owner_approval("O02", "WP-007")
        ticket, _ = self.fixture.ticket(
            "WP-007",
            approval_ids=[json.loads(approval.read_text())["record_id"]],
        )
        result = self.verify_ticket(
            ticket,
            now_values=[NOW] * 5,
            monotonic_values=[0.0, 12.0, 13.0, 14.0, 15.0],
        )
        self.assertFalse(result["runnable"])
        self.assertTrue(
            any(
                "clocks materially diverged" in problem
                for problem in result["problems"]
            ),
            result["problems"],
        )

    def test_ticket_rechecks_prerequisite_owner_approvals(self) -> None:
        approval = self.fixture.owner_approval("O02", "WP-007")
        ticket, _ = self.fixture.ticket(
            "WP-007",
            approval_ids=[json.loads(approval.read_text())["record_id"]],
        )
        initial = {
            ident: checker.NodeState("passed", [])
            for ident in checker.catalog_nodes(self.fixture.config)
        }
        final = dict(initial)
        final["G1"] = checker.NodeState(
            "blocked", ["owner item O03 expired"]
        )
        result = self.verify_ticket(
            ticket,
            states=initial,
            final_states=final,
            now_values=[
                NOW,
                NOW + timedelta(minutes=1),
                NOW + timedelta(minutes=1),
                NOW + timedelta(minutes=1),
                NOW + timedelta(minutes=1),
            ],
        )
        self.assertFalse(result["runnable"])
        self.assertTrue(
            any(
                "dependency G1 became blocked" in problem
                for problem in result["problems"]
            ),
            result["problems"],
        )
        return_blocked = dict(initial)
        return_blocked["G1"] = checker.NodeState(
            "not_authorized", ["late denial became valid"]
        )
        result = self.verify_ticket(
            ticket,
            states=initial,
            final_states=initial,
            return_states=return_blocked,
            now_values=[
                NOW,
                NOW + timedelta(minutes=1),
                NOW + timedelta(minutes=2),
                NOW + timedelta(minutes=2),
                NOW + timedelta(minutes=2),
            ],
        )
        self.assertFalse(result["runnable"])
        self.assertTrue(
            any(
                "G1 is not_authorized at return" in problem
                for problem in result["problems"]
            ),
            result["problems"],
        )

    def test_future_manifest_cannot_bind_an_operation(self) -> None:
        ticket, _ = self.fixture.ticket("WP-007")
        approval_path = self.fixture.owner_approval("O02", "WP-007")
        manifest_path = (
            self.fixture.records_root / "artifact-wp-007.json"
        )
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest["created_at"] = timestamp(NOW + timedelta(days=1))
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
        approval = json.loads(approval_path.read_text(encoding="utf-8"))
        approval["operation_binding"]["artifact_manifest_sha256"] = (
            canonical_digest(manifest)
        )
        approval_path.write_text(json.dumps(approval), encoding="utf-8")
        with self.assertRaisesRegex(
            checker.CheckError, "artifact was created after operation approval"
        ):
            self.fixture.records()
        self.assertEqual(ticket["package_id"], "WP-007")

    def test_offline_package_cannot_create_live_ticket(self) -> None:
        ticket, _ = self.fixture.ticket("WP-001")
        ticket["mode"] = "live"
        ticket["action"] = "mutate_azure"
        ticket["azure_changes"] = True
        ticket["parameter_manifest_sha256"] = "b" * 64
        result = self.verify_ticket(ticket)
        self.assertFalse(result["runnable"])
        self.assertTrue(any("mode" in problem or "action" in problem for problem in result["problems"]))

    def test_live_parameter_digest_must_belong_to_artifact_manifest(self) -> None:
        ticket, _ = self.fixture.ticket("WP-010")
        original_parameter = ticket["parameter_manifest_sha256"]
        ticket["template_manifest_sha256"] = "b" * 64
        result = self.verify_ticket(ticket)
        self.assertFalse(result["runnable"])
        self.assertTrue(
            any(
                "template manifest digest differs" in problem
                for problem in result["problems"]
            )
        )
        ticket["template_manifest_sha256"] = next(
            item["sha256"]
            for item in self.fixture.artifact("WP-010")[0]["execution_inputs"]
            if item["role"] == "template"
        )
        ticket["parameter_manifest_sha256"] = "b" * 64
        result = self.verify_ticket(ticket)
        self.assertFalse(result["runnable"])
        self.assertTrue(
            any(
                "parameter manifest digest differs" in problem
                for problem in result["problems"]
            )
        )
        self.assertNotEqual(original_parameter, "b" * 64)

    def test_ticket_reports_recovered_checkout_failure(self) -> None:
        approval = self.fixture.owner_approval("O02", "WP-007")
        approval_id = json.loads(approval.read_text())["record_id"]
        ticket, _ = self.fixture.ticket(
            "WP-007", approval_ids=[approval_id]
        )
        records = self.fixture.records()
        verified = self.fixture.verified_approval_ids(records)
        allowed_signers = self.fixture.root / "allowed-signers"
        allowed_signers.write_bytes(b"fixture allowed signers\n")
        original_verify = checker.verify_checkouts
        calls = 0

        def fail_during_final_checkout(*args: Any, **kwargs: Any) -> Any:
            nonlocal calls
            result = original_verify(*args, **kwargs)
            calls += 1
            if calls == 2:
                raise checker.CheckError("fixture final checkout failure")
            return result

        states = {
            ident: checker.NodeState("passed", [])
            for ident in checker.catalog_nodes(self.fixture.config)
        }
        with (
            patch.object(checker, "utc_now", return_value=NOW),
            patch.object(checker, "monotonic_now", return_value=0.0),
            patch.object(
                checker,
                "evaluate_records",
                return_value=states,
            ),
            patch.object(
                checker,
                "verify_approval_signatures",
                return_value=(verified, {}),
            ),
            patch.object(
                checker,
                "verify_gate_scope",
                return_value=[],
            ),
            patch.object(
                checker,
                "verify_checkouts",
                side_effect=fail_during_final_checkout,
            ),
        ):
            result = checker.verify_ticket(
                self.fixture.config,
                ticket,
                records,
                self.fixture.workspace,
                allowed_signers,
                "owner",
                "augur-execution-approval",
            )
        self.assertFalse(result["runnable"])
        self.assertTrue(
            any(
                "fixture final checkout failure" in problem
                for problem in result["problems"]
            ),
            result["problems"],
        )

    def test_ticket_rechecks_checkout_after_final_private_reads(self) -> None:
        approval = self.fixture.owner_approval("O02", "WP-007")
        approval_id = json.loads(approval.read_text())["record_id"]
        ticket, _ = self.fixture.ticket(
            "WP-007", approval_ids=[approval_id]
        )
        records = self.fixture.records()
        verified = self.fixture.verified_approval_ids(records)
        allowed_signers = self.fixture.root / "allowed-signers"
        allowed_signers.write_bytes(b"fixture allowed signers\n")
        checkout = self.fixture.paths["autopilot"]
        previous_commit = git(checkout, "rev-parse", "HEAD^")
        original_snapshot = checker.verify_record_snapshot
        calls = 0

        def advance_default_ref_after_private_read(
            record_set: checker.RecordSet,
        ) -> None:
            nonlocal calls
            original_snapshot(record_set)
            calls += 1
            if calls == 3:
                git(
                    checkout,
                    "update-ref",
                    "refs/remotes/origin/main",
                    previous_commit,
                )

        states = {
            ident: checker.NodeState("passed", [])
            for ident in checker.catalog_nodes(self.fixture.config)
        }
        with (
            patch.object(checker, "utc_now", return_value=NOW),
            patch.object(checker, "monotonic_now", return_value=0.0),
            patch.object(
                checker,
                "evaluate_records",
                return_value=states,
            ),
            patch.object(
                checker,
                "verify_approval_signatures",
                return_value=(verified, {}),
            ),
            patch.object(
                checker,
                "verify_gate_scope",
                return_value=[],
            ),
            patch.object(
                checker,
                "verify_record_snapshot",
                side_effect=advance_default_ref_after_private_read,
            ),
        ):
            result = checker.verify_ticket(
                self.fixture.config,
                ticket,
                records,
                self.fixture.workspace,
                allowed_signers,
                "owner",
                "augur-execution-approval",
            )
        self.assertEqual(calls, 5)
        self.assertFalse(result["runnable"])
        self.assertTrue(
            any(
                "sealed checkout verification failed" in problem
                or "checkout changed before ticket verdict" in problem
                for problem in result["problems"]
            ),
            result["problems"],
        )

    def test_ticket_rechecks_worktree_after_final_private_read(self) -> None:
        approval = self.fixture.owner_approval("O02", "WP-007")
        approval_id = json.loads(approval.read_text())["record_id"]
        ticket, _ = self.fixture.ticket(
            "WP-007", approval_ids=[approval_id]
        )
        records = self.fixture.records()
        verified = self.fixture.verified_approval_ids(records)
        allowed_signers = self.fixture.root / "allowed-signers"
        allowed_signers.write_bytes(b"fixture allowed signers\n")
        checkout = self.fixture.paths["autopilot"]
        selected = self.fixture.selected_paths[
            ("WP-001", "autopilot")
        ][0]
        original_snapshot = checker.verify_record_snapshot
        calls = 0

        def dirty_worktree_after_last_private_read(
            record_set: checker.RecordSet,
        ) -> None:
            nonlocal calls
            original_snapshot(record_set)
            calls += 1
            if calls == 5:
                (checkout / selected).write_text(
                    "changed during private sealing\n",
                    encoding="utf-8",
                )

        states = {
            ident: checker.NodeState("passed", [])
            for ident in checker.catalog_nodes(self.fixture.config)
        }
        with (
            patch.object(checker, "utc_now", return_value=NOW),
            patch.object(checker, "monotonic_now", return_value=0.0),
            patch.object(
                checker,
                "evaluate_records",
                return_value=states,
            ),
            patch.object(
                checker,
                "verify_approval_signatures",
                return_value=(verified, {}),
            ),
            patch.object(
                checker,
                "verify_gate_scope",
                return_value=[],
            ),
            patch.object(
                checker,
                "verify_record_snapshot",
                side_effect=dirty_worktree_after_last_private_read,
            ),
        ):
            result = checker.verify_ticket(
                self.fixture.config,
                ticket,
                records,
                self.fixture.workspace,
                allowed_signers,
                "owner",
                "augur-execution-approval",
            )
        self.assertEqual(calls, 6)
        self.assertFalse(result["runnable"])
        self.assertTrue(
            any(
                "sealed checkout verification failed" in problem
                for problem in result["problems"]
            ),
            result["problems"],
        )

    def test_ticket_rechecks_records_after_final_checkout_scan(self) -> None:
        approval_path = self.fixture.owner_approval("O02", "WP-007")
        approval_id = json.loads(approval_path.read_text())["record_id"]
        ticket, _ = self.fixture.ticket(
            "WP-007", approval_ids=[approval_id]
        )
        records = self.fixture.records()
        verified = self.fixture.verified_approval_ids(records)
        allowed_signers = self.fixture.root / "allowed-signers"
        allowed_signers.write_bytes(b"fixture allowed signers\n")
        original_verify = checker.verify_checkouts
        calls = 0

        def add_denial_after_final_checkout(
            *args: Any, **kwargs: Any
        ) -> Any:
            nonlocal calls
            result = original_verify(*args, **kwargs)
            calls += 1
            if calls == 5:
                denial = json.loads(
                    approval_path.read_text(encoding="utf-8")
                )
                denial["record_id"] = "late-final-denial"
                denial["supersedes"] = approval_id
                denial["decision"] = "denied"
                (
                    self.fixture.records_root
                    / "late-final-denial.json"
                ).write_text(
                    json.dumps(denial), encoding="utf-8"
                )
            return result

        states = {
            ident: checker.NodeState("passed", [])
            for ident in checker.catalog_nodes(self.fixture.config)
        }
        with (
            patch.object(checker, "utc_now", return_value=NOW),
            patch.object(checker, "monotonic_now", return_value=0.0),
            patch.object(
                checker,
                "evaluate_records",
                return_value=states,
            ),
            patch.object(
                checker,
                "verify_approval_signatures",
                return_value=(verified, {}),
            ),
            patch.object(
                checker,
                "verify_gate_scope",
                return_value=[],
            ),
            patch.object(
                checker,
                "verify_checkouts",
                side_effect=add_denial_after_final_checkout,
            ),
        ):
            result = checker.verify_ticket(
                self.fixture.config,
                ticket,
                records,
                self.fixture.workspace,
                allowed_signers,
                "owner",
                "augur-execution-approval",
            )
        self.assertEqual(calls, 5)
        self.assertFalse(result["runnable"])
        self.assertTrue(
            any(
                "records changed" in problem
                for problem in result["problems"]
            ),
            result["problems"],
        )

    def test_ticket_rechecks_signers_after_checkout_sealing(self) -> None:
        approval = self.fixture.owner_approval("O02", "WP-007")
        approval_id = json.loads(approval.read_text())["record_id"]
        ticket, _ = self.fixture.ticket(
            "WP-007", approval_ids=[approval_id]
        )
        records = self.fixture.records()
        verified = self.fixture.verified_approval_ids(records)
        allowed_signers = self.fixture.root / "allowed-signers"
        allowed_signers.write_bytes(b"fixture allowed signers\n")
        original_verify = checker.verify_checkouts
        calls = 0

        def rotate_during_first_seal(
            *args: Any, **kwargs: Any
        ) -> Any:
            nonlocal calls
            result = original_verify(*args, **kwargs)
            calls += 1
            if calls == 3:
                allowed_signers.write_bytes(b"rotated during sealing\n")
            return result

        states = {
            ident: checker.NodeState("passed", [])
            for ident in checker.catalog_nodes(self.fixture.config)
        }
        with (
            patch.object(checker, "utc_now", return_value=NOW),
            patch.object(checker, "monotonic_now", return_value=0.0),
            patch.object(
                checker,
                "evaluate_records",
                return_value=states,
            ),
            patch.object(
                checker,
                "verify_approval_signatures",
                return_value=(verified, {}),
            ),
            patch.object(
                checker,
                "verify_gate_scope",
                return_value=[],
            ),
            patch.object(
                checker,
                "verify_checkouts",
                side_effect=rotate_during_first_seal,
            ),
        ):
            result = checker.verify_ticket(
                self.fixture.config,
                ticket,
                records,
                self.fixture.workspace,
                allowed_signers,
                "owner",
                "augur-execution-approval",
            )
        self.assertFalse(result["runnable"])
        self.assertTrue(
            any(
                "allowed-signers file changed during checkout sealing"
                in problem
                for problem in result["problems"]
            ),
            result["problems"],
        )

    def test_ticket_rechecks_clock_after_checkout_sealing(self) -> None:
        approval = self.fixture.owner_approval("O02", "WP-007")
        ticket, _ = self.fixture.ticket(
            "WP-007",
            approval_ids=[
                json.loads(approval.read_text())["record_id"]
            ],
        )
        result = self.verify_ticket(
            ticket,
            now_values=[
                NOW,
                NOW,
                NOW,
                NOW,
                NOW + timedelta(hours=1),
            ],
            monotonic_values=[0.0, 0.0, 0.0, 0.0, 3600.0],
        )
        self.assertFalse(result["runnable"])
        self.assertTrue(
            any(
                "ticket expired after checkout sealing" in problem
                for problem in result["problems"]
            ),
            result["problems"],
        )

    def test_ticket_rejects_inflight_record_store_change(self) -> None:
        approval_path = self.fixture.owner_approval("O02", "WP-007")
        approval_id = json.loads(approval_path.read_text())["record_id"]
        ticket, _ = self.fixture.ticket(
            "WP-007", approval_ids=[approval_id]
        )
        records = self.fixture.records()
        verified = self.fixture.verified_approval_ids(records)
        allowed_signers = self.fixture.root / "allowed-signers"
        allowed_signers.write_bytes(b"fixture allowed signers\n")
        original_verify = checker.verify_checkouts
        calls = 0

        def mutate_at_final_checkout(*args: Any, **kwargs: Any) -> Any:
            nonlocal calls
            result = original_verify(*args, **kwargs)
            calls += 1
            if calls == 2:
                revocation = json.loads(
                    approval_path.read_text(encoding="utf-8")
                )
                revocation["record_id"] = "late-denial"
                revocation["supersedes"] = approval_id
                revocation["decision"] = "denied"
                revocation["signed_at"] = timestamp(NOW)
                (
                    self.fixture.records_root / "late-denial.json"
                ).write_text(json.dumps(revocation), encoding="utf-8")
            return result

        states = {
            ident: checker.NodeState("passed", [])
            for ident in checker.catalog_nodes(self.fixture.config)
        }
        with (
            patch.object(checker, "utc_now", return_value=NOW),
            patch.object(checker, "monotonic_now", return_value=0.0),
            patch.object(
                checker,
                "evaluate_records",
                return_value=states,
            ),
            patch.object(
                checker,
                "verify_approval_signatures",
                return_value=(verified, {}),
            ),
            patch.object(
                checker,
                "verify_gate_scope",
                return_value=[],
            ),
            patch.object(
                checker,
                "verify_checkouts",
                side_effect=mutate_at_final_checkout,
            ),
        ):
            result = checker.verify_ticket(
                self.fixture.config,
                ticket,
                records,
                self.fixture.workspace,
                allowed_signers,
                "owner",
                "augur-execution-approval",
            )
        self.assertFalse(result["runnable"])
        if not any(
            "records changed" in problem for problem in result["problems"]
        ):
            self.fail(repr(result))
        self.assertEqual(
            result["records_inventory_sha256"],
            records.inventory_sha256,
        )

    def test_ticket_rejects_record_change_during_final_evaluation(self) -> None:
        approval_path = self.fixture.owner_approval("O02", "WP-007")
        approval_id = json.loads(approval_path.read_text())["record_id"]
        ticket, _ = self.fixture.ticket(
            "WP-007", approval_ids=[approval_id]
        )
        records = self.fixture.records()
        verified = self.fixture.verified_approval_ids(records)
        allowed_signers = self.fixture.root / "allowed-signers"
        allowed_signers.write_bytes(b"fixture allowed signers\n")
        states = {
            ident: checker.NodeState("passed", [])
            for ident in checker.catalog_nodes(self.fixture.config)
        }
        evaluation_calls = 0

        def mutate_during_evaluation(*_: Any, **__: Any) -> Any:
            nonlocal evaluation_calls
            evaluation_calls += 1
            if evaluation_calls == 3:
                revocation = json.loads(
                    approval_path.read_text(encoding="utf-8")
                )
                revocation["record_id"] = "late-evaluation-denial"
                revocation["supersedes"] = approval_id
                revocation["decision"] = "denied"
                revocation["signed_at"] = timestamp(NOW)
                (
                    self.fixture.records_root
                    / "late-evaluation-denial.json"
                ).write_text(json.dumps(revocation), encoding="utf-8")
            return states

        with (
            patch.object(checker, "utc_now", return_value=NOW),
            patch.object(checker, "monotonic_now", return_value=0.0),
            patch.object(
                checker,
                "evaluate_records",
                side_effect=mutate_during_evaluation,
            ),
            patch.object(
                checker,
                "verify_approval_signatures",
                return_value=(verified, {}),
            ),
            patch.object(
                checker,
                "verify_gate_scope",
                return_value=[],
            ),
        ):
            result = checker.verify_ticket(
                self.fixture.config,
                ticket,
                records,
                self.fixture.workspace,
                allowed_signers,
                "owner",
                "augur-execution-approval",
            )
        self.assertFalse(result["runnable"])
        self.assertTrue(
            any(
                "records changed" in problem
                for problem in result["problems"]
            ),
            result["problems"],
        )

    def test_ticket_rejects_signer_rotation_during_first_checkout(self) -> None:
        approval_path = self.fixture.owner_approval("O02", "WP-007")
        approval_id = json.loads(approval_path.read_text())["record_id"]
        ticket, _ = self.fixture.ticket(
            "WP-007", approval_ids=[approval_id]
        )
        records = self.fixture.records()
        verified = self.fixture.verified_approval_ids(records)
        allowed_signers = self.fixture.root / "allowed-signers"
        allowed_signers.write_bytes(b"initial allowed signer\n")
        original_verify = checker.verify_checkouts
        calls = 0

        def rotate_at_first_checkout(*args: Any, **kwargs: Any) -> Any:
            nonlocal calls
            result = original_verify(*args, **kwargs)
            calls += 1
            if calls == 1:
                allowed_signers.write_bytes(b"rotated allowed signer\n")
            return result

        states = {
            ident: checker.NodeState("passed", [])
            for ident in checker.catalog_nodes(self.fixture.config)
        }
        with (
            patch.object(checker, "utc_now", return_value=NOW),
            patch.object(checker, "monotonic_now", return_value=0.0),
            patch.object(
                checker,
                "evaluate_records",
                return_value=states,
            ),
            patch.object(
                checker,
                "verify_approval_signatures",
                return_value=(verified, {}),
            ),
            patch.object(
                checker,
                "verify_gate_scope",
                return_value=[],
            ),
            patch.object(
                checker,
                "verify_checkouts",
                side_effect=rotate_at_first_checkout,
            ),
        ):
            result = checker.verify_ticket(
                self.fixture.config,
                ticket,
                records,
                self.fixture.workspace,
                allowed_signers,
                "owner",
                "augur-execution-approval",
            )
        self.assertFalse(result["runnable"])
        self.assertTrue(
            any(
                "allowed-signers file changed" in problem
                for problem in result["problems"]
            )
        )

    def test_ownerless_package_needs_signed_operation_approval(self) -> None:
        ticket, _ = self.fixture.ticket("WP-008", approval_ids=[])
        result = self.verify_ticket(ticket)
        self.assertFalse(result["runnable"])
        self.assertTrue(
            any("signed operation approval" in problem for problem in result["problems"])
        )

    def test_ownerless_operation_scope_must_be_admitted_by_gate(self) -> None:
        self.fixture.pass_g0_and_wp012()
        wp12_paths = sorted(
            self.fixture.records_root.glob("evidence-wp-012-*.json")
        )
        for path in wp12_paths:
            value = json.loads(path.read_text(encoding="utf-8"))
            value["scopes"] = [
                AUTHORIZED_SCOPE,
                "unadmitted-operation-scope",
            ]
            path.write_text(json.dumps(value), encoding="utf-8")
        approval_path = self.fixture.operation_approval(
            "WP-012", repository="autopilot"
        )
        approval = json.loads(approval_path.read_text(encoding="utf-8"))
        approval["signed_at"] = timestamp(
            NOW - timedelta(hours=1)
        )
        approval["operation_binding"]["scope_reference"] = (
            "unadmitted-operation-scope"
        )
        approval_path.write_text(json.dumps(approval), encoding="utf-8")
        state = self.evaluate()["WP-012"]
        self.assertEqual(state.status, "not_authorized")
        self.assertTrue(
            any("not admitted" in reason for reason in state.reasons)
        )

    def test_repository_ticket_with_real_signatures_and_dependencies(self) -> None:
        self.fixture.config, governance = (
            self.fixture.synthetic_governance()
        )
        self.fixture.pass_g0_and_wp012()
        checkout = self.fixture.paths["autopilot"]
        base_commit = git(checkout, "rev-parse", "HEAD")
        relative = "docs/proof-summary/wp012-ticket.txt"
        target = checkout / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("offline repository witness\n", encoding="utf-8")
        git(checkout, "add", "--", relative)
        git(checkout, "commit", "-m", "WP-012 current operation")
        commit = git(checkout, "rev-parse", "HEAD")
        git(checkout, "update-ref", "refs/remotes/origin/main", commit)
        raw = git_blob(checkout, commit, relative)
        manifest = {
            "record_type": "artifact_manifest",
            "schema_version": 1,
            "record_id": "artifact-wp-012-current-operation",
            "plan_version": "1.4",
            "package_id": "WP-012",
            "repository": "autopilot",
            "commit": commit,
            "base_commit": base_commit,
            "created_at": timestamp(NOW - timedelta(minutes=20)),
            "files": [
                {
                    "path": relative,
                    "operation": "write",
                    "role": "source",
                    "sha256": hashlib.sha256(raw).hexdigest(),
                    "bytes": len(raw),
                }
            ],
        }
        manifest_digest = canonical_digest(manifest)
        self.fixture.write(manifest)
        approval = self.fixture.operation_approval(
            "WP-012",
            repository="autopilot",
            artifact_record=(manifest, manifest_digest),
        )
        ticket = {
            "record_type": "live_ticket",
            "schema_version": 1,
            "ticket_id": "ticket-wp-012-current-operation",
            "plan_version": "1.4",
            "package_id": "WP-012",
            "repository": "autopilot",
            "mode": "repository",
            "action": "github_admin",
            "azure_changes": False,
            "workload_alert_mutations": False,
            "environment_class": "development",
            "source_commit": commit,
            "source_pins_sha256": self.fixture.config.pins_sha256,
            "artifact_manifest_sha256": manifest_digest,
            "approval_ids": [
                json.loads(approval.read_text(encoding="utf-8"))["record_id"]
            ],
            "scope_reference": "authorized-development-fixture",
            "created_at": timestamp(NOW),
            "expires_at": timestamp(NOW + timedelta(hours=1)),
        }
        allowed_signers, identity, namespace = self.fixture.signing_trust()
        records = self.fixture.records()
        with (
            patch.object(checker, "utc_now", return_value=NOW),
            patch.object(checker, "monotonic_now", return_value=0.0),
        ):
            result = checker.verify_ticket(
                self.fixture.config,
                ticket,
                records,
                self.fixture.workspace,
                allowed_signers,
                identity,
                namespace,
            )
        self.assertTrue(result["runnable"], result["problems"])

        ticket_path = self.fixture.root / "signed-wp012-ticket.json"
        ticket_path.write_text(json.dumps(ticket), encoding="utf-8")
        captured = io.StringIO()
        with (
            patch.object(checker, "utc_now", return_value=NOW),
            patch.object(checker, "monotonic_now", return_value=0.0),
            patch.object(
                checker,
                "load_config",
                return_value=self.fixture.config,
            ),
            redirect_stdout(captured),
        ):
            self.assertEqual(
                checker.command_verify(
                    Namespace(
                        governance_root=str(governance),
                        workspace_root=str(self.fixture.workspace),
                        expected_owner="ti" + "nodo",
                        require_clean=True,
                    )
                ),
                0,
            )
            self.assertEqual(
                checker.command_status(
                    Namespace(
                        governance_root=str(governance),
                        workspace_root=str(self.fixture.workspace),
                        records_dir=str(self.fixture.records_root),
                        as_of=timestamp(NOW),
                        owner_allowed_signers=str(allowed_signers),
                        owner_signature_identity=identity,
                        owner_signature_namespace=namespace,
                    )
                ),
                0,
            )
            self.assertEqual(
                checker.command_ticket(
                    Namespace(
                        governance_root=str(governance),
                        workspace_root=str(self.fixture.workspace),
                        records_dir=str(self.fixture.records_root),
                        ticket=str(ticket_path),
                        owner_allowed_signers=str(allowed_signers),
                        owner_signature_identity=identity,
                        owner_signature_namespace=namespace,
                    )
                ),
                0,
            )
        self.assertIn('"runnable": true', captured.getvalue())

    def test_unknown_record_type_is_rejected(self) -> None:
        path = self.fixture.records_root / "unknown.json"
        path.write_text(
            json.dumps({"record_type": "credential_grant"}),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(checker.CheckError, "unknown record_type"):
            self.fixture.records()

    def test_nonstring_record_type_is_rejected_as_structured_error(self) -> None:
        path = self.fixture.records_root / "invalid-record-type.json"
        path.write_text(
            json.dumps({"record_type": []}),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(
            checker.CheckError, "record_type must be a string"
        ):
            self.fixture.records()

    def test_duplicate_json_keys_are_rejected(self) -> None:
        path = self.fixture.root / "duplicate.json"
        path.write_text('{"record_type":"one","record_type":"two"}', encoding="utf-8")
        with self.assertRaisesRegex(checker.CheckError, "duplicate JSON key"):
            checker.load_json(path)

    def test_nonfinite_json_is_rejected(self) -> None:
        path = self.fixture.root / "nonfinite.json"
        path.write_text('{"value":NaN}', encoding="utf-8")
        with self.assertRaisesRegex(checker.CheckError, "invalid JSON constant"):
            checker.load_json(path)
        with self.assertRaises(checker.CheckError):
            checker.canonical_bytes({"value": float("inf")})

    def test_record_snapshot_reenumerates_after_an_initial_scan(self) -> None:
        records = self.fixture.records()
        original_scan = checker.scan_record_files
        calls = 0

        def add_after_first_scan(
            records_root: Path,
        ) -> tuple[list[tuple[Path, bytes]], str, dict[str, bytes]]:
            nonlocal calls
            result = original_scan(records_root)
            calls += 1
            if calls == 1:
                (records_root / "late-record.json").write_text(
                    '{"late":true}\n', encoding="utf-8"
                )
            return result

        with patch.object(
            checker,
            "scan_record_files",
            side_effect=add_after_first_scan,
        ):
            with self.assertRaisesRegex(
                checker.CheckError, "Private records changed"
            ):
                checker.verify_record_snapshot(records)
        self.assertEqual(calls, 2)

    def test_records_walk_error_is_not_silently_ignored(self) -> None:
        with patch.object(
            checker.os,
            "scandir",
            side_effect=PermissionError("fixture denied"),
        ):
            with self.assertRaisesRegex(
                checker.CheckError, "Cannot enumerate records"
            ):
                checker.load_records(
                    self.fixture.config, self.fixture.records_root
                )

        class Entry:
            path = str(self.fixture.records_root / "blocked")
            name = "blocked"

            @staticmethod
            def is_symlink() -> bool:
                return False

            @staticmethod
            def is_dir(*, follow_symlinks: bool) -> bool:
                raise PermissionError("classification denied")

            @staticmethod
            def is_file(*, follow_symlinks: bool) -> bool:
                return False

        class Scan:
            def __enter__(self) -> list[Entry]:
                return [Entry()]

            def __exit__(self, *_: object) -> None:
                return None

        with patch.object(
            checker.os, "scandir", return_value=Scan()
        ):
            with self.assertRaisesRegex(
                checker.CheckError, "Cannot classify records entry"
            ):
                checker.load_records(
                    self.fixture.config, self.fixture.records_root
                )

        class JunctionEntry(Entry):
            path = str(self.fixture.records_root / "junction")
            name = "junction"

            @staticmethod
            def is_dir(*, follow_symlinks: bool) -> bool:
                return True

        class JunctionScan:
            def __enter__(self) -> list[JunctionEntry]:
                return [JunctionEntry()]

            def __exit__(self, *_: object) -> None:
                return None

        original_is_link = checker.is_link
        with (
            patch.object(
                checker.os, "scandir", return_value=JunctionScan()
            ),
            patch.object(
                checker,
                "is_link",
                side_effect=lambda path: (
                    True
                    if Path(path).name == "junction"
                    else original_is_link(path)
                ),
            ),
        ):
            with self.assertRaisesRegex(
                checker.CheckError, "record links are not allowed"
            ):
                checker.load_records(
                    self.fixture.config, self.fixture.records_root
                )

    def test_signature_verification_does_not_resolve_from_checkout(self) -> None:
        executable = checker.find_ssh_keygen()
        self.assertTrue(Path(executable).is_absolute())
        self.assertFalse(
            Path(executable).resolve().is_relative_to(ROOT.resolve())
        )
        checkout = self.fixture.paths["autopilot"]
        fake = checkout / (
            "ssh-keygen.exe" if os.name == "nt" else "ssh-keygen"
        )
        fake.write_text("not an executable\n", encoding="utf-8")
        with patch.object(os, "getcwd", return_value=str(checkout)):
            self.assertEqual(checker.find_ssh_keygen(), executable)

    def test_git_verification_uses_absolute_trusted_binary(self) -> None:
        executable = checker.find_git()
        self.assertTrue(Path(executable).is_absolute())
        self.assertFalse(
            Path(executable).resolve().is_relative_to(ROOT.resolve())
        )
        checkout = self.fixture.paths["autopilot"]
        fake = checkout / ("git.exe" if os.name == "nt" else "git")
        fake.write_text("not Git\n", encoding="utf-8")
        with patch.object(os, "getcwd", return_value=str(checkout)):
            self.assertEqual(checker.find_git(), executable)

    def test_schema_rejects_an_absolute_artifact_path(self) -> None:
        schema = self.fixture.config.schemas["artifact-manifest.schema.json"]
        value = {
            "record_type": "artifact_manifest",
            "schema_version": 1,
            "record_id": "absolute-path",
            "plan_version": "1.4",
            "package_id": "WP-001",
            "repository": "autopilot",
            "commit": "a" * 40,
            "base_commit": "b" * 40,
            "created_at": timestamp(NOW),
            "files": [
                {
                    "path": "absolute/path",
                    "operation": "write",
                    "role": "source",
                    "sha256": "a" * 64,
                    "bytes": 0,
                }
            ],
        }
        checker.validate_json(value, schema)
        value["files"][0]["path"] = "../outside"
        with self.assertRaises(checker.CheckError):
            checker.validate_json(value, schema)

        value["files"][0]["path"] = (
            "C:" + "/" + "private" + "/" + "file.txt"
        )
        with self.assertRaises(checker.CheckError):
            checker.validate_json(value, schema)

    def test_schema_rejects_boolean_version_and_trailing_newline(self) -> None:
        schema = self.fixture.config.schemas["approval.schema.json"]
        value = {
            "record_type": "approval",
            "schema_version": True,
            "record_id": "gate-g0",
            "plan_version": "1.4",
            "kind": "gate_decision",
            "subject_id": "G0",
            "scope_id": "G0",
            "decision": "passed",
            "source_pins_sha256": self.fixture.config.pins_sha256,
            "evidence_digests": [],
            "signed_at": timestamp(NOW),
            "valid_until": timestamp(NOW + timedelta(hours=1)),
            "signed_by": "owner",
        }
        with self.assertRaises(checker.CheckError):
            checker.validate_json(value, schema)
        value["schema_version"] = 1
        value["record_id"] = "gate-g0"
        value["schema_version"] = 1.0
        with self.assertRaises(checker.CheckError):
            checker.validate_json(value, schema)
        value["schema_version"] = 1
        value["record_id"] = "gate-g0\n"
        with self.assertRaises(checker.CheckError):
            checker.validate_json(value, schema)

    def test_artifact_schema_shape_errors_are_explicit(self) -> None:
        with self.assertRaises(checker.CheckError):
            checker.safe_relative_path(".", "artifact path")
        value = {
            "record_type": "artifact_manifest",
            "schema_version": 1,
            "record_id": "artifact-missing-hash",
            "plan_version": "1.4",
            "package_id": "WP-001",
            "repository": "autopilot",
            "commit": "a" * 40,
            "base_commit": "b" * 40,
            "created_at": timestamp(NOW),
            "files": [
                {
                    "path": "docs/plan/file.txt",
                    "operation": "write",
                    "role": "source",
                }
            ],
        }
        self.fixture.write(value)
        with self.assertRaisesRegex(checker.CheckError, "lacks hash or bytes"):
            self.fixture.records()


if __name__ == "__main__":
    unittest.main(verbosity=2)
