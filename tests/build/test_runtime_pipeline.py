from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from tools.ci.runtime_pipeline import (  # noqa: E402
    AUGUR_WORKERS,
    HERALD_WORKERS,
    RuntimePipelineError,
    read_herald_commit,
    read_package_manifest,
    resolve_runtime_inventory,
    validate_what_if,
    verify_live_runtime,
)


class RuntimePipelineTests(unittest.TestCase):
    def test_herald_source_commit_is_exact(self) -> None:
        commit = read_herald_commit(ROOT)
        self.assertRegex(commit, r"^[0-9a-f]{40}$")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "contracts/feed").mkdir(parents=True)
            (root / "contracts/feed/herald-v2.pin.json").write_text(
                json.dumps({"sourceCommit": "invalid"}),
                encoding="utf-8",
            )
            with self.assertRaises(RuntimePipelineError):
                read_herald_commit(root)

    def test_what_if_rejects_resource_creations_and_deletions(self) -> None:
        self.assertEqual(
            validate_what_if(
                {
                    "changes": [
                        {"changeType": "Ignore"},
                        {"changeType": "Modify"},
                        {"changeType": "NoChange"},
                    ]
                }
            ),
            {"Ignore": 1, "Modify": 1, "NoChange": 1},
        )
        for change_type in ("Create", "Delete", "Unsupported", None):
            with self.subTest(change_type=change_type):
                with self.assertRaises(RuntimePipelineError):
                    validate_what_if(
                        {"changes": [{"changeType": change_type}]}
                    )

    def test_package_manifest_requires_exact_worker_order(self) -> None:
        expected = [
            ("herald", worker) for worker, _ in HERALD_WORKERS
        ] + [
            ("augur", worker) for worker, _ in AUGUR_WORKERS
        ]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            entries = []
            for product, worker in expected:
                name = f"{product}-{worker}.zip"
                (root / name).write_bytes(name.encode("utf-8"))
                import hashlib

                entries.append(
                    {
                        "product": product,
                        "worker": worker,
                        "path": name,
                        "sha256": hashlib.sha256(
                            name.encode("utf-8")
                        ).hexdigest(),
                    }
                )
            (root / "manifest.json").write_text(
                json.dumps({"packages": entries}),
                encoding="utf-8",
            )
            self.assertEqual(len(read_package_manifest(root)), 10)
            entries[0]["worker"] = "Wrong"
            (root / "manifest.json").write_text(
                json.dumps({"packages": entries}),
                encoding="utf-8",
            )
            with self.assertRaises(RuntimePipelineError):
                read_package_manifest(root)

    def test_runtime_inventory_requires_exact_workers_and_topic(self) -> None:
        expected = [
            ("herald", worker) for worker, _ in HERALD_WORKERS
        ] + [
            ("augur", worker) for worker, _ in AUGUR_WORKERS
        ]
        resources = [
            {
                "type": "Microsoft.Web/sites",
                "name": product + "-" + worker,
                "tags": {
                    "product": product,
                    "worker": worker,
                },
            }
            for product, worker in expected
        ]
        resources.append(
            {
                "type": "Microsoft.EventGrid/systemTopics",
                "name": "runtime-topic",
                "tags": {
                    "product": "monitoring-autopilot",
                    "purpose": "runtime",
                },
            }
        )
        applications, topic = resolve_runtime_inventory(resources)
        self.assertEqual(
            applications,
            [product + "-" + worker for product, worker in expected],
        )
        self.assertEqual(topic, "runtime-topic")
        with self.assertRaises(RuntimePipelineError):
            resolve_runtime_inventory(resources[:-1])
        resources.append(dict(resources[0]))
        with self.assertRaises(RuntimePipelineError):
            resolve_runtime_inventory(resources)

    def test_live_verification_queries_flex_function_state(self) -> None:
        def azure_value(command: list[str], *, label: str) -> str:
            if command[:2] == ["functionapp", "show"]:
                self.assertEqual(label, "verify Function App state")
                self.assertIn("--query", command)
                query = command[command.index("--query") + 1]
                self.assertEqual(query, "properties.state")
                return "Running"
            self.assertEqual(
                command[:4],
                ["eventgrid", "system-topic", "event-subscription", "show"],
            )
            self.assertEqual(label, "verify Event Grid subscription")
            return "Succeeded"

        with (
            patch(
                "tools.ci.runtime_pipeline.azure_value",
                side_effect=azure_value,
            ),
            patch(
                "tools.ci.runtime_pipeline.azure_json",
                return_value=[{"name": "worker"}],
            ),
        ):
            group = "runtime"
            verify_live_runtime(
                resource_group=group,
                applications=["herald-FeedController"],
                system_topic="runtime-topic",
            )


if __name__ == "__main__":
    unittest.main()
