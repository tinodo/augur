#!/usr/bin/env python3
"""Verify the portable Herald feed contract bundle."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
EXPECTED_FILES = (
    "contracts/feed/resource-changed-v2.schema.json",
    "contracts/feed/resource-deleted-v2.schema.json",
    "contracts/feed/subscription-connected-v2.schema.json",
    "contracts/feed/verify_bundle.py",
    "registry/schema/replay-command.schema.json",
    "registry/schema/subscriber-registry.schema.json",
    "docs/contracts/README.md",
)


class VerificationError(ValueError):
    pass


def canonical_json_bytes(value: Any) -> bytes:
    try:
        return json.dumps(
            value,
            ensure_ascii=True,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    except (TypeError, ValueError) as error:
        raise VerificationError(
            f"Value cannot be encoded as canonical JSON: {error}"
        ) from error


def load_json(path: Path) -> Any:
    def reject_duplicates(
        pairs: list[tuple[str, Any]]
    ) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise VerificationError(
                    f"{path}: duplicate JSON key {key!r}"
                )
            result[key] = value
        return result

    try:
        return json.loads(
            path.read_text(encoding="utf-8"),
            object_pairs_hook=reject_duplicates,
            parse_constant=lambda value: (_ for _ in ()).throw(
                VerificationError(
                    f"{path}: invalid JSON constant {value}"
                )
            ),
        )
    except (
        OSError,
        UnicodeDecodeError,
        json.JSONDecodeError,
        RecursionError,
        ValueError,
    ) as error:
        raise VerificationError(
            f"Cannot parse bundle manifest {path}: {error}"
        ) from error


def verify(root: Path, manifest_path: Path) -> None:
    manifest = load_json(manifest_path)
    if not isinstance(manifest, dict) or set(manifest) != {
        "schemaVersion",
        "bundle",
        "majorVersion",
        "files",
        "bundleSha256",
    }:
        raise VerificationError("Manifest fields are invalid")
    if (
        type(manifest["schemaVersion"]) is not int
        or manifest["schemaVersion"] != 1
        or manifest["bundle"] != "herald-feed-contract"
        or type(manifest["majorVersion"]) is not int
        or manifest["majorVersion"] != 2
    ):
        raise VerificationError("Manifest identity is invalid")
    entries = manifest["files"]
    if not isinstance(entries, list):
        raise VerificationError("Manifest files must be an array")
    if len(entries) != len(EXPECTED_FILES):
        raise VerificationError(
            "Manifest file list has an unexpected length"
        )
    normalized: list[dict[str, str]] = []
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict) or set(entry) != {
            "path",
            "sha256",
        }:
            raise VerificationError(
                f"Manifest file {index} is invalid"
            )
        relative = entry["path"]
        digest = entry["sha256"]
        if (
            not isinstance(relative, str)
            or relative not in EXPECTED_FILES
            or "\\" in relative
            or relative.startswith("/")
            or ".." in Path(relative).parts
        ):
            raise VerificationError(
                f"Manifest file path {relative!r} is invalid"
            )
        if (
            not isinstance(digest, str)
            or len(digest) != 64
            or any(
                character not in "0123456789abcdef"
                for character in digest
            )
        ):
            raise VerificationError(
                f"Manifest digest for {relative} is invalid"
            )
        path = root / Path(*relative.split("/"))
        try:
            raw = path.read_bytes()
            normalized_bytes = raw.replace(b"\r\n", b"\n").replace(
                b"\r", b"\n"
            )
            actual = hashlib.sha256(normalized_bytes).hexdigest()
        except OSError as error:
            raise VerificationError(
                f"Cannot read bundled file {relative}: {error}"
            ) from error
        if actual != digest:
            raise VerificationError(
                f"Bundled file digest differs: {relative}"
            )
        normalized.append(entry)
    if [
        entry["path"] for entry in normalized
    ] != sorted(EXPECTED_FILES):
        raise VerificationError(
            "Manifest file list is incomplete or duplicated"
        )
    payload = {
        "bundle": manifest["bundle"],
        "files": normalized,
        "majorVersion": manifest["majorVersion"],
        "schemaVersion": manifest["schemaVersion"],
    }
    expected = hashlib.sha256(
        canonical_json_bytes(payload)
    ).hexdigest()
    if manifest["bundleSha256"] != expected:
        raise VerificationError(
            "Aggregate manifest digest differs"
        )


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Verify the portable Herald contract bundle."
    )
    parser.add_argument(
        "--manifest",
        default=str(
            Path(__file__).with_name("bundle-manifest.json")
        ),
    )
    args = parser.parse_args()
    try:
        verify(ROOT, Path(args.manifest))
    except VerificationError as error:
        print(f"contract bundle error: {error}", file=sys.stderr)
        return 1
    print("Contract bundle: pass")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
