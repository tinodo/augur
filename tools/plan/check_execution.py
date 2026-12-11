#!/usr/bin/env python3
"""Verify pinned sources, checkouts, evidence records and execution tickets offline."""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any, Iterable


ROOT = Path(__file__).resolve().parents[2]
EXECUTION = ROOT / "config" / "execution"
SCHEMA_NAMES = {
    "package_test": "package-evidence.schema.json",
    "approval": "approval.schema.json",
    "artifact_manifest": "artifact-manifest.schema.json",
}
SHA256 = re.compile(r"^[0-9a-f]{64}$")
COMMIT = re.compile(r"^[0-9a-f]{40}$")
NODE_ID = re.compile(r"^(?:WP-[0-9]{3}|G[0-9])$")
COMMAND_TIMEOUT_SECONDS = 30
REQUIRED_EVIDENCE_CLASS = {
    "offline": {"offline", "read_only", "live"},
    "read_only": {"read_only", "live"},
    "repository": {"live"},
    "live": {"live"},
}
ACTION_FOR_MODE = {
    "repository": "github_admin",
    "read_only": "read_only_azure",
    "live": "mutate_azure",
}
BINARY_SIGNATURES = (
    b"\x7fELF",
    b"MZ",
    b"PK\x03\x04",
    b"\x89PNG",
    b"%PDF-",
    b"GIF87a",
    b"GIF89a",
)


class CheckError(RuntimeError):
    pass


def read_bytes(path: Path) -> bytes:
    try:
        return path.read_bytes()
    except FileNotFoundError as error:
        raise CheckError(f"Missing file: {path}") from error
    except OSError as error:
        raise CheckError(f"Cannot read {path}: {error}") from error


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(read_bytes(path))


def load_json_bytes(raw: bytes, path: Path) -> Any:
    def no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise CheckError(f"{path}: duplicate JSON key {key!r}")
            result[key] = value
        return result

    def no_nonfinite(value: str) -> Any:
        raise CheckError(f"{path}: invalid JSON constant {value}")

    try:
        return json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=no_duplicate_keys,
            parse_constant=no_nonfinite,
        )
    except UnicodeDecodeError as error:
        raise CheckError(f"{path}: not UTF-8") from error
    except json.JSONDecodeError as error:
        raise CheckError(f"{path}: invalid JSON: {error}") from error


def load_json(path: Path) -> Any:
    return load_json_bytes(read_bytes(path), path)


def canonical_bytes(value: Any) -> bytes:
    try:
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as error:
        raise CheckError("Value cannot be encoded as canonical JSON") from error


def parse_time(value: str) -> datetime:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise CheckError(f"Invalid date-time: {value}") from error
    if parsed.tzinfo is None:
        raise CheckError(f"Date-time lacks a timezone: {value}")
    return parsed


def safe_relative_path(value: str, label: str) -> Path:
    if not isinstance(value, str) or not value:
        raise CheckError(f"{label}: path is empty")
    if "\\" in value:
        raise CheckError(f"{label}: use forward slashes in configuration")
    windows = PureWindowsPath(value)
    posix = PurePosixPath(value)
    if windows.drive or windows.root or posix.is_absolute() or ".." in posix.parts:
        raise CheckError(f"{label}: path must be relative and contained")
    if not posix.parts or posix.parts[0] in {"", ".", ".."}:
        raise CheckError(f"{label}: path is not usable")
    return Path(*posix.parts)


def contained_path(base: Path, relative: Path, label: str) -> Path:
    root = base.resolve()
    path = (root / relative).resolve()
    try:
        path.relative_to(root)
    except ValueError as error:
        raise CheckError(f"{label}: path escapes its root") from error
    return path


def is_link(path: Path) -> bool:
    if path.is_symlink():
        return True
    native_detector = getattr(path, "is_junction", None)
    if native_detector is not None and native_detector():
        return True
    if os.name != "nt":
        return False
    try:
        attributes = os.lstat(path).st_file_attributes
    except (FileNotFoundError, NotADirectoryError):
        return False
    return bool(
        attributes
        & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    )


def reject_link_ancestors(path: Path, label: str) -> None:
    absolute = path.absolute()
    current = Path(absolute.anchor)
    for part in absolute.parts[1:]:
        current /= part
        if is_link(current):
            raise CheckError(f"{label}: path ancestors cannot be links or junctions")


def checkouts_from_workspace(
    workspace_root: Path, config: "Config"
) -> list[Path]:
    return [
        (workspace_root / row["local_name"]).resolve()
        for row in config.checkouts["checkouts"]
    ]


def public_checkout_roots(
    workspace_root: Path, config: "Config"
) -> list[Path]:
    roots = checkouts_from_workspace(workspace_root, config)
    verifier = ROOT.resolve()
    if verifier not in roots:
        roots.append(verifier)
    return roots


def require_private_path(
    config: "Config",
    path: Path,
    workspace_root: Path,
    label: str,
) -> Path:
    reject_link_ancestors(path, label)
    resolved = path.resolve()
    for checkout in public_checkout_roots(workspace_root, config):
        try:
            resolved.relative_to(checkout)
        except ValueError:
            pass
        else:
            raise CheckError(f"{label}: must be outside the public checkouts")
        try:
            checkout.relative_to(resolved)
        except ValueError:
            continue
        raise CheckError(f"{label}: cannot enclose a public checkout")
    return resolved


def require_outside_checkouts(
    config: "Config", path: Path, workspace_root: Path, label: str
) -> Path:
    reject_link_ancestors(path, label)
    resolved = path.resolve()
    for checkout in public_checkout_roots(workspace_root, config):
        try:
            resolved.relative_to(checkout)
        except ValueError:
            continue
        raise CheckError(f"{label}: must be outside the public checkouts")
    return resolved


def json_type_matches(value: Any, expected: str) -> bool:
    if expected == "object":
        return isinstance(value, dict)
    if expected == "array":
        return isinstance(value, list)
    if expected == "string":
        return isinstance(value, str)
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected == "boolean":
        return isinstance(value, bool)
    if expected == "null":
        return value is None
    raise CheckError(f"Unsupported schema type: {expected}")


def schema_error(path: str, message: str) -> CheckError:
    return CheckError(f"{path}: {message}")


def json_equal(left: Any, right: Any) -> bool:
    if isinstance(left, bool) or isinstance(right, bool):
        return isinstance(left, bool) and isinstance(right, bool) and left == right
    if isinstance(left, (int, float)) and isinstance(right, (int, float)):
        if isinstance(left, int) != isinstance(right, int):
            return False
    return left == right


def validate_json(value: Any, schema: dict[str, Any], path: str = "$") -> None:
    if "const" in schema and not json_equal(value, schema["const"]):
        raise schema_error(path, f"expected constant {schema['const']!r}")
    if "enum" in schema and not any(
        json_equal(value, item) for item in schema["enum"]
    ):
        raise schema_error(path, f"not one of {schema['enum']!r}")

    schema_type = schema.get("type")
    if isinstance(schema_type, list):
        if not any(json_type_matches(value, item) for item in schema_type):
            raise schema_error(path, f"expected one of {schema_type!r}")
    elif isinstance(schema_type, str) and not json_type_matches(value, schema_type):
        raise schema_error(path, f"expected {schema_type}")

    if isinstance(value, str):
        if len(value) < schema.get("minLength", 0):
            raise schema_error(path, "string is too short")
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            raise schema_error(path, "string is too long")
        if "pattern" in schema:
            pattern = schema["pattern"]
            if pattern.startswith("^") and pattern.endswith("$"):
                matches = re.fullmatch(pattern, value) is not None
            else:
                matches = re.search(pattern, value) is not None
            if not matches:
                raise schema_error(path, f"does not match {pattern!r}")
        if schema.get("format") == "date-time":
            parse_time(value)

    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if "minimum" in schema and value < schema["minimum"]:
            raise schema_error(path, f"is less than {schema['minimum']}")
        if "maximum" in schema and value > schema["maximum"]:
            raise schema_error(path, f"is greater than {schema['maximum']}")

    if isinstance(value, dict):
        required = schema.get("required", [])
        missing = [key for key in required if key not in value]
        if missing:
            raise schema_error(path, f"missing required keys: {missing!r}")
        properties = schema.get("properties", {})
        if schema.get("additionalProperties") is False:
            extras = sorted(set(value) - set(properties))
            if extras:
                raise schema_error(path, f"unexpected keys: {extras!r}")
        for key, child in properties.items():
            if key in value:
                validate_json(value[key], child, f"{path}.{key}")

    if isinstance(value, list):
        if len(value) < schema.get("minItems", 0):
            raise schema_error(path, "array is too short")
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            raise schema_error(path, "array is too long")
        if schema.get("uniqueItems"):
            seen: set[bytes] = set()
            for index, item in enumerate(value):
                marker = canonical_bytes(item)
                if marker in seen:
                    raise schema_error(path, f"duplicate item at index {index}")
                seen.add(marker)
        item_schema = schema.get("items")
        if isinstance(item_schema, dict):
            for index, item in enumerate(value):
                validate_json(item, item_schema, f"{path}[{index}]")


def git_environment() -> dict[str, str]:
    environment = os.environ.copy()
    for name in (
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_COMMON_DIR",
    ):
        environment.pop(name, None)
    for name in list(environment):
        if name.startswith("GIT_"):
            environment.pop(name)
    environment.update(
        {
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_NO_REPLACE_OBJECTS": "1",
            "GIT_OPTIONAL_LOCKS": "0",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_NO_LAZY_FETCH": "1",
        }
    )
    return environment


def find_git() -> str:
    candidates = []
    if os.name == "nt":
        windows_drive = Path("C:" + chr(92))
        candidates.extend(
            (
                windows_drive
                / "Program Files"
                / "Git"
                / "cmd"
                / "git.exe",
                windows_drive
                / "Program Files"
                / "Git"
                / "bin"
                / "git.exe",
            )
        )
    else:
        candidates.extend((Path("/usr/bin/git"), Path("/bin/git")))
    for candidate in candidates:
        if candidate.is_file() and not is_link(candidate):
            reject_link_ancestors(candidate, "trusted Git executable")
            return str(candidate.resolve())
    raise CheckError("A trusted system Git executable is required")


def run_git_bytes(
    checkout: Path,
    *arguments: str,
    check: bool = True,
    input_bytes: bytes | None = None,
    env_extra: dict[str, str] | None = None,
) -> bytes:
    configuration = [
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.untrackedCache=false",
        "-c",
        "diff.ignoreSubmodules=none",
    ]
    if os.name == "nt":
        configuration.extend(["-c", "core.autocrlf=true"])
    try:
        environment = git_environment()
        if env_extra:
            environment.update(env_extra)
        result = subprocess.run(
            [
                find_git(),
                *configuration,
                "--literal-pathspecs",
                *arguments,
            ],
            cwd=checkout,
            capture_output=True,
            input=input_bytes,
            env=environment,
            check=False,
            timeout=COMMAND_TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired as error:
        raise CheckError(
            f"{checkout.name}: git {' '.join(arguments)} timed out"
        ) from error
    if result.returncode and check:
        detail = (
            result.stderr.decode("utf-8", errors="replace").strip()
            or result.stdout.decode("utf-8", errors="replace").strip()
            or "git failed"
        )
        raise CheckError(f"{checkout.name}: git {' '.join(arguments)}: {detail}")
    return result.stdout


def run_git(
    checkout: Path,
    *arguments: str,
    check: bool = True,
    env_extra: dict[str, str] | None = None,
) -> str:
    return run_git_bytes(
        checkout, *arguments, check=check, env_extra=env_extra
    ).decode(
        "utf-8", errors="strict"
    ).strip()


def run_git_ordinary_bytes(
    checkout: Path,
    *arguments: str,
    check: bool = True,
    input_bytes: bytes | None = None,
    env_extra: dict[str, str] | None = None,
) -> bytes:
    if "GIT_CONFIG" in os.environ:
        raise CheckError("GIT_CONFIG is not an ordinary Git policy source")
    environment = os.environ.copy()
    for name in (
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_COMMON_DIR",
    ):
        environment.pop(name, None)
    environment["GIT_TERMINAL_PROMPT"] = "0"
    environment["GIT_NO_LAZY_FETCH"] = "1"
    environment["GIT_NO_REPLACE_OBJECTS"] = "1"
    environment["GIT_OPTIONAL_LOCKS"] = "0"
    if env_extra:
        environment.update(env_extra)
    try:
        result = subprocess.run(
            [
                find_git(),
                "-c",
                "core.fsmonitor=false",
                "-c",
                "core.untrackedCache=false",
                "--literal-pathspecs",
                *arguments,
            ],
            cwd=checkout,
            capture_output=True,
            input=input_bytes,
            env=environment,
            check=False,
            timeout=COMMAND_TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired as error:
        raise CheckError(
            f"{checkout.name}: ordinary Git lookup timed out"
        ) from error
    if result.returncode and (check or result.returncode != 1):
        raise CheckError(
            f"{checkout.name}: ordinary Git URL lookup failed"
        )
    return result.stdout


def run_git_ordinary(checkout: Path, *arguments: str) -> str:
    return run_git_ordinary_bytes(checkout, *arguments).decode(
        "utf-8", errors="strict"
    ).strip()


def nul_delimited_lines(raw: bytes) -> list[bytes]:
    lines = raw.split(b"\0")
    if lines and lines[-1] == b"":
        lines.pop()
    return lines


def newline_delimited_lines(raw: bytes) -> list[bytes]:
    lines = raw.split(b"\n")
    if lines and lines[-1] == b"":
        lines.pop()
    return lines


def verify_full_git_graph(checkout: Path, label: str) -> None:
    if run_git(checkout, "rev-parse", "--is-shallow-repository") != "false":
        raise CheckError(f"{label}: shallow repositories are not trusted")
    grafts_text = run_git(
        checkout, "rev-parse", "--git-path", "info/grafts"
    )
    grafts = Path(grafts_text)
    if not grafts.is_absolute():
        grafts = checkout / grafts
    reject_link_ancestors(grafts, f"{label} graft file")
    if grafts.exists() and grafts.read_bytes().strip():
        raise CheckError(f"{label}: grafted histories are not trusted")


def raw_commit_parents(checkout: Path, commit: str) -> list[str]:
    raw = run_git_bytes(checkout, "cat-file", "commit", commit)
    headers, separator, _ = raw.partition(b"\n\n")
    if not separator or b"\r" in headers:
        raise CheckError(f"commit {commit}: malformed commit headers")
    lines = headers.split(b"\n")
    if not lines or not lines[0].startswith(b"tree "):
        raise CheckError(f"commit {commit}: malformed tree header")
    if not COMMIT.fullmatch(lines[0][5:].decode("ascii", errors="ignore")):
        raise CheckError(f"commit {commit}: malformed tree object")
    parents = []
    index = 1
    while index < len(lines) and lines[index].startswith(b"parent "):
        line = lines[index]
        if not line.startswith(b"parent "):
            break
        parent = line[7:].decode("ascii")
        if not COMMIT.fullmatch(parent):
            raise CheckError(f"commit {commit}: malformed parent object")
        parents.append(parent)
        index += 1
    for line in lines[index:]:
        if line.startswith(b"parent "):
            raise CheckError(
                f"commit {commit}: parent header is outside the "
                "structural parent block"
            )
    return parents


def raw_commit_is_ancestor(
    checkout: Path, ancestor: str, descendant: str
) -> bool:
    if not COMMIT.fullmatch(ancestor) or not COMMIT.fullmatch(descendant):
        raise CheckError("raw ancestry check received an invalid commit")
    pending = [descendant]
    visited: set[str] = set()
    while pending:
        current = pending.pop()
        if current == ancestor:
            return True
        if current in visited:
            continue
        visited.add(current)
        pending.extend(raw_commit_parents(checkout, current))
    return False


def decode_index_path(checkout: Path, raw_path: bytes) -> tuple[str, Path]:
    try:
        path = raw_path.decode("utf-8", errors="strict")
    except UnicodeDecodeError as error:
        raise CheckError(
            f"{checkout.name}: tracked path is not valid UTF-8"
        ) from error
    relative = safe_relative_path(
        path, f"{checkout.name} tracked index path"
    )
    if relative.as_posix() != path:
        raise CheckError(
            f"{checkout.name}: tracked index path is not canonical"
        )
    return path, relative


def is_git_attributes_path(path: str) -> bool:
    name = PurePosixPath(path).name
    if os.name == "nt":
        name = name.casefold()
    return name == ".gitattributes"


def validate_index_path_namespace(
    checkout: Path,
    index_entries: dict[bytes, tuple[str, str]],
) -> None:
    if os.name != "nt":
        return
    invalid_characters = frozenset('<>:"|?*')
    reserved = {
        "con",
        "prn",
        "aux",
        "nul",
        *(f"com{number}" for number in range(1, 10)),
        *(f"lpt{number}" for number in range(1, 10)),
    }
    namespace: dict[tuple[str, ...], tuple[str, str]] = {}
    for raw_path, (mode, _) in index_entries.items():
        path, _ = decode_index_path(checkout, raw_path)
        components = PurePosixPath(path).parts
        normalized: list[str] = []
        for offset, component in enumerate(components):
            if (
                component != component.rstrip(" .")
                or any(
                    ord(character) < 32
                    or character in invalid_characters
                    for character in component
                )
            ):
                raise CheckError(
                    f"{checkout.name}: tracked path is not representable "
                    f"on Windows: {path}"
                )
            if component.split(".", 1)[0].casefold() in reserved:
                raise CheckError(
                    f"{checkout.name}: tracked path uses a reserved "
                    f"Windows component: {path}"
                )
            normalized.append(component.casefold())
            key = tuple(normalized)
            spelling = "/".join(components[: offset + 1])
            kind = (
                "directory"
                if offset + 1 < len(components) or mode == "160000"
                else "entry"
            )
            current = spelling, kind
            previous = namespace.get(key)
            if previous is not None and previous != current:
                raise CheckError(
                    f"{checkout.name}: tracked paths collide on the "
                    f"Windows filesystem: {previous[0]!r} and "
                    f"{spelling!r}"
                )
            namespace[key] = current


def index_uses_split_link(index: bytes) -> bool:
    hash_size = 20
    if len(index) < 12 + hash_size or index[:4] != b"DIRC":
        raise CheckError("Git index header is malformed")
    version = int.from_bytes(index[4:8], "big")
    entry_count = int.from_bytes(index[8:12], "big")
    if version not in {2, 3, 4}:
        raise CheckError(f"Git index version {version} is not supported")
    limit = len(index) - hash_size
    position = 12
    for _ in range(entry_count):
        entry_start = position
        if position + 62 > limit:
            raise CheckError("Git index entry is truncated")
        flags = int.from_bytes(index[position + 60 : position + 62], "big")
        position += 62
        if version >= 3 and flags & 0x4000:
            position += 2
        if version == 4:
            while position < limit:
                value = index[position]
                position += 1
                if value & 0x80 == 0:
                    break
            else:
                raise CheckError("Git index path prefix is truncated")
        path_end = index.find(b"\0", position, limit)
        if path_end < 0:
            raise CheckError("Git index path is truncated")
        position = path_end + 1
        if version < 4:
            position = entry_start + (
                (position - entry_start + 7) // 8 * 8
            )
        if position > limit:
            raise CheckError("Git index entry padding is malformed")
    split = False
    while position < limit:
        if position + 8 > limit:
            raise CheckError("Git index extension header is truncated")
        signature = index[position : position + 4]
        extension_size = int.from_bytes(
            index[position + 4 : position + 8], "big"
        )
        position += 8
        if position + extension_size > limit:
            raise CheckError("Git index extension is truncated")
        if signature == b"link":
            split = True
        position += extension_size
    return split


def pinned_tree_entries(
    checkout: Path, commit: str
) -> dict[bytes, tuple[str, str]]:
    entries: dict[bytes, tuple[str, str]] = {}
    raw = run_git_bytes(
        checkout,
        "ls-tree",
        "-r",
        "-z",
        "--full-tree",
        commit,
    )
    for record in filter(None, raw.split(b"\0")):
        try:
            header, path = record.split(b"\t", 1)
            mode, object_type, object_id = (
                header.decode("ascii").split()
            )
        except (ValueError, UnicodeDecodeError) as error:
            raise CheckError(
                f"{checkout.name}: malformed pinned tree record"
            ) from error
        decode_index_path(checkout, path)
        expected_type = {
            "100644": "blob",
            "100755": "blob",
            "120000": "blob",
            "160000": "commit",
        }.get(mode)
        if (
            expected_type != object_type
            or not COMMIT.fullmatch(object_id)
            or path in entries
        ):
            raise CheckError(
                f"{checkout.name}: invalid pinned tree record"
            )
        entries[path] = mode, object_id
    return entries


def ordinary_winning_config(
    checkout: Path, key: str, *, encoding: str = "ascii"
) -> tuple[bool, str | None]:
    raw = run_git_ordinary_bytes(
        checkout,
        "config",
        "--null",
        "--get-regexp",
        f"^{re.escape(key)}$",
        check=False,
    )
    records = [
        record for record in raw.split(b"\0") if record
    ]
    if not records:
        return False, None
    winning = records[-1]
    raw_key, separator, raw_value = winning.partition(b"\n")
    if raw_key.lower() != key.encode("ascii").lower():
        raise CheckError(
            f"{checkout.name}: ordinary {key} key is malformed"
        )
    if not separator:
        return True, None
    try:
        return True, raw_value.decode(encoding, errors="strict")
    except UnicodeDecodeError as error:
        raise CheckError(
            f"{checkout.name}: ordinary {key} is not {encoding.upper()}"
        ) from error


def ordinary_git_boolean(
    checkout: Path, key: str, configured: str | None
) -> str:
    if configured is None:
        return "true"
    with tempfile.TemporaryDirectory(
        prefix="augur-git-bool-"
    ) as parser_root:
        try:
            normalized = run_git_bytes(
                Path(parser_root),
                "-c",
                f"{key}={configured}",
                "config",
                "--bool",
                "--get",
                key,
            ).strip()
        except CheckError as error:
            raise CheckError(
                f"{checkout.name}: ordinary {key} is unsupported"
            ) from error
    if normalized not in {b"true", b"false"}:
        raise CheckError(
            f"{checkout.name}: ordinary {key} is unsupported"
        )
    return normalized.decode("ascii")


def ordinary_materialization_config(checkout: Path) -> list[str]:
    autocrlf_present, configured = ordinary_winning_config(
        checkout, "core.autocrlf"
    )
    if not autocrlf_present:
        value = "false"
    elif configured is not None and configured.casefold() == "input":
        value = "input"
    else:
        value = ordinary_git_boolean(
            checkout, "core.autocrlf", configured
        )
    configuration = ["-c", f"core.autocrlf={value}"]
    ignorecase_present, configured = ordinary_winning_config(
        checkout, "core.ignorecase"
    )
    ignorecase_value = (
        ordinary_git_boolean(
            checkout, "core.ignorecase", configured
        )
        if ignorecase_present
        else "false"
    )
    configuration.extend(
        ["-c", f"core.ignorecase={ignorecase_value}"]
    )
    core_eol = run_git_ordinary_bytes(
        checkout, "config", "--get", "core.eol", check=False
    ).strip()
    if core_eol:
        try:
            eol = core_eol.decode("ascii")
        except UnicodeDecodeError as error:
            raise CheckError(
                f"{checkout.name}: ordinary core.eol is not ASCII"
            ) from error
        eol = eol.casefold()
        if eol not in {"lf", "crlf", "native"}:
            raise CheckError(
                f"{checkout.name}: ordinary core.eol is unsupported"
            )
        configuration.extend(["-c", f"core.eol={eol}"])
    return configuration


def checkout_changes(
    checkout: Path, expected_commit: str | None = None
) -> list[bytes]:
    with tempfile.TemporaryDirectory(
        prefix="augur-checkout-"
    ) as materialization:
        return _checkout_changes_materialized(
            checkout, expected_commit, Path(materialization)
        )


def _checkout_changes_materialized(
    checkout: Path,
    expected_commit: str | None,
    materialization_root: Path,
) -> list[bytes]:
    if expected_commit is None:
        expected_commit = run_git(checkout, "rev-parse", "HEAD")
    if not COMMIT.fullmatch(expected_commit):
        raise CheckError(f"{checkout.name}: invalid pinned HEAD")
    index_path_text = run_git(checkout, "rev-parse", "--git-path", "index")
    index_path = Path(index_path_text)
    if not index_path.is_absolute():
        index_path = checkout / index_path
    reject_link_ancestors(index_path, f"{checkout.name} index")
    if not index_path.is_file() or is_link(index_path):
        raise CheckError(f"{checkout.name}: index is missing or is a link")
    index_before = read_bytes(index_path)
    if index_uses_split_link(index_before):
        raise CheckError(
            f"{checkout.name}: split indexes are not a self-contained snapshot"
        )
    materialized = materialization_root / "files"
    materialized.mkdir()
    pinned_index = materialization_root / "pinned-index"
    pinned_index.write_bytes(index_before)
    index_environment = {"GIT_INDEX_FILE": str(pinned_index)}
    filter_config = run_git_bytes(
        checkout,
        "config",
        "--includes",
        "--get-regexp",
        r"^(filter\..*|core\.attributesfile)$",
        check=False,
    )
    ordinary_filter_config = run_git_ordinary_bytes(
        checkout,
        "config",
        "--includes",
        "--get-regexp",
        r"^(filter\..*|core\.attributesfile)$",
        check=False,
    )
    if filter_config.strip() or ordinary_filter_config.strip():
        raise CheckError(
            f"{checkout.name}: effective Git filters or attribute overrides "
            "are not allowed"
        )
    info_attributes_text = run_git(
        checkout, "rev-parse", "--git-path", "info/attributes"
    )
    info_attributes = Path(info_attributes_text)
    if not info_attributes.is_absolute():
        info_attributes = checkout / info_attributes
    reject_link_ancestors(info_attributes, f"{checkout.name} attributes file")
    if info_attributes.exists() and info_attributes.read_bytes().strip():
        raise CheckError(
            f"{checkout.name}: local Git info attributes are not allowed"
        )
    indexed = run_git_bytes(
        checkout,
        "ls-files",
        "-v",
        "-z",
        env_extra=index_environment,
    )
    for record in filter(None, indexed.split(b"\0")):
        if len(record) < 3 or record[1:2] != b" " or record[0:1] != b"H":
            raise CheckError(
                f"{checkout.name}: tracked index entry hides worktree changes"
            )
    index_entries: dict[bytes, tuple[str, str]] = {}
    staged = run_git_bytes(
        checkout,
        "ls-files",
        "--stage",
        "-z",
        env_extra=index_environment,
    )
    for record in filter(None, staged.split(b"\0")):
        try:
            header, path = record.split(b"\t", 1)
            mode, object_id, stage = header.decode("ascii").split()
        except (ValueError, UnicodeDecodeError) as error:
            raise CheckError(
                f"{checkout.name}: malformed index record"
            ) from error
        if stage != "0":
            raise CheckError(
                f"{checkout.name}: unmerged index entry is not trusted"
            )
        decode_index_path(checkout, path)
        if (
            mode not in {"100644", "100755", "120000", "160000"}
            or not COMMIT.fullmatch(object_id)
            or path in index_entries
        ):
            raise CheckError(
                f"{checkout.name}: invalid stage-zero index record"
            )
        index_entries[path] = mode, object_id
    validate_index_path_namespace(checkout, index_entries)
    materialization_config = ordinary_materialization_config(checkout)
    worktree_config = list(materialization_config)
    excludes_present, excludes_file = ordinary_winning_config(
        checkout, "core.excludesFile", encoding="utf-8"
    )
    if excludes_present:
        if excludes_file is None:
            raise CheckError(
                f"{checkout.name}: ordinary core.excludesFile "
                "must have a path value"
            )
        worktree_config.extend(
            ["-c", f"core.excludesFile={excludes_file}"]
        )
    ignored_attribute_paths: set[bytes] = set()
    ignored = run_git_bytes(
        checkout,
        *worktree_config,
        "ls-files",
        "--others",
        "--ignored",
        "--exclude-standard",
        "-z",
        env_extra=index_environment,
    )
    for raw_path in filter(None, ignored.split(b"\0")):
        if raw_path.endswith(b"/"):
            continue
        basename = raw_path.rsplit(b"/", 1)[-1]
        if os.name == "nt":
            basename = basename.lower()
        if (
            raw_path not in index_entries
            and basename == b".gitattributes"
        ):
            ignored_attribute_paths.add(raw_path)
    head_entries = pinned_tree_entries(checkout, expected_commit)
    index_differences = sorted(
        path
        for path in index_entries.keys() | head_entries.keys()
        if index_entries.get(path) != head_entries.get(path)
    )
    regular_paths = [
        path
        for path, (mode, _) in index_entries.items()
        if mode in {"100644", "100755"}
    ]
    if regular_paths:
        snapshot = materialization_root / "git-snapshot"
        template = materialization_root / "empty-template"
        template.mkdir()
        run_git_bytes(
            checkout,
            "init",
            "--quiet",
            f"--template={template}",
            str(snapshot),
        )
        object_path_text = run_git(
            checkout, "rev-parse", "--git-path", "objects"
        )
        object_path = Path(object_path_text)
        if not object_path.is_absolute():
            object_path = checkout / object_path
        reject_link_ancestors(object_path, f"{checkout.name} object directory")
        if not object_path.is_dir() or is_link(object_path):
            raise CheckError(
                f"{checkout.name}: Git object directory is missing or is a link"
            )
        for raw_path, (mode, object_id) in index_entries.items():
            if mode not in {"100644", "100755"}:
                continue
            path, relative = decode_index_path(checkout, raw_path)
            if not is_git_attributes_path(path):
                continue
            target = contained_path(
                snapshot,
                relative,
                f"{checkout.name} attributes snapshot path",
            )
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(
                run_git_bytes(checkout, "cat-file", "blob", object_id)
            )
        materialization_environment = {
            "GIT_INDEX_FILE": str(pinned_index),
            "GIT_OBJECT_DIRECTORY": str(object_path),
        }
        attribute_output = run_git_bytes(
            snapshot,
            *materialization_config,
            "check-attr",
            "-z",
            "--stdin",
            "filter",
            "ident",
            "working-tree-encoding",
            input_bytes=b"\0".join(regular_paths) + b"\0",
            env_extra=materialization_environment,
        )
        attribute_fields = list(
            filter(None, attribute_output.split(b"\0"))
        )
        if len(attribute_fields) % 3:
            raise CheckError(
                f"{checkout.name}: malformed Git attribute output"
            )
        for index in range(0, len(attribute_fields), 3):
            path, attribute, value = (
                attribute_fields[index : index + 3]
            )
            if value not in {b"unspecified", b"unset"}:
                raise CheckError(
                    f"{checkout.name}: tracked path uses forbidden "
                    f"Git attribute {attribute.decode('ascii')}: "
                    f"{path.decode('utf-8', errors='replace')}"
                )
    if regular_paths:
        run_git_bytes(
            snapshot,
            *materialization_config,
            "checkout-index",
            "--force",
            "--stdin",
            "-z",
            f"--prefix={materialized}{os.sep}",
            input_bytes=b"\0".join(regular_paths) + b"\0",
            env_extra=materialization_environment,
        )
    changes: list[bytes] = [
        *index_differences,
        *ignored_attribute_paths,
    ]
    for raw_path, entry in index_entries.items():
        path, relative = decode_index_path(checkout, raw_path)
        mode, expected = entry
        target = checkout / relative
        if mode in {"100644", "100755"}:
            if target.is_symlink() or not target.is_file():
                changes.append(raw_path)
                continue
            reject_link_ancestors(target.parent, f"{checkout.name} tracked path")
            expected_path = materialized / path
            executable = bool(target.stat().st_mode & stat.S_IXUSR)
            expected_executable = mode == "100755"
            if os.name != "nt" and executable != expected_executable:
                changes.append(raw_path)
            elif (
                not expected_path.is_file()
                or target.read_bytes() != expected_path.read_bytes()
            ):
                changes.append(raw_path)
        elif mode == "120000":
            reject_link_ancestors(target.parent, f"{checkout.name} symlink path")
            if not target.is_symlink():
                changes.append(raw_path)
                continue
            try:
                raw_target = os.readlink(target).encode("utf-8")
            except (FileNotFoundError, OSError):
                changes.append(raw_path)
                continue
            # Git stores the symlink target bytes as a blob.
            if sha256_bytes(raw_target) != sha256_bytes(
                run_git_bytes(checkout, "cat-file", "blob", expected)
            ):
                changes.append(raw_path)
        elif mode == "160000":
            reject_link_ancestors(target, f"{checkout.name} submodule path")
            if not target.is_dir() or target.is_symlink():
                changes.append(raw_path)
                continue
            git_marker = target / ".git"
            if not git_marker.exists() or is_link(git_marker):
                changes.append(raw_path)
                continue
            submodule_root = Path(
                run_git(target, "rev-parse", "--show-toplevel", check=False)
            ).resolve()
            if submodule_root != target.resolve():
                changes.append(raw_path)
                continue
            submodule_head = run_git(
                target, "rev-parse", "HEAD", check=False
            )
            if (
                submodule_head != expected
                or checkout_changes(target, expected)
                or run_git(target, "rev-parse", "HEAD", check=False)
                != expected
            ):
                changes.append(raw_path)
        else:
            changes.append(raw_path)
    changes.extend(
        filter(
            None,
            run_git_bytes(
                checkout,
                "diff-index",
                "--cached",
                "--no-ext-diff",
                "--no-textconv",
                "--ignore-submodules=none",
                "--name-only",
                "-z",
                expected_commit,
                "--",
                env_extra=index_environment,
            ).split(b"\0"),
        )
    )
    changes.extend(
        filter(
            None,
            run_git_bytes(
                checkout,
                *worktree_config,
                "ls-files",
                "--others",
                "--exclude-standard",
                "-z",
                env_extra=index_environment,
            ).split(b"\0"),
        )
    )
    index_after = read_bytes(index_path)
    if sha256_bytes(index_after) != sha256_bytes(index_before):
        raise CheckError(f"{checkout.name}: Git index changed during verification")
    if run_git(checkout, "rev-parse", "HEAD") != expected_commit:
        raise CheckError(f"{checkout.name}: HEAD changed during verification")
    return sorted(set(changes))


def parse_remote(remote: str) -> tuple[str, str]:
    if remote != remote.strip():
        raise CheckError("origin URL contains leading or trailing whitespace")
    value = remote
    if value.startswith("https://github.com/"):
        path = value.removeprefix("https://github.com/")
    elif value.startswith("git" + chr(64) + "github.com:"):
        path = value.removeprefix("git" + chr(64) + "github.com:")
    else:
        raise CheckError("origin URL is not a supported GitHub URL")
    if any(character in path for character in "?#@%"):
        raise CheckError("origin URL contains an unsupported component")
    if path.endswith(".git"):
        path = path[:-4]
    parts = path.split("/")
    if (
        len(parts) != 2
        or not all(
            re.fullmatch(r"[A-Za-z0-9_.-]+", part) for part in parts
        )
    ):
        raise CheckError("origin URL does not identify one GitHub repository")
    return parts[0], parts[1]


@dataclass(frozen=True)
class Config:
    pins_path: Path
    pins_sha256: str
    pins: dict[str, Any]
    catalog: dict[str, Any]
    checkouts: dict[str, Any]
    schemas: dict[str, dict[str, Any]]


def verify_relative_file(
    base: Path, item: dict[str, Any], label: str
) -> tuple[Path, str, Any]:
    if set(item) != {"relative_path", "sha256"}:
        raise CheckError(f"{label}: expected relative_path and sha256 only")
    relative = safe_relative_path(item["relative_path"], label)
    expected = item["sha256"]
    if not isinstance(expected, str) or not SHA256.fullmatch(expected):
        raise CheckError(f"{label}: invalid SHA-256")
    unresolved = base / relative
    reject_link_ancestors(unresolved, label)
    if is_link(unresolved):
        raise CheckError(f"{label}: symlinks are not allowed")
    path = contained_path(base, relative, label)
    raw = read_bytes(path)
    parsed = load_json_bytes(raw, path) if path.suffix == ".json" else raw
    actual = sha256_bytes(canonical_bytes(parsed)) if path.suffix == ".json" else sha256_bytes(raw)
    if actual != expected:
        raise CheckError(f"{label}: SHA-256 differs (expected {expected}, got {actual})")
    return path, actual, parsed


def load_config(repo_root: Path = ROOT) -> Config:
    reject_link_ancestors(repo_root / "config" / "execution", "execution config")
    pins_path = repo_root / "config" / "execution" / "pins.json"
    pins = load_json(pins_path)
    if (
        not isinstance(pins, dict)
        or not json_equal(pins.get("schema_version"), 1)
    ):
        raise CheckError("pins.json: unsupported schema")
    if pins.get("plan_version") != "1.4":
        raise CheckError("pins.json: unsupported plan version")
    source_documents = pins.get("source_documents")
    if not isinstance(source_documents, list):
        raise CheckError("pins.json: source_documents must be an array")
    expected_roles = {
        "IDEA",
        "DESIGN",
        "PLAN",
        "WORK_PACKAGES",
        "WP-001_PACKET",
    }
    roles: set[str] = set()
    for item in source_documents:
        if (
            not isinstance(item, dict)
            or set(item) != {"role", "relative_path", "sha256"}
            or item.get("role") in roles
        ):
            raise CheckError("pins.json: malformed or duplicate source pin")
        role = item["role"]
        roles.add(role)
        safe_relative_path(item["relative_path"], role)
        if not isinstance(item["sha256"], str) or not SHA256.fullmatch(item["sha256"]):
            raise CheckError(f"pins.json: invalid source hash for {role}")
    if roles != expected_roles:
        raise CheckError(
            f"pins.json: expected source roles {sorted(expected_roles)!r}, "
            f"got {sorted(roles)!r}"
        )
    execution = pins.get("execution_files")
    if not isinstance(execution, dict):
        raise CheckError("pins.json: missing execution_files")
    catalog_path, _, catalog = verify_relative_file(
        repo_root, execution["package_catalog"], "package_catalog"
    )
    checkout_path, _, checkouts = verify_relative_file(
        repo_root, execution["checkouts"], "checkouts"
    )
    schema_items = execution.get("schemas")
    if not isinstance(schema_items, list):
        raise CheckError("pins.json: schemas must be an array")
    schemas: dict[str, dict[str, Any]] = {}
    for item in schema_items:
        path, _, parsed_schema = verify_relative_file(repo_root, item, "schema")
        name = path.name
        if name in schemas:
            raise CheckError(f"Duplicate schema pin: {name}")
        schemas[name] = parsed_schema
    expected_schema_names = set(SCHEMA_NAMES.values()) | {"live-ticket.schema.json"}
    if set(schemas) != expected_schema_names:
        raise CheckError(
            f"Expected schemas {sorted(expected_schema_names)!r}, "
            f"got {sorted(schemas)!r}"
        )
    del catalog_path, checkout_path
    validate_catalog(catalog, pins)
    validate_checkouts(checkouts)
    return Config(
        pins_path=pins_path,
        pins_sha256=sha256_bytes(canonical_bytes(pins)),
        pins=pins,
        catalog=catalog,
        checkouts=checkouts,
        schemas=schemas,
    )


def validate_catalog(catalog: dict[str, Any], pins: dict[str, Any]) -> None:
    if (
        not isinstance(catalog, dict)
        or not json_equal(catalog.get("schema_version"), 1)
    ):
        raise CheckError("package-catalog.json: unsupported schema")
    if catalog.get("plan_version") != pins.get("plan_version"):
        raise CheckError("package-catalog.json: plan version differs from pins")
    plan_pin = next(
        (
            item
            for item in pins["source_documents"]
            if item.get("role") == "PLAN"
        ),
        None,
    )
    work_pin = next(
        (
            item
            for item in pins["source_documents"]
            if item.get("role") == "WORK_PACKAGES"
        ),
        None,
    )
    if plan_pin is None or work_pin is None:
        raise CheckError("pins.json: PLAN and WORK_PACKAGES pins are required")
    if catalog.get("plan_sha256") != plan_pin["sha256"]:
        raise CheckError("package-catalog.json: plan SHA-256 differs from source pin")
    if catalog.get("work_packages_sha256") != work_pin["sha256"]:
        raise CheckError("package-catalog.json: package SHA-256 differs from source pin")
    packages = catalog.get("packages")
    gates = catalog.get("gates")
    owners = catalog.get("owner_items")
    if not all(isinstance(value, list) for value in (packages, gates, owners)):
        raise CheckError("package-catalog.json: lists are missing")
    nodes = {}
    for package in packages:
        required = {
            "id",
            "title",
            "repository",
            "mode",
            "requires",
            "owner_needs",
            "azure_changes",
            "workload_alert_mutations",
            "allowed_paths",
            "expected_test_ids",
        }
        if not isinstance(package, dict) or set(package) != required:
            raise CheckError(f"package-catalog.json: malformed package {package!r}")
        ident = package["id"]
        if not isinstance(ident, str) or not re.fullmatch(r"WP-[0-9]{3}", ident):
            raise CheckError(f"package-catalog.json: invalid package ID {ident!r}")
        if ident in nodes:
            raise CheckError(f"package-catalog.json: duplicate ID {ident}")
        if package["repository"] not in {"feed", "autopilot", "both"}:
            raise CheckError(f"{ident}: invalid repository")
        if package["mode"] not in {"offline", "repository", "read_only", "live"}:
            raise CheckError(f"{ident}: invalid mode")
        if package["expected_test_ids"] != [
            f"{ident}.T{index:02d}"
            for index in range(1, len(package["expected_test_ids"]) + 1)
        ]:
            raise CheckError(f"{ident}: expected test IDs are not contiguous")
        for allowed in package["allowed_paths"]:
            safe_relative_path(allowed.replace("*", "wildcard"), f"{ident}.allowed_paths")
        nodes[ident] = package
    for gate in gates:
        required = {"id", "name", "requires", "owner_needs"}
        if not isinstance(gate, dict) or set(gate) != required:
            raise CheckError(f"package-catalog.json: malformed gate {gate!r}")
        ident = gate["id"]
        if not isinstance(ident, str) or not re.fullmatch(r"G[0-9]", ident):
            raise CheckError(f"package-catalog.json: invalid gate ID {ident!r}")
        if ident in nodes:
            raise CheckError(f"package-catalog.json: duplicate ID {ident}")
        nodes[ident] = gate
    if len(owners) != len(set(owners)):
        raise CheckError("package-catalog.json: duplicate owner item")
    if any(not re.fullmatch(r"O[0-9]{2}", ident) for ident in owners):
        raise CheckError("package-catalog.json: invalid owner item")
    owner_set = set(owners)
    for ident, node in nodes.items():
        dependencies = node.get("requires", [])
        approvals = node.get("owner_needs", [])
        if len(dependencies) != len(set(dependencies)):
            raise CheckError(f"{ident}: duplicate dependency")
        unknown = set(dependencies) - set(nodes)
        if unknown:
            raise CheckError(f"{ident}: unknown dependencies {sorted(unknown)!r}")
        unknown_owners = set(approvals) - owner_set
        if unknown_owners:
            raise CheckError(f"{ident}: unknown owner items {sorted(unknown_owners)!r}")
    visit_nodes(nodes)


def visit_nodes(nodes: dict[str, dict[str, Any]]) -> list[str]:
    permanent: set[str] = set()
    visiting: set[str] = set()
    order: list[str] = []

    def visit(name: str) -> None:
        if name in permanent:
            return
        if name in visiting:
            raise CheckError(f"Dependency cycle includes {name}")
        visiting.add(name)
        for dependency in nodes[name].get("requires", []):
            visit(dependency)
        visiting.remove(name)
        permanent.add(name)
        order.append(name)

    for ident in nodes:
        visit(ident)
    return order


def validate_checkouts(value: dict[str, Any]) -> None:
    if (
        not isinstance(value, dict)
        or not json_equal(value.get("schema_version"), 1)
    ):
        raise CheckError("checkouts.json: unsupported schema")
    rows = value.get("checkouts")
    if not isinstance(rows, list) or len(rows) != 2:
        raise CheckError("checkouts.json: expected exactly two checkout registrations")
    seen: set[str] = set()
    for row in rows:
        if not isinstance(row, dict):
            raise CheckError("checkouts.json: malformed registration")
        if set(row) != {
            "id",
            "local_name",
            "owner_sha256",
            "repository_name",
            "default_branch",
        }:
            raise CheckError("checkouts.json: unexpected registration fields")
        ident = row["id"]
        if ident not in {"feed", "autopilot"} or ident in seen:
            raise CheckError(f"checkouts.json: invalid/duplicate registration {ident}")
        seen.add(ident)
        for key in ("local_name", "repository_name", "default_branch"):
            if not isinstance(row[key], str) or not row[key]:
                raise CheckError(f"checkouts.json: invalid {key}")
        safe_relative_path(row["local_name"], f"{ident}.local_name")
        expected_names = {
            "feed": ("herald", "herald"),
            "autopilot": ("augur", "augur"),
        }
        if (row["local_name"], row["repository_name"]) != expected_names[ident]:
            raise CheckError(
                f"checkouts.json: {ident} is not the approved direct-child checkout"
            )
        if row["default_branch"] != "main":
            raise CheckError(
                f"checkouts.json: {ident} must pin the main default branch"
            )
        if (
            not isinstance(row["owner_sha256"], str)
            or not SHA256.fullmatch(row["owner_sha256"])
        ):
            raise CheckError(f"checkouts.json: invalid owner hash for {ident}")
    if seen != {"feed", "autopilot"}:
        raise CheckError("checkouts.json: feed and autopilot registrations are required")


def verify_sources(
    config: Config,
    governance_root: Path,
    workspace_root: Path | None = None,
) -> list[dict[str, Any]]:
    reject_link_ancestors(governance_root, "governance root")
    if not governance_root.is_dir():
        raise CheckError(f"Governance root is not a directory: {governance_root}")
    results = []
    for item in config.pins["source_documents"]:
        if set(item) != {"role", "relative_path", "sha256"}:
            raise CheckError("pins.json: malformed source pin")
        relative = safe_relative_path(item["relative_path"], item["role"])
        unresolved = governance_root / relative
        reject_link_ancestors(unresolved, item["role"])
        if is_link(unresolved):
            raise CheckError(f"{item['role']}: source pin is a symlink")
        path = contained_path(governance_root, relative, item["role"])
        if workspace_root is not None:
            path = require_outside_checkouts(
                config, path, workspace_root, f"{item['role']} source"
            )
        actual = sha256_file(path)
        if actual != item["sha256"]:
            raise CheckError(
                f"{item['role']}: SHA-256 differs "
                f"(expected {item['sha256']}, got {actual})"
            )
        results.append(
            {
                "role": item["role"],
                "path": item["relative_path"],
                "sha256": actual,
            }
        )
    return results


def verify_checkouts(
    config: Config,
    workspace_root: Path,
    *,
    expected_owner: str | None = None,
    require_clean: bool = False,
    require_default_branch: bool = False,
) -> list[dict[str, Any]]:
    reject_link_ancestors(workspace_root, "workspace root")
    root = workspace_root.resolve()
    if not root.is_dir():
        raise CheckError(f"Workspace root is not a directory: {workspace_root}")
    found_owner: str | None = None
    results = []
    for row in config.checkouts["checkouts"]:
        unresolved_checkout = root / row["local_name"]
        reject_link_ancestors(unresolved_checkout, f"{row['id']}.checkout")
        checkout = unresolved_checkout.resolve()
        try:
            checkout.relative_to(root)
        except ValueError as error:
            raise CheckError(f"{row['id']}: checkout escapes the workspace") from error
        if not checkout.is_dir():
            raise CheckError(f"{row['id']}: missing checkout {checkout}")
        top = Path(run_git(checkout, "rev-parse", "--show-toplevel")).resolve()
        if top != checkout:
            raise CheckError(f"{row['id']}: checkout root differs from registration")
        remotes = nul_delimited_lines(
            run_git_bytes(
                checkout,
                "config",
                "-z",
                "--get-all",
                "remote.origin.url",
            )
        )
        if len(remotes) != 1:
            raise CheckError(f"{row['id']}: origin has not exactly one fetch URL")
        remote_bytes = remotes[0]
        configured_push_remotes = nul_delimited_lines(
            run_git_bytes(
                checkout,
                "config",
                "-z",
                "--get-all",
                "remote.origin.pushurl",
                check=False,
            )
        )
        raw_push_remotes = configured_push_remotes or remotes
        if raw_push_remotes != remotes:
            raise CheckError(
                f"{row['id']}: configured origin push URL differs "
                "from the fetch URL"
            )
        try:
            remote = remote_bytes.decode("utf-8", errors="strict")
        except UnicodeDecodeError as error:
            raise CheckError(
                f"{row['id']}: origin URL is not UTF-8"
            ) from error
        effective_remotes = newline_delimited_lines(
            run_git_bytes(
                checkout, "remote", "get-url", "--all", "origin"
            )
        )
        if effective_remotes != remotes:
            raise CheckError(
                f"{row['id']}: Git URL rewriting of origin is not allowed"
            )
        effective_push_remotes = newline_delimited_lines(
            run_git_bytes(
                checkout,
                "remote",
                "get-url",
                "--push",
                "--all",
                "origin",
            )
        )
        if effective_push_remotes != remotes:
            raise CheckError(
                f"{row['id']}: Git push URL rewriting of origin is not allowed"
            )
        ordinary_fetch_remotes = newline_delimited_lines(
            run_git_ordinary_bytes(
                checkout, "remote", "get-url", "--all", "origin"
            )
        )
        ordinary_push_remotes = newline_delimited_lines(
            run_git_ordinary_bytes(
                checkout,
                "remote",
                "get-url",
                "--push",
                "--all",
                "origin",
            )
        )
        ordinary_raw_fetch = nul_delimited_lines(
            run_git_ordinary_bytes(
                checkout,
                "config",
                "-z",
                "--get-all",
                "remote.origin.url",
                check=False,
            )
        )
        ordinary_raw_push = nul_delimited_lines(
            run_git_ordinary_bytes(
                checkout,
                "config",
                "-z",
                "--get-all",
                "remote.origin.pushurl",
                check=False,
            )
        )
        if ordinary_raw_fetch != remotes or (
            ordinary_raw_push
            and ordinary_raw_push != remotes
        ):
            raise CheckError(
                f"{row['id']}: ordinary Git raw origin URLs differ "
                "from the registered fetch URL"
            )
        origin_snapshot_sha256 = sha256_bytes(
            canonical_bytes(
                {
                    "configured_fetch": [
                        item.decode("utf-8", errors="strict")
                        for item in remotes
                    ],
                    "configured_push": [
                        item.decode("utf-8", errors="strict")
                        for item in raw_push_remotes
                    ],
                    "ordinary_fetch": [
                        item.decode("utf-8", errors="strict")
                        for item in ordinary_fetch_remotes
                    ],
                    "ordinary_push": [
                        item.decode("utf-8", errors="strict")
                        for item in ordinary_push_remotes
                    ],
                }
            )
        )
        if (
            ordinary_fetch_remotes != remotes
            or ordinary_push_remotes != remotes
        ):
            raise CheckError(
                f"{row['id']}: ordinary Git resolves a different origin URL"
            )
        owner, repository = parse_remote(remote)
        if repository != row["repository_name"]:
            raise CheckError(
                f"{row['id']}: origin repository {repository!r} differs "
                f"from {row['repository_name']!r}"
            )
        if expected_owner and owner != expected_owner:
            raise CheckError(
                f"{row['id']}: origin owner {owner!r} differs from {expected_owner!r}"
            )
        if sha256_bytes(owner.encode("utf-8")) != row["owner_sha256"]:
            raise CheckError(f"{row['id']}: origin owner differs from registration")
        if found_owner is None:
            found_owner = owner
        elif found_owner != owner:
            raise CheckError("The two checkouts have different GitHub owners")
        default_ref = run_git(
            checkout,
            "show-ref",
            "--verify",
            "--hash",
            f"refs/remotes/origin/{row['default_branch']}",
        )
        if not COMMIT.fullmatch(default_ref):
            raise CheckError(f"{row['id']}: invalid default-ref commit")
        branch = run_git(checkout, "branch", "--show-current")
        head = run_git(checkout, "rev-parse", "HEAD")
        if not COMMIT.fullmatch(head):
            raise CheckError(f"{row['id']}: invalid HEAD {head!r}")
        changes = checkout_changes(checkout, head)
        confirmed_default_ref = run_git(
            checkout,
            "show-ref",
            "--verify",
            "--hash",
            f"refs/remotes/origin/{row['default_branch']}",
        )
        confirmed_branch = run_git(checkout, "branch", "--show-current")
        confirmed_head = run_git(checkout, "rev-parse", "HEAD")
        if (
            confirmed_default_ref != default_ref
            or confirmed_branch != branch
            or confirmed_head != head
        ):
            raise CheckError(
                f"{row['id']}: checkout references changed during verification"
            )
        if require_clean and changes:
            raise CheckError(f"{row['id']}: dirty checkout")
        if require_default_branch and branch != row["default_branch"]:
            raise CheckError(
                f"{row['id']}: current branch {branch!r} is not the default branch"
            )
        if require_default_branch and head != default_ref:
            raise CheckError(
                f"{row['id']}: HEAD differs from origin/{row['default_branch']}"
            )
        results.append(
            {
                "id": row["id"],
                "owner": owner,
                "repository": repository,
                "local_name": row["local_name"],
                "default_branch": row["default_branch"],
                "current_branch": branch,
                "head": head,
                "default_ref": default_ref,
                "head_matches_default_ref": head == default_ref,
                "clean": not bool(changes),
                "origin_snapshot_sha256": origin_snapshot_sha256,
            }
        )
    results_by_id = {item["id"]: item for item in results}
    for row in config.checkouts["checkouts"]:
        unresolved_checkout = root / row["local_name"]
        reject_link_ancestors(
            unresolved_checkout, f"{row['id']} final checkout"
        )
        checkout = unresolved_checkout.resolve()
        try:
            checkout.relative_to(root)
        except ValueError as error:
            raise CheckError(
                f"{row['id']}: checkout escaped the workspace"
            ) from error
        result = results_by_id[row["id"]]
        confirmed_default_ref = run_git(
            checkout,
            "show-ref",
            "--verify",
            "--hash",
            f"refs/remotes/origin/{row['default_branch']}",
        )
        confirmed_branch = run_git(checkout, "branch", "--show-current")
        confirmed_head = run_git(checkout, "rev-parse", "HEAD")
        if (
            confirmed_default_ref != result["default_ref"]
            or confirmed_branch != result["current_branch"]
            or confirmed_head != result["head"]
        ):
            raise CheckError(
                f"{row['id']}: checkout generation changed during "
                "workspace verification"
            )
    return results


@dataclass(frozen=True)
class Record:
    path: Path
    sha256: str
    value: dict[str, Any]


@dataclass(frozen=True)
class RecordSet:
    root: Path
    inventory_sha256: str
    files: dict[str, bytes]
    evidence: list[Record]
    approvals: list[Record]
    artifacts: list[Record]


def approval_version_key(value: dict[str, Any]) -> tuple[str, str, str, str | None]:
    repository = None
    if value.get("kind") in {"owner_item", "operation_approval"} and value.get(
        "scope_id", ""
    ).startswith("WP-"):
        repository = value.get("operation_binding", {}).get("repository")
    return (
        value["kind"],
        value["subject_id"],
        value["scope_id"],
        repository,
    )


def active_record_versions(
    records: list[Record],
    key_for: Any,
    time_field: str,
    label: str,
) -> list[Record]:
    groups: dict[Any, list[Record]] = {}
    for record in records:
        groups.setdefault(key_for(record.value), []).append(record)
    active: list[Record] = []
    for key, group in groups.items():
        by_id = {record.value["record_id"]: record for record in group}
        successors: dict[str, str] = {}
        for record in group:
            supersedes = record.value.get("supersedes")
            if supersedes is None:
                continue
            previous = by_id.get(supersedes)
            if previous is None:
                raise CheckError(
                    f"{label} {key!r}: supersedes record is not in the same chain"
                )
            if previous.value["record_id"] == record.value["record_id"]:
                raise CheckError(f"{label} {key!r}: a record supersedes itself")
            if parse_time(previous.value[time_field]) >= parse_time(
                record.value[time_field]
            ):
                raise CheckError(
                    f"{label} {key!r}: superseding record is not later"
                )
            if supersedes in successors:
                raise CheckError(f"{label} {key!r}: supersession chain forks")
            successors[supersedes] = record.value["record_id"]
        latest = [
            record
            for record in group
            if record.value["record_id"] not in successors
        ]
        if len(latest) != 1:
            raise CheckError(
                f"{label} {key!r}: ambiguous records; use an explicit chain"
            )
        current = latest[0]
        visited: set[str] = set()
        while True:
            record_id = current.value["record_id"]
            if record_id in visited:
                raise CheckError(f"{label} {key!r}: supersession cycle")
            visited.add(record_id)
            prior_id = current.value.get("supersedes")
            if prior_id is None:
                break
            current = by_id[prior_id]
        if visited != set(by_id):
            raise CheckError(
                f"{label} {key!r}: supersession chain does not cover all records"
            )
        active.append(latest[0])
    return active


def find_ssh_keygen() -> str:
    candidates = []
    if os.name == "nt":
        windows_drive = Path("C:" + chr(92))
        candidates.extend(
            (
                windows_drive
                / "Windows"
                / "System32"
                / "OpenSSH"
                / "ssh-keygen.exe",
                windows_drive
                / "Program Files"
                / "Git"
                / "usr"
                / "bin"
                / "ssh-keygen.exe",
            )
        )
    else:
        candidates.extend((Path("/usr/bin/ssh-keygen"), Path("/bin/ssh-keygen")))
    for candidate in candidates:
        if candidate.is_file() and not is_link(candidate):
            reject_link_ancestors(
                candidate, "trusted OpenSSH executable"
            )
            return str(candidate.resolve())
    raise CheckError(
        "A trusted system OpenSSH ssh-keygen executable is required"
    )


def validate_allowed_signers_bytes(raw: bytes) -> None:
    if any(
        byte >= 0x80
        or (byte < 0x20 and byte not in {0x09, 0x0A, 0x0D})
        or byte == 0x7F
        for byte in raw
    ):
        raise CheckError(
            "Owner allowed-signers file contains non-ASCII or "
            "ambiguous whitespace"
        )
    text = raw.decode("ascii")
    entries = 0
    for line_number, raw_line in enumerate(text.split("\n"), 1):
        if raw_line.endswith("\r"):
            raw_line = raw_line[:-1]
        line = raw_line.strip(" \t")
        if not line or line.startswith("#"):
            continue
        parts = re.split(r"[ \t]+", line)
        if any(
            token.startswith(("valid-after=", "valid-before=", "cert-authority"))
            for token in parts
        ):
            raise CheckError(
                f"Owner allowed-signers line {line_number} uses a "
                "time-limited or unsupported trust entry"
            )
        if len(parts) != 3:
            raise CheckError(
                f"Owner allowed-signers line {line_number} must contain "
                "only principal, key type and key"
            )
        key_type = parts[1]
        if (
            "-cert-" in key_type
            or not (
                key_type.startswith("ssh-")
                or key_type.startswith("ecdsa-")
                or key_type.startswith("sk-")
            )
            or re.fullmatch(
                r"[A-Za-z0-9+/]+={0,2}", parts[2]
            )
            is None
        ):
            raise CheckError(
                f"Owner allowed-signers line {line_number} uses a "
                "time-limited or unsupported trust entry"
            )
        entries += 1
    if entries == 0:
        raise CheckError("Owner allowed-signers file has no trust entry")


def verify_approval_signatures(
    records: RecordSet,
    allowed_signers: Path,
    identity: str,
    namespace: str,
    *,
    signer_bytes: bytes | None = None,
) -> tuple[set[str], dict[str, str]]:
    if not identity or not namespace:
        raise CheckError("Owner signature identity and namespace are required")
    reject_link_ancestors(allowed_signers, "owner allowed-signers file")
    if not allowed_signers.is_file() or is_link(allowed_signers):
        raise CheckError("Owner allowed-signers file is missing or is a link")
    if signer_bytes is None:
        signer_bytes = read_bytes(allowed_signers)
    validate_allowed_signers_bytes(signer_bytes)
    active = active_record_versions(
        records.approvals,
        approval_version_key,
        "signed_at",
        "approval",
    )
    ssh_keygen = find_ssh_keygen()
    verified: set[str] = set()
    failures: dict[str, str] = {}
    with tempfile.TemporaryDirectory(prefix="augur-signature-") as temporary:
        temporary_root = Path(temporary)
        snapshot_signers = temporary_root / "allowed-signers"
        snapshot_signers.write_bytes(signer_bytes)
        for index, record in enumerate(active):
            signature = record.path.with_name(record.path.name + ".sig")
            reject_link_ancestors(signature, "owner approval signature")
            try:
                relative = signature.relative_to(records.root).as_posix()
            except ValueError as error:
                raise CheckError(
                    "Owner approval signature escapes the records snapshot"
                ) from error
            signature_bytes = records.files.get(relative)
            if signature_bytes is None:
                failures[record.value["record_id"]] = (
                    "detached signature is missing from the records snapshot"
                )
                continue
            snapshot_signature = temporary_root / f"signature-{index}.sig"
            snapshot_signature.write_bytes(signature_bytes)
            try:
                result = subprocess.run(
                    [
                        ssh_keygen,
                        "-Y",
                        "verify",
                        "-f",
                        str(snapshot_signers),
                        "-I",
                        identity,
                        "-n",
                        namespace,
                        "-s",
                        str(snapshot_signature),
                    ],
                    cwd=temporary_root,
                    input=canonical_bytes(record.value),
                    capture_output=True,
                    check=False,
                    timeout=COMMAND_TIMEOUT_SECONDS,
                )
            except subprocess.TimeoutExpired:
                failures[record.value["record_id"]] = (
                    "signature verification timed out"
                )
                continue
            if result.returncode:
                failures[record.value["record_id"]] = (
                    result.stderr.decode("utf-8", errors="replace").strip()
                    or result.stdout.decode("utf-8", errors="replace").strip()
                    or "signature verification failed"
                )
            else:
                verified.add(record.value["record_id"])
    return verified, failures


def validate_record(
    value: Any, config: Config, path: Path
) -> tuple[str, dict[str, Any]]:
    if not isinstance(value, dict):
        raise CheckError(f"{path}: record must be an object")
    kind = value.get("record_type")
    if not isinstance(kind, str):
        raise CheckError(f"{path}: record_type must be a string")
    if kind not in SCHEMA_NAMES:
        raise CheckError(f"{path}: unknown record_type {kind!r}")
    validate_json(value, config.schemas[SCHEMA_NAMES[kind]], path=str(path))
    return kind, value


def scan_record_files(
    records_root: Path,
) -> tuple[list[tuple[Path, bytes]], str, dict[str, bytes]]:
    reject_link_ancestors(records_root, "records root")
    if not records_root.is_dir():
        raise CheckError(f"Records root is not a directory: {records_root}")
    json_files: list[tuple[Path, bytes]] = []
    inventory: dict[str, str] = {}
    files: dict[str, bytes] = {}
    pending = [records_root]
    while pending:
        directory = pending.pop()
        try:
            with os.scandir(directory) as entries:
                current = list(entries)
        except OSError as error:
            raise CheckError(
                f"Cannot enumerate records directory: {error}"
            ) from error
        for entry in current:
            candidate = Path(entry.path)
            try:
                linked = entry.is_symlink() or is_link(candidate)
                directory_entry = entry.is_dir(follow_symlinks=False)
                file_entry = entry.is_file(follow_symlinks=False)
            except OSError as error:
                raise CheckError(
                    f"Cannot classify records entry {entry.path}: {error}"
                ) from error
            if linked:
                raise CheckError(f"{candidate}: record links are not allowed")
            if directory_entry:
                pending.append(candidate)
            elif file_entry:
                path = contained_path(
                    records_root,
                    candidate.relative_to(records_root),
                    "record",
                )
                raw = read_bytes(path)
                relative = path.relative_to(records_root).as_posix()
                inventory[relative] = sha256_bytes(raw)
                files[relative] = raw
                if entry.name.endswith(".json"):
                    json_files.append((path, raw))
    return (
        sorted(json_files, key=lambda item: item[0]),
        sha256_bytes(canonical_bytes(inventory)),
        files,
    )


def verify_record_snapshot(records: RecordSet) -> None:
    for _ in range(2):
        _, current, _ = scan_record_files(records.root)
        if current != records.inventory_sha256:
            raise CheckError(
                "Private records changed during verification; "
                "the ticket is stale"
            )


def load_records(config: Config, records_root: Path) -> RecordSet:
    json_files, inventory_sha256, files = scan_record_files(records_root)
    loaded: dict[str, list[Record]] = {
        "package_test": [],
        "approval": [],
        "artifact_manifest": [],
    }
    record_ids: set[str] = set()
    for path, raw in json_files:
        value = load_json_bytes(raw, path)
        kind, value = validate_record(value, config, path)
        record_id = (
            value.get("record_id")
            if kind != "approval"
            else value.get("record_id")
        )
        if not record_id or record_id in record_ids:
            raise CheckError(f"{path}: duplicate or missing record_id {record_id!r}")
        record_ids.add(record_id)
        loaded[kind].append(
            Record(
                path=path,
                sha256=sha256_bytes(canonical_bytes(value)),
                value=value,
            )
        )
    records = RecordSet(
        root=records_root.resolve(),
        inventory_sha256=inventory_sha256,
        files=files,
        evidence=loaded["package_test"],
        approvals=loaded["approval"],
        artifacts=loaded["artifact_manifest"],
    )
    validate_record_semantics(config, records)
    return records


def catalog_nodes(config: Config) -> dict[str, dict[str, Any]]:
    return {
        item["id"]: item
        for key in ("packages", "gates")
        for item in config.catalog[key]
    }


def execution_inputs(
    manifest: dict[str, Any], label: str
) -> dict[str, dict[str, Any]]:
    by_role: dict[str, dict[str, Any]] = {}
    for item in manifest.get("execution_inputs", []):
        role = item["role"]
        if role in by_role:
            raise CheckError(f"{label}: duplicate execution input role {role}")
        safe_relative_path(item["path"], f"{label}.execution_inputs")
        by_role[role] = item
    return by_role


def validate_operation_binding(
    record: Record,
    approval: dict[str, Any],
    scope: dict[str, Any],
    artifacts: dict[str, Record],
) -> dict[str, Any]:
    binding = approval.get("operation_binding")
    if binding is None:
        raise CheckError(f"{record.path}: package approval lacks operation binding")
    expected_action = ACTION_FOR_MODE.get(scope["mode"])
    if expected_action is None:
        raise CheckError(
            f"{record.path}: offline package cannot bind an execution operation"
        )
    if binding["action"] != expected_action:
        raise CheckError(
            f"{record.path}: operation binding action differs from package"
        )
    if scope["repository"] not in {"both", binding["repository"]}:
        raise CheckError(
            f"{record.path}: operation binding repository differs from package"
        )
    bound_manifest = artifacts.get(binding["artifact_manifest_sha256"])
    if bound_manifest is None:
        raise CheckError(
            f"{record.path}: operation binding artifact is unavailable"
        )
    if (
        bound_manifest.value["package_id"] != scope["id"]
        or bound_manifest.value["repository"] != binding["repository"]
        or bound_manifest.value["commit"] != binding["source_commit"]
    ):
        raise CheckError(
            f"{record.path}: operation binding artifact identity differs"
        )
    if parse_time(bound_manifest.value["created_at"]) > parse_time(
        approval["signed_at"]
    ):
        raise CheckError(
            f"{record.path}: artifact was created after operation approval"
        )
    if scope["mode"] == "live":
        parameter_digest = binding.get("parameter_manifest_sha256")
        template_digest = binding.get("template_manifest_sha256")
        if parameter_digest is None or template_digest is None:
            raise CheckError(
                f"{record.path}: live operation binding needs "
                "template and parameter digests"
            )
        if parameter_digest == template_digest:
            raise CheckError(
                f"{record.path}: template and parameter digests must differ"
            )
        inputs = execution_inputs(bound_manifest.value, str(record.path))
        if set(inputs) != {"parameter", "template"}:
            raise CheckError(
                f"{record.path}: live artifact lacks exact execution inputs"
            )
        if parameter_digest != inputs["parameter"]["sha256"]:
            raise CheckError(
                f"{record.path}: parameter digest differs from artifact input"
            )
        if template_digest != inputs["template"]["sha256"]:
            raise CheckError(
                f"{record.path}: template digest differs from artifact input"
            )
    elif (
        "parameter_manifest_sha256" in binding
        or "template_manifest_sha256" in binding
    ):
        raise CheckError(
            f"{record.path}: non-live operation binding has live artifact digests"
        )
    if scope["mode"] != "live" and "execution_inputs" in bound_manifest.value:
        raise CheckError(
            f"{record.path}: non-live artifact cannot define execution inputs"
        )
    return binding


def validate_record_semantics(config: Config, records: RecordSet) -> None:
    nodes = catalog_nodes(config)
    artifacts: dict[str, Record] = {}
    evidence_digests = {record.sha256 for record in records.evidence}
    artifact_digests = set()
    for record in records.artifacts:
        digest = record.sha256
        if digest in artifacts:
            raise CheckError("Two artifact records have the same SHA-256")
        artifacts[digest] = record
        artifact_digests.add(digest)
        package = nodes.get(record.value["package_id"])
        if package is None or package not in config.catalog["packages"]:
            raise CheckError(
                f"{record.path}: unknown package {record.value['package_id']}"
            )
        if package["repository"] not in {"both", record.value["repository"]}:
            raise CheckError(f"{record.path}: repository differs from package boundary")
        paths = [item["path"] for item in record.value["files"]]
        if len(paths) != len(set(paths)):
            raise CheckError(f"{record.path}: duplicate artifact path")
        for item in record.value["files"]:
            safe_relative_path(item["path"], f"{record.path}.files")
            if item["operation"] == "write":
                if "sha256" not in item or "bytes" not in item:
                    raise CheckError(
                        f"{record.path}: write {item['path']} lacks hash or bytes"
                    )
            elif "sha256" in item or "bytes" in item:
                raise CheckError(
                    f"{record.path}: delete {item['path']} carries hash or bytes"
                )
        inputs = execution_inputs(record.value, str(record.path))
        if package["mode"] == "live":
            if set(inputs) != {"parameter", "template"}:
                raise CheckError(
                    f"{record.path}: live artifact needs exact execution inputs"
                )
            if (
                inputs["parameter"]["sha256"] == inputs["template"]["sha256"]
                or inputs["parameter"]["path"] == inputs["template"]["path"]
            ):
                raise CheckError(
                    f"{record.path}: live execution inputs must be distinct"
                )
        elif inputs:
            raise CheckError(
                f"{record.path}: non-live artifact defines execution inputs"
            )

    for record in records.evidence:
        evidence = record.value
        if evidence["plan_version"] != config.catalog["plan_version"]:
            raise CheckError(f"{record.path}: stale plan version")
        if evidence["source_pins_sha256"] != config.pins_sha256:
            raise CheckError(f"{record.path}: stale source pins")
        package = nodes.get(evidence["node_id"])
        if package is None or package not in config.catalog["packages"]:
            raise CheckError(f"{record.path}: unknown package")
        if evidence["test_id"] not in package["expected_test_ids"]:
            raise CheckError(f"{record.path}: unknown test ID")
        if (
            package["repository"] != "both"
            and evidence["repository"] != package["repository"]
        ):
            raise CheckError(f"{record.path}: evidence repository differs from package")
        if (
            evidence["status"] == "passed"
            and evidence["evidence_class"]
            not in REQUIRED_EVIDENCE_CLASS[package["mode"]]
        ):
            raise CheckError(
                f"{record.path}: evidence_class {evidence['evidence_class']!r} "
                f"cannot pass {package['mode']} package {package['id']}"
            )
        manifest = artifacts.get(evidence["artifact_manifest_sha256"])
        if manifest is None:
            raise CheckError(f"{record.path}: artifact manifest is missing")
        if (
            manifest.value["package_id"] != evidence["node_id"]
            or manifest.value["commit"] != evidence["source_commit"]
            or manifest.value["repository"] != evidence["repository"]
        ):
            raise CheckError(f"{record.path}: evidence and artifact identity differ")
        if parse_time(manifest.value["created_at"]) > parse_time(
            evidence["recorded_at"]
        ):
            raise CheckError(f"{record.path}: artifact was created after the evidence")

    owners = set(config.catalog["owner_items"])
    approval_digests = {record.sha256 for record in records.approvals}
    known_evidence_digests = (
        evidence_digests | artifact_digests | approval_digests
    )
    for record in records.approvals:
        approval = record.value
        if approval["source_pins_sha256"] != config.pins_sha256:
            raise CheckError(f"{record.path}: stale source pins")
        signed = parse_time(approval["signed_at"])
        expires = parse_time(approval["valid_until"])
        if expires <= signed:
            raise CheckError(f"{record.path}: valid_until must be after signed_at")
        if approval["kind"] == "owner_item":
            if approval["subject_id"] not in owners:
                raise CheckError(f"{record.path}: unknown owner item")
            if approval["scope_id"] not in nodes:
                raise CheckError(f"{record.path}: unknown approval scope")
            if approval["subject_id"] not in nodes[approval["scope_id"]]["owner_needs"]:
                raise CheckError(f"{record.path}: owner item is not required by scope")
            if approval["decision"] not in {"approved", "denied"}:
                raise CheckError(f"{record.path}: invalid owner item decision")
            scope = nodes[approval["scope_id"]]
            if approval["scope_id"].startswith("WP-"):
                validate_operation_binding(record, approval, scope, artifacts)
            elif "operation_binding" in approval:
                raise CheckError(
                    f"{record.path}: gate owner approval cannot bind an operation"
                )
        elif approval["kind"] == "gate_decision":
            if (
                approval["subject_id"] != approval["scope_id"]
                or approval["subject_id"] not in nodes
                or not approval["subject_id"].startswith("G")
            ):
                raise CheckError(f"{record.path}: invalid gate decision scope")
            if approval["decision"] not in {"passed", "failed", "not_authorized"}:
                raise CheckError(f"{record.path}: invalid gate decision")
            gate = nodes[approval["subject_id"]]
            if (
                approval["decision"] == "passed"
                and gate["requires"]
                and not approval["evidence_digests"]
            ):
                raise CheckError(f"{record.path}: gate pass needs evidence digests")
            scope_references = approval.get("scope_references")
            if approval["decision"] == "passed" and not scope_references:
                raise CheckError(
                    f"{record.path}: passed gate needs admitted scope references"
                )
        elif approval["kind"] == "operation_approval":
            if approval["subject_id"] != "OWNER":
                raise CheckError(
                    f"{record.path}: operation approval subject must be OWNER"
                )
            if approval["decision"] not in {"approved", "denied"}:
                raise CheckError(f"{record.path}: invalid operation approval decision")
            scope = nodes.get(approval["scope_id"])
            if scope is None or scope not in config.catalog["packages"]:
                raise CheckError(f"{record.path}: invalid operation approval scope")
            if scope["owner_needs"]:
                raise CheckError(
                    f"{record.path}: packages with owner items use those approvals"
                )
            validate_operation_binding(record, approval, scope, artifacts)
        else:
            raise CheckError(f"{record.path}: unsupported approval kind")
        missing_digests = (
            set(approval["evidence_digests"]) - known_evidence_digests
        )
        if missing_digests:
            raise CheckError(
                f"{record.path}: evidence digests are unavailable: "
                f"{sorted(missing_digests)!r}"
            )


def path_allowed(path: str, patterns: Iterable[str]) -> bool:
    normalized = path.replace("\\", "/")
    path_parts = normalized.split("/")

    def match_parts(pattern_parts: list[str], candidate_parts: list[str]) -> bool:
        if not pattern_parts:
            return not candidate_parts
        head, tail = pattern_parts[0], pattern_parts[1:]
        if head == "**":
            return match_parts(tail, candidate_parts) or (
                bool(candidate_parts)
                and match_parts(pattern_parts, candidate_parts[1:])
            )
        return (
            bool(candidate_parts)
            and fnmatch.fnmatchcase(candidate_parts[0], head)
            and match_parts(tail, candidate_parts[1:])
        )

    for item in patterns:
        pattern = item.replace("\\", "/")
        if pattern.startswith("./"):
            pattern = pattern[2:]
        if not any(character in pattern for character in "*?["):
            if normalized == pattern or normalized.startswith(pattern + "/"):
                return True
        elif match_parts(pattern.split("/"), path_parts):
            return True
    return False


def checkout_by_repository(
    config: Config, workspace_root: Path
) -> dict[str, Path]:
    paths: dict[str, Path] = {}
    for row in config.checkouts["checkouts"]:
        path = (workspace_root / row["local_name"]).resolve()
        paths[row["id"]] = path
    return paths


def authorized_execution_input_paths(
    config: Config,
    package: dict[str, Any],
    repository: str,
) -> list[str]:
    nodes = catalog_nodes(config)
    allowed = list(package["allowed_paths"])
    for dependency in package["requires"]:
        prerequisite = nodes.get(dependency)
        if prerequisite is None or not dependency.startswith("WP-"):
            continue
        if prerequisite["repository"] in {"both", repository}:
            allowed.extend(prerequisite["allowed_paths"])
    return allowed


def git_tree_records(
    checkout: Path, commit: str, label: str
) -> dict[str, tuple[str, str, str]]:
    records: dict[str, tuple[str, str, str]] = {}
    raw_tree = run_git_bytes(checkout, "ls-tree", "-r", "-z", commit)
    for record in raw_tree.split(b"\0"):
        if not record:
            continue
        try:
            header, raw_path = record.split(b"\t", 1)
            mode, object_type, object_id = header.decode("ascii").split()
            path = raw_path.decode("utf-8", errors="strict")
        except (ValueError, UnicodeDecodeError) as error:
            raise CheckError(f"{label}: malformed Git tree record") from error
        if path in records:
            raise CheckError(f"{label}: duplicate Git tree path {path}")
        records[path] = mode, object_type, object_id
    return records


def read_regular_text_blob(
    checkout: Path,
    tree_record: tuple[str, str, str],
    label: str,
    path: str,
) -> bytes:
    mode, object_type, object_id = tree_record
    if mode not in {"100644", "100755"} or object_type != "blob":
        raise CheckError(f"{label}: {path} is not a regular blob")
    raw = run_git_bytes(checkout, "cat-file", "blob", object_id)
    if not is_text_blob(raw):
        raise CheckError(f"{label}: {path} is not trusted text")
    return raw


def is_text_blob(raw: bytes) -> bool:
    binary_pnm = (
        len(raw) > 2
        and raw[:2] in {b"P4", b"P5", b"P6"}
        and raw[2:3] in {b" ", b"\t", b"\n", b"\r", b"\v", b"\f"}
    )
    if binary_pnm or any(raw.startswith(signature) for signature in BINARY_SIGNATURES):
        return False
    if b"\0" in raw or any(
        (byte < 0x20 and byte not in {0x09, 0x0A, 0x0D})
        or byte == 0x7F
        for byte in raw
    ):
        return False
    try:
        raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return False
    return True


def verify_artifact_manifest(
    manifest_record: Record,
    package: dict[str, Any],
    checkout: Path,
    *,
    require_head: bool = False,
    trusted_tip: str | None = None,
    execution_input_paths: Iterable[str] = (),
) -> None:
    manifest = manifest_record.value
    verify_full_git_graph(checkout, str(manifest_record.path))
    if manifest["repository"] != package["repository"] and package["repository"] != "both":
        raise CheckError(f"{manifest_record.path}: wrong repository for {package['id']}")
    commit = manifest["commit"]
    run_git(checkout, "cat-file", "-e", f"{commit}^{{commit}}")
    if run_git(checkout, "cat-file", "-t", commit) != "commit":
        raise CheckError(f"{manifest_record.path}: commit field is not a commit")
    base_commit = manifest["base_commit"]
    parents = raw_commit_parents(checkout, commit)
    if base_commit is None and parents:
        raise CheckError(
            f"{manifest_record.path}: a null base was supplied for a non-root commit"
        )
    if base_commit is not None:
        run_git(checkout, "cat-file", "-e", f"{base_commit}^{{commit}}")
        if run_git(checkout, "cat-file", "-t", base_commit) != "commit":
            raise CheckError(
                f"{manifest_record.path}: base_commit field is not a commit"
            )
        if not raw_commit_is_ancestor(checkout, base_commit, commit):
            raise CheckError(
                f"{manifest_record.path}: base_commit is not an ancestor"
            )
    if trusted_tip is not None:
        if run_git(checkout, "cat-file", "-t", trusted_tip) != "commit":
            raise CheckError(f"{manifest_record.path}: trusted tip is not a commit")
        if not raw_commit_is_ancestor(checkout, commit, trusted_tip):
            raise CheckError(
                f"{manifest_record.path}: commit is not reachable "
                "from the trusted tip"
            )
    if require_head:
        if run_git(checkout, "rev-parse", "HEAD") != commit:
            raise CheckError(f"{manifest_record.path}: checkout HEAD differs")
        if checkout_changes(checkout, commit):
            raise CheckError(f"{manifest_record.path}: checkout is dirty")

    expected_changes: dict[str, str] = {}
    for item in manifest["files"]:
        relative = safe_relative_path(item["path"], f"{manifest_record.path}.files")
        normalized = relative.as_posix()
        if item["operation"] == "write":
            if "sha256" not in item or "bytes" not in item:
                raise CheckError(
                    f"{manifest_record.path}: write {normalized} lacks hash or bytes"
                )
        elif "sha256" in item or "bytes" in item:
            raise CheckError(
                f"{manifest_record.path}: delete {normalized} must not carry "
                "hash or bytes"
            )
        if not path_allowed(normalized, package["allowed_paths"]):
            raise CheckError(
                f"{manifest_record.path}: {normalized} is outside package file boundaries"
            )
        if normalized in expected_changes:
            raise CheckError(
                f"{manifest_record.path}: duplicate artifact path {normalized}"
            )
        expected_changes[normalized] = item["operation"]

    tree_records = git_tree_records(checkout, commit, str(manifest_record.path))
    base_tree_records = (
        git_tree_records(
            checkout, base_commit, str(manifest_record.path)
        )
        if base_commit is not None
        else {}
    )

    if base_commit is None:
        actual_changes = {path: "write" for path in tree_records}
    else:
        raw_diff = run_git_bytes(
            checkout,
            "diff",
            "--no-ext-diff",
            "--no-renames",
            "--name-status",
            "-z",
            "--ignore-submodules=none",
            base_commit,
            commit,
            "--",
        )
        fields = [
            field.decode("utf-8", errors="strict")
            for field in raw_diff.split(b"\0")
            if field
        ]
        if len(fields) % 2:
            raise CheckError(f"{manifest_record.path}: malformed Git diff output")
        actual_changes: dict[str, str] = {}
        for index in range(0, len(fields), 2):
            status, path = fields[index], fields[index + 1]
            if status in {"A", "M", "T"}:
                operation = "write"
            elif status == "D":
                operation = "delete"
            else:
                raise CheckError(
                    f"{manifest_record.path}: unsupported Git change "
                    f"{status} at {path}"
                )
            actual_changes[path] = operation
    if actual_changes != expected_changes:
        missing = sorted(set(actual_changes) - set(expected_changes))
        extra = sorted(set(expected_changes) - set(actual_changes))
        changed = sorted(
            path
            for path in set(actual_changes) & set(expected_changes)
            if actual_changes[path] != expected_changes[path]
        )
        raise CheckError(
            f"{manifest_record.path}: change set differs "
            f"(missing={missing!r}, extra={extra!r}, operation={changed!r})"
        )

    for item in manifest["files"]:
        normalized = safe_relative_path(
            item["path"], f"{manifest_record.path}.files"
        ).as_posix()
        tree_record = tree_records.get(normalized)
        base_record = base_tree_records.get(normalized)
        if base_record is not None:
            read_regular_text_blob(
                checkout,
                base_record,
                str(manifest_record.path),
                normalized,
            )
        if item["operation"] == "delete":
            if tree_record is not None:
                raise CheckError(
                    f"{manifest_record.path}: delete {normalized} still exists"
                )
            if base_record is None:
                raise CheckError(
                    f"{manifest_record.path}: delete {normalized} "
                    "has no base object"
                )
            continue
        if tree_record is None:
            raise CheckError(f"{manifest_record.path}: {normalized} is absent in commit")
        raw = read_regular_text_blob(
            checkout,
            tree_record,
            str(manifest_record.path),
            normalized,
        )
        if len(raw) != item["bytes"]:
            raise CheckError(
                f"{manifest_record.path}: byte count differs for {normalized}"
            )
        if sha256_bytes(raw) != item["sha256"]:
            raise CheckError(
                f"{manifest_record.path}: SHA-256 differs for {normalized}"
            )

    for item in manifest.get("execution_inputs", []):
        normalized = safe_relative_path(
            item["path"], f"{manifest_record.path}.execution_inputs"
        ).as_posix()
        input_paths = [
            *package["allowed_paths"],
            *execution_input_paths,
        ]
        if not path_allowed(normalized, input_paths):
            raise CheckError(
                f"{manifest_record.path}: execution input {normalized} "
                "is outside package file boundaries"
            )
        tree_record = tree_records.get(normalized)
        if tree_record is None:
            raise CheckError(
                f"{manifest_record.path}: execution input {normalized} "
                "is absent in commit"
            )
        raw = read_regular_text_blob(
            checkout,
            tree_record,
            str(manifest_record.path),
            normalized,
        )
        if len(raw) != item["bytes"]:
            raise CheckError(
                f"{manifest_record.path}: byte count differs for "
                f"execution input {normalized}"
            )
        if sha256_bytes(raw) != item["sha256"]:
            raise CheckError(
                f"{manifest_record.path}: SHA-256 differs for "
                f"execution input {normalized}"
            )


@dataclass
class NodeState:
    status: str
    reasons: list[str]


def valid_at(
    record: Record, as_of: datetime
) -> bool:
    value = record.value
    signed = parse_time(value["signed_at"])
    expires = parse_time(value["valid_until"])
    return signed <= as_of < expires


def valid_scope_reference(scope_reference: object) -> bool:
    if not isinstance(scope_reference, str):
        return False
    scope_windows = PureWindowsPath(scope_reference)
    return not (
        scope_windows.drive
        or scope_windows.root
        or scope_reference.startswith("/")
        or "\\" in scope_reference
        or ".." in PurePosixPath(scope_reference).parts
    )


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def monotonic_now() -> float:
    return time.monotonic()


def verify_clock_pair(
    anchor_utc: datetime,
    anchor_monotonic: float,
    observed_utc: datetime,
    observed_monotonic: float,
) -> None:
    elapsed_monotonic = observed_monotonic - anchor_monotonic
    elapsed_utc = (observed_utc - anchor_utc).total_seconds()
    if elapsed_monotonic < 0:
        raise CheckError("Monotonic clock moved backwards")
    if abs(elapsed_utc - elapsed_monotonic) > 1.0:
        raise CheckError("UTC and monotonic clocks materially diverged")


def state_clock_boundaries(records: RecordSet) -> tuple[datetime, ...]:
    boundaries = []
    for record in records.approvals:
        boundaries.extend(
            (
                parse_time(record.value["signed_at"]),
                parse_time(record.value["valid_until"]),
            )
        )
    for record in records.evidence:
        boundaries.append(parse_time(record.value["recorded_at"]))
    return tuple(sorted(set(boundaries)))


def state_clock_crossed(
    boundaries: tuple[datetime, ...],
    ticket_created: datetime,
    ticket_expires: datetime,
    before: datetime,
    after: datetime,
) -> bool:
    if after < before:
        raise CheckError("UTC clock moved backwards during verification")
    for boundary in (
        *boundaries,
        ticket_created,
        ticket_expires,
    ):
        if before < boundary <= after:
            return True
    return False


def evaluate_records(
    config: Config,
    records: RecordSet,
    workspace_root: Path,
    as_of: datetime,
    verified_approval_ids: set[str] | None = None,
    *,
    verify_environment: bool = True,
    trusted_checkout_tips: dict[str, str] | None = None,
) -> dict[str, NodeState]:
    nodes = catalog_nodes(config)
    order = visit_nodes(nodes)
    packages = {item["id"]: item for item in config.catalog["packages"]}

    if verify_environment:
        if trusted_checkout_tips is None:
            checkout_results = verify_checkouts(config, workspace_root)
            trusted_checkout_tips = {
                result["id"]: result["default_ref"]
                for result in checkout_results
            }
        registered_ids = {
            item["id"] for item in config.checkouts["checkouts"]
        }
        if set(trusted_checkout_tips) != registered_ids:
            raise CheckError("trusted checkout tips do not match registration")
        if any(
            not COMMIT.fullmatch(value)
            for value in trusted_checkout_tips.values()
        ):
            raise CheckError("trusted checkout tip is not a commit")
        checkouts = checkout_by_repository(config, workspace_root)
        for record in records.artifacts:
            package = packages[record.value["package_id"]]
            checkout = checkouts[record.value["repository"]]
            verify_artifact_manifest(
                record,
                package,
                checkout,
                trusted_tip=trusted_checkout_tips[
                    record.value["repository"]
                ],
                execution_input_paths=authorized_execution_input_paths(
                    config, package, record.value["repository"]
                ),
            )

    active_evidence = active_record_versions(
        records.evidence,
        lambda value: (
            value["node_id"],
            value["test_id"],
            value["repository"],
        ),
        "recorded_at",
        "evidence",
    )
    active_approvals = active_record_versions(
        records.approvals,
        approval_version_key,
        "signed_at",
        "approval",
    )
    evidence_by_test: dict[tuple[str, str, str], Record] = {}
    for record in active_evidence:
        key = (
            record.value["test_id"],
            record.value["repository"],
            record.value["node_id"],
        )
        evidence_by_test[key] = record

    verified_approval_ids = verified_approval_ids or set()
    owner_approvals: dict[tuple[str, str, str | None], Record] = {}
    operation_approvals: dict[tuple[str, str], Record] = {}
    gate_decisions: dict[str, Record] = {}
    for record in active_approvals:
        if record.value["record_id"] not in verified_approval_ids:
            continue
        value = record.value
        if not valid_at(record, as_of):
            continue
        if value["kind"] == "owner_item":
            repository = value.get("operation_binding", {}).get("repository")
            key = value["subject_id"], value["scope_id"], repository
            if key in owner_approvals:
                raise CheckError(
                    f"Ambiguous owner approval for {value['subject_id']} / "
                    f"{value['scope_id']}"
                )
            owner_approvals[key] = record
        elif value["kind"] == "gate_decision":
            gate = value["subject_id"]
            if gate in gate_decisions:
                raise CheckError(f"Ambiguous gate decision for {gate}")
            gate_decisions[gate] = record
        elif value["kind"] == "operation_approval":
            repository = value["operation_binding"]["repository"]
            key = value["scope_id"], repository
            operation_approvals[key] = record

    states: dict[str, NodeState] = {}
    for ident in order:
        node = nodes[ident]
        if ident.startswith("WP-"):
            dependency_states = [states[name] for name in node["requires"]]
            if any(
                state.status in {"failed", "blocked", "not_authorized"}
                for state in dependency_states
            ):
                states[ident] = NodeState(
                    "blocked", ["at least one prerequisite is not passed"]
                )
                continue
            if any(state.status != "passed" for state in dependency_states):
                states[ident] = NodeState(
                    "not_started", ["prerequisites are not all passed"]
                )
                continue
            expected_repositories = (
                ["feed", "autopilot"]
                if node["repository"] == "both"
                else [node["repository"]]
            )
            expected = [
                (test_id, repository, ident)
                for test_id in node["expected_test_ids"]
                for repository in expected_repositories
            ]
            present = [
                evidence_by_test[item]
                for item in expected
                if item in evidence_by_test
            ]
            if not present:
                states[ident] = NodeState("not_started", ["no package evidence"])
                continue
            future = [
                record.value["test_id"]
                for record in present
                if parse_time(record.value["recorded_at"]) > as_of
            ]
            if future:
                states[ident] = NodeState(
                    "not_authorized",
                    [f"future-dated evidence: {', '.join(sorted(future))}"],
                )
                continue
            statuses = [record.value["status"] for record in present]
            if "failed" in statuses:
                states[ident] = NodeState(
                    "failed", ["one or more package tests failed"]
                )
                continue
            if "blocked" in statuses:
                states[ident] = NodeState(
                    "blocked", ["one or more package tests are blocked"]
                )
                continue
            if "not_authorized" in statuses:
                states[ident] = NodeState(
                    "not_authorized",
                    ["one or more package tests are not authorized"],
                )
                continue
            evidence_identities: dict[str, set[tuple[str, str]]] = {}
            for record in present:
                evidence_identities.setdefault(
                    record.value["repository"], set()
                ).add(
                    (
                        record.value["source_commit"],
                        record.value["artifact_manifest_sha256"],
                    )
                )
            if any(len(identities) > 1 for identities in evidence_identities.values()):
                states[ident] = NodeState(
                    "failed",
                    [
                        "package tests are bound to different commits or "
                        "artifact manifests"
                    ],
                )
                continue
            if len(present) != len(expected):
                missing_keys = sorted(set(expected) - set(evidence_by_test))
                missing = [
                    f"{test_id}/{repository}"
                    for test_id, repository, _ in missing_keys
                ]
                states[ident] = NodeState(
                    "in_progress", [f"missing evidence: {', '.join(missing)}"]
                )
                continue
            if all(status == "passed" for status in statuses):
                missing_owners: list[str] = []
                approval_bindings: dict[str, list[dict[str, Any]]] = {}
                approval_records: dict[str, list[Record]] = {}
                operation_denied = False
                for repository in expected_repositories:
                    approval_bindings[repository] = []
                    approval_records[repository] = []
                    for owner in node["owner_needs"]:
                        record = owner_approvals.get(
                            (owner, ident, repository)
                        )
                        if (
                            record is None
                            or record.value["decision"] != "approved"
                        ):
                            missing_owners.append(f"{owner}/{repository}")
                        else:
                            approval_records[repository].append(record)
                            approval_bindings[repository].append(
                                record.value["operation_binding"]
                            )
                    if not node["owner_needs"]:
                        operation = operation_approvals.get(
                            (ident, repository)
                        )
                        if operation is not None:
                            if operation.value["decision"] == "approved":
                                approval_records[repository].append(operation)
                                approval_bindings[repository].append(
                                    operation.value["operation_binding"]
                                )
                            else:
                                operation_denied = True
                if operation_denied:
                    states[ident] = NodeState(
                        "not_authorized",
                        ["current operation approval is denied"],
                    )
                elif missing_owners:
                    states[ident] = NodeState(
                        "not_authorized",
                        [
                            "owner items are not approved: "
                            + ", ".join(missing_owners)
                        ],
                    )
                elif any(
                    not valid_at(approval, parse_time(evidence_record.value["recorded_at"]))
                    for repository, approvals in approval_records.items()
                    for approval in approvals
                    if approval.value["kind"] == "owner_item"
                    for evidence_record in present
                    if evidence_record.value["repository"] == repository
                ):
                    states[ident] = NodeState(
                        "not_authorized",
                        [
                            "owner approval was not valid when package "
                            "evidence was recorded"
                        ],
                    )
                elif any(
                    len({canonical_bytes(binding) for binding in bindings}) > 1
                    for bindings in approval_bindings.values()
                ):
                    states[ident] = NodeState(
                        "not_authorized",
                        ["required owner approvals disagree on the operation"],
                    )
                elif any(
                    approval.value["kind"] == "owner_item"
                    and any(
                        (
                            approval.value["operation_binding"]["source_commit"],
                            approval.value["operation_binding"][
                                "artifact_manifest_sha256"
                            ],
                        )
                        != identity
                        for identity in evidence_identities.get(repository, set())
                    )
                    for repository, approvals in approval_records.items()
                    for approval in approvals
                ):
                    states[ident] = NodeState(
                        "not_authorized",
                        [
                            "package evidence differs from the approved "
                            "operation artifact"
                        ],
                    )
                elif any(
                    binding["scope_reference"]
                    not in record.value["scopes"]
                    for repository, bindings in approval_bindings.items()
                    for binding in bindings
                    for record in present
                    if record.value["repository"] == repository
                ):
                    states[ident] = NodeState(
                        "not_authorized",
                        [
                            "approved scope is absent from package test evidence"
                        ],
                    )
                elif any(
                    binding["scope_reference"]
                    not in gate_decisions[dependency].value.get(
                        "scope_references", []
                    )
                    for dependency in node["requires"]
                    if dependency.startswith("G")
                    for bindings in approval_bindings.values()
                    for binding in bindings
                ):
                    states[ident] = NodeState(
                        "not_authorized",
                        [
                            "approved operation scope is not admitted by "
                            "a prerequisite gate"
                        ],
                    )
                else:
                    states[ident] = NodeState("passed", [])
            else:
                states[ident] = NodeState(
                    "in_progress", ["not all package tests passed"]
                )
            continue

        dep_states = [states[name] for name in node["requires"]]
        reasons = []
        if any(state.status in {"failed", "blocked", "not_authorized"} for state in dep_states):
            states[ident] = NodeState(
                "blocked", ["at least one required node failed, is blocked, or is not authorized"]
            )
            continue
        if any(state.status != "passed" for state in dep_states):
            states[ident] = NodeState(
                "in_progress", ["required nodes have not all passed"]
            )
            continue
        for owner_item in node["owner_needs"]:
            approval = owner_approvals.get((owner_item, ident, None))
            if approval is None or approval.value["decision"] != "approved":
                reasons.append(f"owner item {owner_item} is not approved for {ident}")
        decision = gate_decisions.get(ident)
        if decision is None:
            reasons.append(f"gate {ident} has no current owner decision")
        elif decision.value["decision"] != "passed":
            status = decision.value["decision"]
            states[ident] = NodeState(
                "not_authorized" if status == "not_authorized" else "failed",
                [f"gate decision is {status}"],
            )
            continue
        else:
            required_digests: set[str] = set()
            decision_time = parse_time(decision.value["signed_at"])
            for owner_item in node["owner_needs"]:
                approval = owner_approvals.get((owner_item, ident, None))
                if approval is not None and not valid_at(
                    approval, decision_time
                ):
                    reasons.append(
                        f"owner item {owner_item} was not valid when "
                        f"gate {ident} was signed"
                    )
            all_scope_sets: list[set[str]] = []
            privileged_scope_sets: list[set[str]] = []
            for dependency in node["requires"]:
                if dependency.startswith("WP-"):
                    dependency_node = nodes[dependency]
                    repositories = (
                        ["feed", "autopilot"]
                        if dependency_node["repository"] == "both"
                        else [dependency_node["repository"]]
                    )
                    for test_id in dependency_node["expected_test_ids"]:
                        for repository in repositories:
                            record = evidence_by_test.get(
                                (test_id, repository, dependency)
                            )
                            if record is None:
                                reasons.append(
                                    f"gate {ident} lacks evidence for "
                                    f"{test_id}/{repository}"
                                )
                            elif record.value["status"] == "passed":
                                required_digests.add(record.sha256)
                                record_scopes = set(record.value["scopes"])
                                all_scope_sets.append(record_scopes)
                                if dependency_node["mode"] in {
                                    "read_only",
                                    "live",
                                }:
                                    privileged_scope_sets.append(record_scopes)
                                if (
                                    parse_time(record.value["recorded_at"])
                                    > decision_time
                                ):
                                    reasons.append(
                                        f"gate {ident} predates witness "
                                        f"{record.value['test_id']}/"
                                        f"{repository}"
                                    )
                    if dependency_node["mode"] in {"read_only", "live"}:
                        expected_repositories = (
                            ["feed", "autopilot"]
                            if dependency_node["repository"] == "both"
                            else [dependency_node["repository"]]
                        )
                        for repository in expected_repositories:
                            for owner_item in dependency_node["owner_needs"]:
                                approval = owner_approvals.get(
                                    (
                                        owner_item,
                                        dependency,
                                        repository,
                                    )
                                )
                                if (
                                    approval is not None
                                    and approval.value["decision"] == "approved"
                                ):
                                    if not valid_at(
                                        approval, decision_time
                                    ):
                                        reasons.append(
                                            f"approval {approval.value['record_id']} "
                                            f"was not valid when gate {ident} "
                                            "was signed"
                                        )
                                    privileged_scope_sets.append(
                                        {
                                            approval.value[
                                                "operation_binding"
                                            ]["scope_reference"]
                                        }
                                    )
                elif dependency.startswith("G"):
                    gate_record = gate_decisions.get(dependency)
                    if (
                        gate_record is None
                        or gate_record.value["decision"] != "passed"
                    ):
                        reasons.append(
                            f"gate {ident} lacks passing decision for {dependency}"
                        )
                    else:
                        required_digests.add(gate_record.sha256)
                        if (
                            parse_time(gate_record.value["signed_at"])
                            > decision_time
                        ):
                            reasons.append(
                                f"gate {ident} predates gate decision "
                                f"{dependency}"
                            )
            cited = set(decision.value["evidence_digests"])
            admitted_scopes = set(decision.value.get("scope_references", []))
            scope_sets = privileged_scope_sets or all_scope_sets
            witnessed_scopes = (
                set.intersection(*scope_sets)
                if scope_sets
                else set()
            )
            unsupported_scopes = admitted_scopes - witnessed_scopes
            if node["requires"] and unsupported_scopes:
                reasons.append(
                    f"gate {ident} admitted scopes lack cited evidence: "
                    f"{', '.join(sorted(unsupported_scopes))}"
                )
            if cited != required_digests:
                missing = sorted(required_digests - cited)
                extra = sorted(cited - required_digests)
                reasons.append(
                    f"gate {ident} evidence digests differ from required witnesses "
                    f"(missing={missing!r}, extra={extra!r})"
                )
        states[ident] = (
            NodeState("passed", [])
            if not reasons
            else NodeState("blocked", reasons)
        )
    return states


def ready_packages(
    config: Config,
    records: RecordSet,
    states: dict[str, NodeState],
    as_of: datetime,
    verified_approval_ids: set[str] | None = None,
    checkout_snapshot: list[dict[str, Any]] | None = None,
) -> list[str]:
    verified_approval_ids = verified_approval_ids or set()
    active_approvals = active_record_versions(
        records.approvals,
        approval_version_key,
        "signed_at",
        "approval",
    )
    approvals = {
        (
            record.value["subject_id"],
            record.value["scope_id"],
            record.value.get("operation_binding", {}).get("repository"),
        ): record
        for record in active_approvals
        if record.value["record_id"] in verified_approval_ids
        and record.value["kind"] == "owner_item"
        and record.value["decision"] == "approved"
        and valid_at(record, as_of)
    }
    operation_approvals = {
        (
            record.value["scope_id"],
            record.value["operation_binding"]["repository"],
        ): record
        for record in active_approvals
        if record.value["record_id"] in verified_approval_ids
        and record.value["kind"] == "operation_approval"
        and record.value["subject_id"] == "OWNER"
        and record.value["decision"] == "approved"
        and valid_at(record, as_of)
    }
    checkouts_by_id = (
        {row["id"]: row for row in checkout_snapshot}
        if checkout_snapshot is not None
        else None
    )
    registered_checkout_ids = {
        row["id"] for row in config.checkouts["checkouts"]
    }
    ready = []
    for package in config.catalog["packages"]:
        ident = package["id"]
        if states[ident].status in {
            "passed",
            "failed",
            "blocked",
            "not_authorized",
        }:
            continue
        if any(states[name].status != "passed" for name in package["requires"]):
            continue
        if (
            checkouts_by_id is not None
            and package["mode"] in ACTION_FOR_MODE
            and (
                set(checkouts_by_id) != registered_checkout_ids
                or any(
                    row["clean"] is not True
                    or row["current_branch"]
                    != row["default_branch"]
                    or row["head"] != row["default_ref"]
                    for row in checkouts_by_id.values()
                )
            )
        ):
            continue
        expected_repositories = (
            ["feed", "autopilot"]
            if package["repository"] == "both"
            else [package["repository"]]
        )
        approval_conflict = False
        for repository in expected_repositories:
            records_for_repository = []
            if package["owner_needs"]:
                required_approvals = [
                    approvals.get((owner, ident, repository))
                    for owner in package["owner_needs"]
                ]
                if any(record is None for record in required_approvals):
                    approval_conflict = True
                    break
                records_for_repository.extend(
                    record
                    for record in required_approvals
                    if record is not None
                )
            elif package["mode"] in ACTION_FOR_MODE:
                record = operation_approvals.get((ident, repository))
                if record is None:
                    approval_conflict = True
                    break
                records_for_repository.append(record)
            if (
                not approval_conflict
                and len(
                    {
                        canonical_bytes(
                            record.value["operation_binding"]
                        )
                        for record in records_for_repository
                    }
                )
                > 1
            ):
                approval_conflict = True
            if not approval_conflict and records_for_repository:
                binding = records_for_repository[0].value[
                    "operation_binding"
                ]
                checkout = (
                    checkouts_by_id.get(
                        binding["repository"]
                    )
                    if checkouts_by_id is not None
                    else None
                )
                if (
                    not valid_scope_reference(
                        binding.get("scope_reference")
                    )
                    or (
                        checkouts_by_id is not None
                        and (
                            checkout is None
                            or checkout["clean"] is not True
                            or checkout["current_branch"]
                            != checkout["default_branch"]
                            or checkout["head"]
                            != checkout["default_ref"]
                            or binding["source_commit"]
                            != checkout["head"]
                        )
                    )
                    or verify_gate_scope(
                        config,
                        package,
                        {"scope_reference": binding["scope_reference"]},
                        active_approvals,
                        verified_approval_ids,
                        as_of,
                    )
                ):
                    approval_conflict = True
            if approval_conflict:
                break
        if approval_conflict:
            continue
        ready.append(ident)
    return sorted(ready)


def verify_gate_scope(
    config: Config,
    package: dict[str, Any],
    ticket: dict[str, Any],
    active_approvals: list[Record],
    verified_approval_ids: set[str],
    as_of: datetime,
) -> list[str]:
    del config
    decisions = {
        record.value["subject_id"]: record
        for record in active_approvals
        if record.value["kind"] == "gate_decision"
        and record.value["record_id"] in verified_approval_ids
        and valid_at(record, as_of)
    }
    problems: list[str] = []
    for dependency in package["requires"]:
        if not dependency.startswith("G"):
            continue
        decision = decisions.get(dependency)
        if decision is None:
            continue
        if ticket["scope_reference"] not in decision.value.get(
            "scope_references", []
        ):
            problems.append(
                f"gate {dependency} does not admit ticket scope "
                f"{ticket['scope_reference']}"
            )
    return problems


def verify_ticket(
    config: Config,
    ticket: dict[str, Any],
    records: RecordSet,
    workspace_root: Path,
    owner_allowed_signers: Path,
    owner_signature_identity: str,
    owner_signature_namespace: str,
    signer_bytes: bytes | None = None,
) -> dict[str, Any]:
    validate_json(ticket, config.schemas["live-ticket.schema.json"])
    as_of = utc_now()
    as_of_monotonic = monotonic_now()
    problems: list[str] = []
    allowed_signers = require_private_path(
        config,
        owner_allowed_signers,
        workspace_root,
        "owner allowed-signers file",
    )
    if signer_bytes is None:
        signer_bytes = read_bytes(allowed_signers)
    scope_reference = ticket["scope_reference"]
    if not valid_scope_reference(scope_reference):
        problems.append("scope reference must be an opaque relative reference")
    try:
        initial_checkouts = verify_checkouts(
            config,
            workspace_root,
            require_clean=True,
            require_default_branch=True,
        )
        initial_ticket_checkout = next(
            row
            for row in initial_checkouts
            if row["id"] == ticket["repository"]
        )
        if initial_ticket_checkout["head"] != ticket["source_commit"]:
            problems.append(
                "initial ticket checkout HEAD differs from signed commit"
            )
        initial_by_id = {
            item["id"]: item for item in initial_checkouts
        }
        initial_tips = {
            item["id"]: item["default_ref"] for item in initial_checkouts
        }
    except CheckError as error:
        return {
            "runnable": False,
            "ticket_id": ticket["ticket_id"],
            "package_id": ticket["package_id"],
            "mode": ticket["mode"],
            "problems": [f"checkout registration failed: {error}"],
        }
    if ticket["source_pins_sha256"] != config.pins_sha256:
        problems.append("source pins are stale")
    expires = parse_time(ticket["expires_at"])
    created = parse_time(ticket["created_at"])
    if created > expires:
        problems.append("ticket expiry is before creation")
    if not (created <= as_of < expires):
        problems.append("ticket is not currently valid")

    packages = {item["id"]: item for item in config.catalog["packages"]}
    package = packages.get(ticket["package_id"])
    if package is None:
        return {"runnable": False, "problems": [f"unknown package {ticket['package_id']}"]}
    if package["mode"] != ticket["mode"]:
        problems.append(
            f"ticket mode {ticket['mode']} differs from package mode {package['mode']}"
        )
    if package["repository"] not in {"both", ticket["repository"]}:
        problems.append("ticket repository differs from package boundary")
    if ticket["action"] != ACTION_FOR_MODE.get(package["mode"]):
        problems.append("ticket action differs from package mode")
    azure_changes = package["mode"] == "live"
    if ticket["azure_changes"] is not azure_changes:
        problems.append("ticket azure_changes flag differs from package mode")
    if ticket["workload_alert_mutations"] is not package["workload_alert_mutations"]:
        problems.append("ticket workload mutation flag differs from package")
    if azure_changes and (
        "parameter_manifest_sha256" not in ticket
        or "template_manifest_sha256" not in ticket
    ):
        problems.append(
            "Azure mutation ticket lacks template or parameter manifest digest"
        )
    if not azure_changes and (
        "parameter_manifest_sha256" in ticket
        or "template_manifest_sha256" in ticket
    ):
        problems.append(
            "non-live ticket contains template or parameter artifact digest"
        )

    verified_approval_ids, signature_failures = verify_approval_signatures(
        records,
        allowed_signers,
        owner_signature_identity,
        owner_signature_namespace,
        signer_bytes=signer_bytes,
    )
    states = evaluate_records(
        config,
        records,
        workspace_root,
        as_of,
        verified_approval_ids=verified_approval_ids,
        trusted_checkout_tips=initial_tips,
    )
    package_state = states[package["id"]]
    if package_state.status in {"failed", "blocked", "not_authorized"}:
        problems.append(
            f"package {package['id']} is {package_state.status}: "
            + "; ".join(package_state.reasons)
        )
    for dependency in package["requires"]:
        if states[dependency].status != "passed":
            problems.append(
                f"dependency {dependency} is {states[dependency].status}: "
                + "; ".join(states[dependency].reasons)
            )

    active_approvals = active_record_versions(
        records.approvals,
        approval_version_key,
        "signed_at",
        "approval",
    )
    approvals = {
        record.value["record_id"]: record for record in records.approvals
    }
    active_ids = {record.value["record_id"] for record in active_approvals}
    problems.extend(
        verify_gate_scope(
            config,
            package,
            ticket,
            active_approvals,
            verified_approval_ids,
            as_of,
        )
    )
    referenced: set[str] = set(ticket["approval_ids"])
    if referenced - set(approvals):
        problems.append(
            f"approval IDs are missing: {sorted(referenced - set(approvals))!r}"
        )
    required_owners = set(package["owner_needs"])
    found_owners: set[str] = set()
    found_operation_approvals = 0
    for approval_id in sorted(referenced & set(approvals)):
        record = approvals[approval_id]
        if approval_id not in active_ids:
            problems.append(f"approval {approval_id} was superseded")
            continue
        value = record.value
        expected_kind = "owner_item" if required_owners else "operation_approval"
        expected_subject = (
            value["subject_id"] in required_owners
            if required_owners
            else value["subject_id"] == "OWNER"
        )
        if (
            value["kind"] != expected_kind
            or value["scope_id"] != package["id"]
            or not expected_subject
            or value["decision"] != "approved"
            or not valid_at(record, as_of)
            or approval_id not in verified_approval_ids
        ):
            problems.append(
                f"approval {approval_id} is not a valid approval for "
                f"{package['id']}"
            )
            continue
        binding = value.get("operation_binding")
        if (
            binding is None
            or binding.get("action") != ticket["action"]
            or binding.get("repository") != ticket["repository"]
            or binding.get("scope_reference") != ticket["scope_reference"]
            or binding.get("source_commit") != ticket["source_commit"]
            or binding.get("artifact_manifest_sha256")
            != ticket["artifact_manifest_sha256"]
            or binding.get("parameter_manifest_sha256")
            != ticket.get("parameter_manifest_sha256")
            or binding.get("template_manifest_sha256")
            != ticket.get("template_manifest_sha256")
        ):
            problems.append(
                f"approval {approval_id} operation binding differs from ticket"
            )
            continue
        signed_at = parse_time(value["signed_at"])
        valid_until = parse_time(value["valid_until"])
        if signed_at > created:
            problems.append(
                f"approval {approval_id} was signed after ticket creation"
            )
            continue
        if expires > valid_until:
            problems.append(
                f"approval {approval_id} expires before the ticket"
            )
            continue
        if required_owners:
            found_owners.add(value["subject_id"])
        else:
            found_operation_approvals += 1
    for approval_id, detail in sorted(signature_failures.items()):
        if approval_id in referenced:
            problems.append(
                f"approval {approval_id} signature did not verify: {detail}"
            )
    missing_owners = required_owners - found_owners
    if missing_owners:
        problems.append(
            "owner items are not approved for this ticket: "
            + ", ".join(sorted(missing_owners))
        )
    if not required_owners and found_operation_approvals == 0:
        problems.append("ticket has no valid signed operation approval")

    manifest = next(
        (
            record
            for record in records.artifacts
            if record.sha256 == ticket["artifact_manifest_sha256"]
        ),
        None,
    )
    if manifest is None:
        problems.append("artifact manifest digest is unavailable")
    else:
        if manifest.value["package_id"] != package["id"]:
            problems.append("artifact manifest belongs to another package")
        if manifest.value["repository"] != ticket["repository"]:
            problems.append("artifact manifest belongs to another repository")
        if manifest.value["commit"] != ticket["source_commit"]:
            problems.append("artifact manifest and ticket commits differ")
        manifest_created = parse_time(manifest.value["created_at"])
        if manifest_created > created or manifest_created > as_of:
            problems.append("artifact manifest is newer than the ticket")
        if azure_changes:
            inputs = execution_inputs(manifest.value, str(manifest.path))
            if set(inputs) != {"parameter", "template"}:
                problems.append(
                    "artifact manifest lacks exact template and parameter inputs"
                )
            parameter_digest = ticket.get("parameter_manifest_sha256")
            template_digest = ticket.get("template_manifest_sha256")
            if parameter_digest == template_digest:
                problems.append("template and parameter digests must differ")
            if (
                "parameter" in inputs
                and parameter_digest != inputs["parameter"]["sha256"]
            ):
                problems.append(
                    "parameter manifest digest differs from artifact input"
                )
            if (
                "template" in inputs
                and template_digest != inputs["template"]["sha256"]
            ):
                problems.append(
                    "template manifest digest differs from artifact input"
                )
        checkouts = checkout_by_repository(config, workspace_root)
        try:
            verify_artifact_manifest(
                manifest,
                package,
                checkouts[ticket["repository"]],
                require_head=True,
                execution_input_paths=authorized_execution_input_paths(
                    config, package, ticket["repository"]
                ),
            )
        except CheckError as error:
            problems.append(f"artifact verification failed: {error}")
    try:
        final_checkouts = verify_checkouts(
            config,
            workspace_root,
            require_clean=True,
            require_default_branch=True,
        )
        final_ticket_checkout = next(
            row
            for row in final_checkouts
            if row["id"] == ticket["repository"]
        )
        if final_ticket_checkout["head"] != ticket["source_commit"]:
            problems.append(
                "final ticket checkout HEAD differs from signed commit"
            )
        if any(not item["clean"] for item in final_checkouts):
            problems.append("final checkout snapshot is dirty")
        final_by_id = {item["id"]: item for item in final_checkouts}
        if initial_by_id != final_by_id:
            problems.append("checkout snapshot changed during ticket verification")
    except CheckError as error:
        problems.append(f"checkout snapshot changed during verification: {error}")
    final_as_of = utc_now()
    final_monotonic = monotonic_now()
    try:
        verify_clock_pair(
            as_of,
            as_of_monotonic,
            final_as_of,
            final_monotonic,
        )
    except CheckError as error:
        problems.append(str(error))
    if final_as_of < as_of:
        problems.append("UTC clock moved backwards before final verification")
    if final_as_of < as_of:
        problems.append("UTC clock moved backwards during verification")
    if not (created <= final_as_of < expires):
        problems.append("ticket expired or became invalid during verification")
    for approval_id in referenced & set(approvals):
        record = approvals[approval_id]
        if approval_id in active_ids and not valid_at(record, final_as_of):
            problems.append(
                f"approval {approval_id} expired during verification"
            )
    try:
        final_states = evaluate_records(
            config,
            records,
            workspace_root,
            final_as_of,
            verified_approval_ids=verified_approval_ids,
            verify_environment=False,
        )
        final_package_state = final_states[package["id"]]
        if final_package_state.status in {
            "failed",
            "blocked",
            "not_authorized",
        }:
            problems.append(
                f"package {package['id']} became "
                f"{final_package_state.status} during verification"
            )
        for dependency in package["requires"]:
            if final_states[dependency].status != "passed":
                problems.append(
                    f"dependency {dependency} became "
                    f"{final_states[dependency].status} during verification"
                )
    except CheckError as error:
        problems.append(f"final state verification failed: {error}")
    direct_gates = {
        dependency
        for dependency in package["requires"]
        if dependency.startswith("G")
    }
    for record in active_approvals:
        if (
            record.value["kind"] == "gate_decision"
            and record.value["subject_id"] in direct_gates
            and record.value["record_id"] in verified_approval_ids
            and not valid_at(record, final_as_of)
        ):
            problems.append(
                f"gate {record.value['subject_id']} expired during verification"
            )
    try:
        verify_record_snapshot(records)
    except CheckError as error:
        problems.append(str(error))
    try:
        reject_link_ancestors(
            allowed_signers, "owner allowed-signers file"
        )
        if is_link(allowed_signers):
            raise CheckError(
                "owner allowed-signers file became a link"
            )
        if sha256_file(allowed_signers) != sha256_bytes(signer_bytes):
            problems.append(
                "owner allowed-signers file changed during verification"
            )
    except CheckError as error:
        problems.append(str(error))
    return_states: dict[str, NodeState] | None = None
    return_as_of: datetime | None = None
    state_stable = False
    clock_boundaries = state_clock_boundaries(records)
    last_clock = final_as_of
    for _ in range(3):
        evaluation_as_of = utc_now()
        evaluation_monotonic = monotonic_now()
        try:
            verify_clock_pair(
                as_of,
                as_of_monotonic,
                evaluation_as_of,
                evaluation_monotonic,
            )
        except CheckError as error:
            problems.append(str(error))
            break
        if evaluation_as_of < last_clock:
            problems.append(
                "UTC clock moved backwards during final state evaluation"
            )
            break
        last_clock = evaluation_as_of
        try:
            candidate_states = evaluate_records(
                config,
                records,
                workspace_root,
                evaluation_as_of,
                verified_approval_ids=verified_approval_ids,
                verify_environment=False,
            )
        except CheckError as error:
            problems.append(f"return-time state verification failed: {error}")
            break
        confirmed_as_of = utc_now()
        confirmed_monotonic = monotonic_now()
        try:
            verify_clock_pair(
                as_of,
                as_of_monotonic,
                confirmed_as_of,
                confirmed_monotonic,
            )
        except CheckError as error:
            problems.append(str(error))
            break
        if confirmed_as_of < last_clock:
            problems.append(
                "UTC clock moved backwards during final state confirmation"
            )
            break
        last_clock = confirmed_as_of
        try:
            crossed = state_clock_crossed(
                clock_boundaries,
                created,
                expires,
                evaluation_as_of,
                confirmed_as_of,
            )
        except CheckError as error:
            problems.append(str(error))
            break
        if not crossed:
            return_states = candidate_states
            return_as_of = confirmed_as_of
            state_stable = True
            break
    if not state_stable or return_as_of is None or return_states is None:
        problems.append("authorization time did not stabilize at return")
    elif return_states:
        return_package_state = return_states[package["id"]]
        if return_package_state.status in {
            "failed",
            "blocked",
            "not_authorized",
        }:
            problems.append(
                f"package {package['id']} is "
                f"{return_package_state.status} at return"
            )
        for dependency in package["requires"]:
            if return_states[dependency].status != "passed":
                problems.append(
                    f"dependency {dependency} is "
                    f"{return_states[dependency].status} at return"
                )
    if return_as_of is not None and not (
        created <= return_as_of < expires
    ):
        problems.append("ticket expired before the verifier returned")
    if return_as_of is not None:
        for approval_id in referenced & set(approvals):
            record = approvals[approval_id]
            if approval_id in active_ids and not valid_at(
                record, return_as_of
            ):
                problems.append(
                    f"approval {approval_id} expired before return"
                )
    try:
        verify_record_snapshot(records)
    except CheckError as error:
        problems.append(str(error))
    try:
        reject_link_ancestors(
            allowed_signers, "owner allowed-signers file"
        )
        if is_link(allowed_signers):
            raise CheckError(
                "owner allowed-signers file became a link"
            )
        if sha256_file(allowed_signers) != sha256_bytes(signer_bytes):
            problems.append(
                "owner allowed-signers file changed during verification"
            )
        verify_record_snapshot(records)
        if sha256_file(allowed_signers) != sha256_bytes(signer_bytes):
            problems.append(
                "owner allowed-signers file changed after final record scan"
            )
        if sha256_file(allowed_signers) != sha256_bytes(signer_bytes):
            problems.append(
                "owner allowed-signers file changed after final record scan"
            )
    except CheckError as error:
        problems.append(str(error))

    def recheck_final_private_generation(message: str) -> None:
        try:
            verify_record_snapshot(records)
        except CheckError as error:
            problems.append(str(error))
        try:
            reject_link_ancestors(
                allowed_signers, "owner allowed-signers file"
            )
            if is_link(allowed_signers):
                raise CheckError(
                    "owner allowed-signers file became a link"
                )
            if sha256_file(allowed_signers) != sha256_bytes(signer_bytes):
                problems.append(message)
        except CheckError as error:
            problems.append(str(error))

    sealed_by_id: dict[str, dict[str, Any]] | None = None

    def seal_checkout_generation() -> bool:
        nonlocal sealed_by_id
        try:
            sealed_checkouts = verify_checkouts(
                config,
                workspace_root,
                require_clean=True,
                require_default_branch=True,
            )
            sealed_ticket_checkout = next(
                row
                for row in sealed_checkouts
                if row["id"] == ticket["repository"]
            )
            if sealed_ticket_checkout["head"] != ticket["source_commit"]:
                problems.append(
                    "sealed ticket checkout HEAD differs from signed commit"
                )
            current_by_id = {
                item["id"]: item for item in sealed_checkouts
            }
            if current_by_id != initial_by_id:
                problems.append(
                    "checkout changed before ticket verdict"
                )
            if sealed_by_id is not None and current_by_id != sealed_by_id:
                problems.append(
                    "checkout generation changed while sealing ticket verdict"
                )
            sealed_by_id = current_by_id
        except CheckError as error:
            problems.append(f"sealed checkout verification failed: {error}")
            return False
        return True

    for generation in range(2):
        if not seal_checkout_generation():
            break
        if generation == 1:
            recheck_final_private_generation(
                "owner allowed-signers file changed during checkout sealing"
            )
    recheck_final_private_generation(
        "owner allowed-signers file changed after checkout sealing"
    )
    seal_checkout_generation()
    recheck_final_private_generation(
        "owner allowed-signers file changed after final checkout sealing"
    )
    post_io_as_of = utc_now()
    post_io_monotonic = monotonic_now()
    try:
        verify_clock_pair(
            as_of,
            as_of_monotonic,
            post_io_as_of,
            post_io_monotonic,
        )
    except CheckError as error:
        problems.append(str(error))
    if return_as_of is not None:
        try:
            if state_clock_crossed(
                clock_boundaries,
                created,
                expires,
                return_as_of,
                post_io_as_of,
            ):
                problems.append(
                    "authorization validity changed after final state evaluation"
                )
        except CheckError as error:
            problems.append(str(error))
    if not (created <= post_io_as_of < expires):
        problems.append("ticket expired after checkout sealing")
    return {
        "runnable": not problems,
        "ticket_id": ticket["ticket_id"],
        "package_id": package["id"],
        "mode": package["mode"],
        "problems": problems,
        "records_inventory_sha256": records.inventory_sha256,
        "owner_allowed_signers_sha256": sha256_bytes(signer_bytes),
    }


def emit(value: Any) -> None:
    print(json.dumps(value, indent=2, sort_keys=True))


def command_verify(args: argparse.Namespace) -> int:
    config = load_config()
    workspace_root = Path(args.workspace_root)
    sources = verify_sources(
        config, Path(args.governance_root), workspace_root
    )
    checkouts = verify_checkouts(
        config,
        workspace_root,
        expected_owner=args.expected_owner,
        require_clean=args.require_clean,
    )
    emit(
        {
            "ok": True,
            "pins_sha256": config.pins_sha256,
            "sources": sources,
            "checkouts": checkouts,
        }
    )
    return 0


def command_status(args: argparse.Namespace) -> int:
    config = load_config()
    workspace_root = Path(args.workspace_root)
    records_dir = require_private_path(
        config, Path(args.records_dir), workspace_root, "records directory"
    )
    verify_sources(config, Path(args.governance_root), workspace_root)
    checkouts = verify_checkouts(config, workspace_root)
    records = load_records(config, records_dir)
    if args.owner_allowed_signers:
        allowed_signers = require_private_path(
            config,
            Path(args.owner_allowed_signers),
            workspace_root,
            "owner allowed-signers file",
        )
        verified_ids, signature_failures = verify_approval_signatures(
            records,
            allowed_signers,
            args.owner_signature_identity,
            args.owner_signature_namespace,
        )
    else:
        verified_ids, signature_failures = set(), {}
    as_of = parse_time(args.as_of) if args.as_of else utc_now()
    states = evaluate_records(
        config,
        records,
        workspace_root,
        as_of,
        verified_approval_ids=verified_ids,
        trusted_checkout_tips={
            row["id"]: row["default_ref"] for row in checkouts
        },
    )
    ready = ready_packages(
        config,
        records,
        states,
        as_of,
        verified_ids,
        checkouts,
    )
    output = {
        ident: {"status": state.status, "reasons": state.reasons}
        for ident, state in states.items()
    }
    emit(
        {
            "ok": True,
            "as_of": as_of.isoformat(),
            "nodes": output,
            "ready_packages": ready,
            "owner_signatures": {
                "verified": sorted(verified_ids),
                "failures": signature_failures,
            },
        }
    )
    return 0


def command_ticket(args: argparse.Namespace) -> int:
    config = load_config()
    workspace_root = Path(args.workspace_root)
    verify_sources(config, Path(args.governance_root), workspace_root)
    records_dir = require_private_path(
        config, Path(args.records_dir), workspace_root, "records directory"
    )
    ticket_path = require_private_path(
        config, Path(args.ticket), workspace_root, "ticket"
    )
    allowed_signers = require_private_path(
        config,
        Path(args.owner_allowed_signers),
        workspace_root,
        "owner allowed-signers file",
    )
    signer_bytes = read_bytes(allowed_signers)
    records = load_records(config, records_dir)
    ticket = load_json(ticket_path)
    result = verify_ticket(
        config,
        ticket,
        records,
        workspace_root,
        allowed_signers,
        args.owner_signature_identity,
        args.owner_signature_namespace,
        signer_bytes=signer_bytes,
    )
    emit(result)
    return 0 if result["runnable"] else 1


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description=__doc__)
    commands = result.add_subparsers(dest="command", required=True)

    verify = commands.add_parser(
        "verify", help="Verify the source pins and both registered checkouts."
    )
    verify.add_argument("--governance-root", required=True)
    verify.add_argument("--workspace-root", required=True)
    verify.add_argument("--expected-owner")
    verify.add_argument("--require-clean", action="store_true")
    verify.set_defaults(run=command_verify)

    status = commands.add_parser(
        "status", help="Evaluate private evidence and dependency readiness."
    )
    status.add_argument("--records-dir", required=True)
    status.add_argument("--workspace-root", required=True)
    status.add_argument("--governance-root", required=True)
    status.add_argument("--as-of")
    status.add_argument("--owner-allowed-signers")
    status.add_argument("--owner-signature-identity")
    status.add_argument("--owner-signature-namespace")
    status.set_defaults(run=command_status)

    ticket = commands.add_parser(
        "ticket", help="Check whether one execution ticket is runnable. It never runs it."
    )
    ticket.add_argument("--governance-root", required=True)
    ticket.add_argument("--records-dir", required=True)
    ticket.add_argument("--workspace-root", required=True)
    ticket.add_argument("--ticket", required=True)
    ticket.add_argument("--owner-allowed-signers", required=True)
    ticket.add_argument("--owner-signature-identity", required=True)
    ticket.add_argument("--owner-signature-namespace", required=True)
    ticket.set_defaults(run=command_ticket)
    return result


def main() -> int:
    arguments = parser().parse_args()
    try:
        return arguments.run(arguments)
    except CheckError as error:
        emit({"ok": False, "error": str(error)})
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
