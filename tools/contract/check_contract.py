#!/usr/bin/env python3
"""Validate Augur's typed offline contracts and pinned feed bundle."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import stat
import sys
import uuid
from datetime import datetime, timedelta, timezone
from fractions import Fraction
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
PIN_PATH = Path("contracts/feed/herald-v2.pin.json")
SHA256 = re.compile(r"^[0-9a-f]{64}$")
COMMIT = re.compile(r"^[0-9a-f]{40}$")
SYMBOL = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
CARD_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,111}$")
SAFE_VERSION_PATTERN = (
    r"(?:[1-9][0-9]{0,14}|"
    r"[1-8][0-9]{15}|"
    r"900[0-6][0-9]{12}|"
    r"90070[0-9]{11}|"
    r"90071[0-8][0-9]{10}|"
    r"900719[0-8][0-9]{9}|"
    r"9007199[0-1][0-9]{8}|"
    r"90071992[0-4][0-9]{7}|"
    r"900719925[0-3][0-9]{6}|"
    r"9007199254[0-6][0-9]{5}|"
    r"90071992547[0-3][0-9]{4}|"
    r"9007199254740[0-8][0-9]{2}|"
    r"90071992547409[0-8][0-9]|"
    r"9007199254740990|"
    r"9007199254740991)"
)
CARD_REF = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._-]{0,111}:"
    + SAFE_VERSION_PATTERN
    + r"$"
)
MODEL_REF = re.compile(
    r"^model:[A-Za-z0-9][A-Za-z0-9._-]{0,121}$"
)
ROUTE_KEY = re.compile(
    r"^route:[A-Za-z0-9][A-Za-z0-9._-]{0,121}$"
)
UINT_MONTH = re.compile(
    r"^(?!0000)[0-9]{4}-(0[1-9]|1[0-2])$"
)
TIME_PATTERN = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T"
    r"[0-9]{2}:[0-9]{2}:[0-9]{2}Z$"
)
MAX_DIMENSIONS = 8
MAX_VALUES_PER_DIMENSION = 25
MAX_SERIES = 10_000
MAX_SAFE_INTEGER = 9_007_199_254_740_991
MAX_LIST_ITEMS = 25
MAX_JSON_DEPTH = 64
SUPPORTED_SCHEMA_KEYWORDS = frozenset(
    {
        "$defs",
        "$id",
        "$ref",
        "$schema",
        "additionalProperties",
        "allOf",
        "anyOf",
        "const",
        "contains",
        "description",
        "else",
        "enum",
        "format",
        "if",
        "items",
        "maxItems",
        "maxLength",
        "maxProperties",
        "maximum",
        "minItems",
        "minLength",
        "minProperties",
        "minimum",
        "not",
        "oneOf",
        "pattern",
        "properties",
        "required",
        "then",
        "title",
        "type",
        "uniqueItems",
    }
)
EXECUTABLE_TOKENS = frozenset(
    {
        "bash",
        "cmd",
        "curl",
        "exe",
        "iex",
        "invoke",
        "jscript",
        "kubectl",
        "perl",
        "powershell",
        "pwsh",
        "python",
        "script",
        "sh",
        "shell",
        "ssh",
        "vbscript",
        "wget",
        "wscript",
    }
)
SCRIPT_WORDS = (
    "description",
    "descriptive",
    "manuscript",
    "prescription",
    "scripture",
    "subscript",
    "subscription",
    "transcript",
)
EXECUTABLE_COMPOUND = re.compile(
    r"(?:call|do|exec|get|inline|launch|my|open|"
    r"run|start|use|win)[0-9]*"
    r"(?:(?:bash|cmd|curl|iex|invoke|node|perl|"
    r"powershell|pwsh|python|script|shell|ssh|wget)"
    r"[0-9a-z]*|"
    r"(?:az|exe|sh)(?:[0-9]+|app|command|core|exe|"
    r"expression|file|item|json|line|now|rest|run|"
    r"script|shell|txt|webrequest|xml|yaml|yml)?)$"
)
SHORT_EXECUTABLE = re.compile(
    r"^(?:az|exe|sh)(?:[0-9]+|app|command|core|exe|"
    r"expression|file|item|json|line|now|rest|run|"
    r"script|shell|txt|webrequest|xml|yaml|yml)?$"
)
DIGIT_INTERLEAVED_SHORT = re.compile(
    r"(?:a[0-9]+z|e[0-9]+x[0-9]+e|s[0-9]+h)"
)
ATTACHED_AZ = re.compile(r"az[0-9]+")
SAFE_SCRIPT_TERM = re.compile(
    r"(?<![a-z0-9])script-substring(?![a-z0-9])",
    re.IGNORECASE,
)
EXECUTABLE_PREFIX_END = re.compile(
    r"(?:call|do|exec|get|inline|launch|my|open|run|start|use|win)"
    r"[0-9]*$",
    re.IGNORECASE,
)
SAFE_EXECUTABLE_COMPONENT = re.compile(
    r"(?<![A-Za-z0-9])(?:az[12]|script-substring)"
    r"(?![A-Za-z0-9])",
    re.IGNORECASE,
)
OPERATIONS = {"upsert", "cleanup"}
COMMANDS = {
    "stop_apply",
    "stop_learning",
    "suspend_scope",
    "return_to_people",
    "retire_approval",
    "replay",
}
OUTCOMES = {
    "observed",
    "converged",
    "no_rule_needed",
    "pending_knowledge",
    "unsupported",
    "awaiting_approval",
    "over_budget",
    "opted_out",
    "blocked",
    "failed_retrying",
    "needs_human",
    "cleaned",
    "settling",
    "covered_by_others",
    "left_to_people",
}
HOLD_STATUSES = {
    "reserved",
    "committed",
    "reconciled",
    "released",
}


class ContractError(ValueError):
    pass


class SchemaDefinitionError(ContractError):
    pass


def canonical_json_bytes(value: Any) -> bytes:
    try:
        _assert_json_value(value)
        return json.dumps(
            value,
            allow_nan=False,
            ensure_ascii=True,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
    except (RecursionError, TypeError, ValueError) as error:
        raise ContractError(
            f"Value cannot be encoded as canonical JSON: {error}"
        ) from error


def document_hash(
    value: dict[str, Any], *, excluded: set[str] | None = None
) -> str:
    omitted = excluded or set()
    canonical = {
        key: child
        for key, child in value.items()
        if key not in omitted
    }
    return hashlib.sha256(canonical_json_bytes(canonical)).hexdigest()


def canonical_id(prefix: str, *parts: Any) -> str:
    if (
        not isinstance(prefix, str)
        or not 1 <= len(prefix) <= 95
        or SYMBOL.fullmatch(prefix) is None
        or len(parts) == 0
        or not all(
            isinstance(part, (str, int))
            and not isinstance(part, bool)
            for part in parts
        )
    ):
        raise ContractError(
            "Canonical IDs need a prefix and at least one string/integer part"
        )
    if any(
        isinstance(part, str)
        and not 1 <= len(part) <= 256
        for part in parts
    ):
        raise ContractError("Canonical ID string part is out of bounds")
    if any(
        isinstance(part, int)
        and abs(part) > MAX_SAFE_INTEGER
        for part in parts
    ):
        raise ContractError("Canonical ID integer part is out of bounds")
    digest = hashlib.sha256(
        canonical_json_bytes([prefix, *parts])
    ).hexdigest()[:32]
    return f"{prefix}:{digest}"


def require_object(value: Any, where: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ContractError(f"{where}: expected an object")
    if any(not isinstance(key, str) for key in value):
        raise ContractError(f"{where}: object keys must be strings")
    return value


def require_exact_keys(
    value: dict[str, Any], expected: set[str], where: str
) -> None:
    if set(value) != expected:
        raise ContractError(
            f"{where}: fields differ "
            f"(missing={sorted(expected - set(value))!r}, "
            f"extra={sorted(set(value) - expected)!r})"
        )


def require_string(
    value: Any,
    where: str,
    *,
    minimum: int = 1,
    maximum: int = 256,
    pattern: re.Pattern[str] | None = None,
) -> str:
    if (
        not isinstance(value, str)
        or not minimum <= len(value) <= maximum
        or value != value.strip()
        or any(
            ord(character) < 0x20 or ord(character) > 0x7E
            for character in value
        )
    ):
        raise ContractError(
            f"{where}: expected a trimmed printable ASCII string "
            f"of length {minimum}..{maximum}"
        )
    if pattern is not None and pattern.fullmatch(value) is None:
        raise ContractError(f"{where}: value does not match its pattern")
    return value


def parse_time(value: Any, where: str) -> datetime:
    text = require_string(value, where, maximum=32)
    if TIME_PATTERN.fullmatch(text) is None:
        raise ContractError(f"{where}: expected UTC whole-second time")
    try:
        parsed = datetime.fromisoformat(
            text[:-1] + "+00:00"
        )
    except ValueError as error:
        raise ContractError(f"{where}: invalid calendar time") from error
    return parsed


def require_utc_instant(
    value: Any, where: str
) -> datetime:
    if (
        not isinstance(value, datetime)
        or value.tzinfo is None
        or value.utcoffset() != timedelta(0)
    ):
        raise ContractError(
            f"{where}: expected an aware UTC datetime"
        )
    return value


def require_hash(value: Any, where: str) -> str:
    return require_string(
        value,
        where,
        minimum=64,
        maximum=64,
        pattern=SHA256,
    )


def require_unique_strings(
    value: Any,
    where: str,
    *,
    maximum: int = MAX_LIST_ITEMS,
    item_pattern: re.Pattern[str] | None = None,
    item_maximum: int = 256,
) -> list[str]:
    if not isinstance(value, list) or not 1 <= len(value) <= maximum:
        raise ContractError(f"{where}: expected 1..{maximum} strings")
    rows = [
        require_string(item, f"{where}[{index}]", maximum=256)
        if item_pattern is None
        else require_string(
            item,
            f"{where}[{index}]",
            maximum=item_maximum,
            pattern=item_pattern,
        )
        for index, item in enumerate(value)
    ]
    if len(rows) != len(set(rows)):
        raise ContractError(f"{where}: values must be unique")
    return rows


def _executable_scan_value(value: str) -> str:
    return SAFE_EXECUTABLE_COMPONENT.sub(
        "allowedterm", value
    )


def _executable_tokens(
    value: str,
) -> tuple[set[str], set[str], list[str]]:
    value = _executable_scan_value(value)
    raw = {
        token
        for token in re.split(
            r"[^a-z0-9]+", value.casefold()
        )
        if token
    }
    acronym_split = re.sub(
        r"([A-Z]+)([A-Z][a-z])", r"\1 \2", value
    )
    acronym_split = re.sub(
        r"(?<=[A-Z])"
        r"(?=(?:AZ|CMD|EXE|IEX|SH)(?:[A-Z0-9]|$))",
        " ",
        acronym_split,
    )
    word_split = re.sub(
        r"([a-z0-9])([A-Z])", r"\1 \2", acronym_split
    )
    digit_split = re.sub(
        r"([A-Za-z])([0-9])", r"\1 \2", word_split
    )
    letter_split = re.sub(
        r"([0-9])([A-Za-z])", r"\1 \2", digit_split
    )
    ordered = [
        token
        for token in re.split(
            r"[^a-z0-9]+", letter_split.casefold()
        )
        if token
    ]
    return set(ordered), raw, ordered


def _has_executable_name(value: str) -> bool:
    for match in SAFE_SCRIPT_TERM.finditer(value):
        prefix = re.sub(
            r"[^a-z0-9]", "",
            value[:match.start()].casefold(),
        )
        prefix_letters = re.sub(r"[0-9]", "", prefix)
        if (
            EXECUTABLE_PREFIX_END.search(prefix) is not None
            or EXECUTABLE_PREFIX_END.search(
                prefix_letters
            ) is not None
        ):
            return True
    value = _executable_scan_value(value)
    tokens, raw_tokens, ordered = _executable_tokens(value)
    compact = re.sub(r"[^a-z0-9]", "", value.casefold())
    letters = re.sub(r"[0-9]", "", compact)
    letter_command = (
        letters[5:]
        if letters.startswith("route")
        else letters
    )
    if (
        DIGIT_INTERLEAVED_SHORT.search(compact) is not None
        or ATTACHED_AZ.search(compact) is not None
    ):
        return True
    for start in range(len(ordered)):
        for end in range(start + 1, len(ordered) + 1):
            stem_parts = ordered[start:end]
            stem_compact = "".join(stem_parts)
            stem_letters = re.sub(
                r"[0-9]", "", stem_compact
            )
            if (
                SHORT_EXECUTABLE.fullmatch(
                    stem_letters
                ) is not None
                or EXECUTABLE_COMPOUND.fullmatch(
                    stem_compact
                ) is not None
                or EXECUTABLE_COMPOUND.fullmatch(
                    stem_letters
                ) is not None
            ):
                return True
    if (
        EXECUTABLE_COMPOUND.search(compact) is not None
        or EXECUTABLE_COMPOUND.search(letters) is not None
    ):
        return True
    if SHORT_EXECUTABLE.fullmatch(
        letter_command
    ) is not None:
        return True
    parts = re.findall(r"[a-z0-9]+", value.casefold())
    if parts and parts[0] == "route":
        parts = parts[1:]
    if len(parts) > 1:
        for start in range(len(parts)):
            for end in range(start + 1, len(parts) + 1):
                stem_parts = parts[start:end]
                stem_compact = "".join(stem_parts)
                stem_letters = re.sub(
                    r"[0-9]", "", stem_compact
                )
                if (
                    SHORT_EXECUTABLE.fullmatch(
                        stem_letters
                    ) is not None
                    or EXECUTABLE_COMPOUND.fullmatch(
                        stem_compact
                    ) is not None
                    or EXECUTABLE_COMPOUND.fullmatch(
                        stem_letters
                    ) is not None
                ):
                    return True
    exact_tokens = tokens & (EXECUTABLE_TOKENS - {"az"})
    if exact_tokens:
        return True
    if "az" in raw_tokens:
        return True
    command_tokens = tokens | raw_tokens | {compact, letters}
    for token in command_tokens:
        remaining = token
        for safe_word in SCRIPT_WORDS:
            remaining = remaining.replace(safe_word, "")
        if "script" in remaining:
            return True
        if "cmd" in token:
            return True
        if "bash" in token.replace("bashful", ""):
            return True
        if token.endswith("exe"):
            return True
        if any(
            marker in token
            for marker in (
                "curl",
                "iex",
                "invoke",
                "kubectl",
                "perl",
                "powershell",
                "pwsh",
                "python",
                "shell",
                "ssh",
                "wget",
            )
        ):
            return True
        if re.fullmatch(
            r"^(?:call|do|exec|get|inline|launch|my|open|"
            r"run|start|use|win)[0-9]*sh[0-9a-z]*$",
            token,
        ) is not None:
            return True
        if re.fullmatch(
            r"^(?:cmd|sh|bash|python|pwsh|powershell|"
            r"iex|invoke|script|exe)"
            r"(?:[0-9]+|exe|script|expression)"
            r"[0-9]*$",
            token,
        ) is not None:
            return True
    return False


def _reject_executable_string(
    value: str,
    where: str,
    *,
    key: bool = False,
) -> None:
    lowered = value.casefold()
    compact = re.sub(r"[^a-z0-9]", "", lowered)
    if key and compact != "reasoncode" and "code" in compact:
        raise ContractError(
            f"{where}: executable or recipient key is forbidden"
        )
    if any(
        marker in compact
        for marker in {
            "powershell",
            "pwsh",
            "recipient",
            "actiongroup",
            "resourcekindrecipe",
            "typerecipe",
            "invokecommand",
            "invokeexpression",
            "invokerestmethod",
            "invokewebrequest",
        }
    ):
        raise ContractError(
            f"{where}: executable or recipient token is forbidden"
        )
    if (
        re.search(
            r"(?<![A-Za-z0-9._-])[\w.+-]+"
            r"@[\w-]+(?:\.[\w-]+)+",
            value,
        )
        is not None
    ):
        raise ContractError(
            f"{where}: recipient-like content is forbidden"
        )
    if any(
        marker in lowered
        for marker in (
            "<script",
            "powershell ",
            "pwsh ",
            "pwsh.exe",
            "powershell.exe",
            "bash ",
            "sh -c",
            "cmd /c",
            "python -c",
            "perl ",
            "ssh ",
            "kubectl ",
            "cscript ",
            "wscript ",
            "node ",
            "az ",
            "curl ",
            "wget ",
            "iex ",
            "invoke-",
            "mailto:",
        )
    ):
        raise ContractError(
            f"{where}: executable text is forbidden"
        )
    if _has_executable_name(value):
        raise ContractError(
            f"{where}: executable name is forbidden"
        )


def reject_executable_content(
    value: Any,
    where: str = "$",
    *,
    _depth: int = 0,
    _active: set[int] | None = None,
) -> None:
    if _depth > MAX_JSON_DEPTH:
        raise ContractError(
            f"{where}: JSON nesting exceeds {MAX_JSON_DEPTH} levels"
        )
    active_ids = _active if _active is not None else set()
    if isinstance(value, dict):
        identity = id(value)
        if identity in active_ids:
            raise ContractError(
                f"{where}: cyclic JSON container is forbidden"
            )
        active_ids.add(identity)
        for key, child in value.items():
            _reject_executable_string(
                str(key),
                f"{where}.<key {key!r}>",
                key=True,
            )
            reject_executable_content(
                child,
                f"{where}.{key}",
                _depth=_depth + 1,
                _active=active_ids,
            )
        active_ids.remove(identity)
    elif isinstance(value, list):
        identity = id(value)
        if identity in active_ids:
            raise ContractError(
                f"{where}: cyclic JSON container is forbidden"
            )
        active_ids.add(identity)
        for index, child in enumerate(value):
            reject_executable_content(
                child,
                f"{where}[{index}]",
                _depth=_depth + 1,
                _active=active_ids,
            )
        active_ids.remove(identity)
    elif isinstance(value, str):
        _reject_executable_string(value, where)


def normalized_bundle_bytes(raw: bytes) -> bytes:
    return raw.replace(b"\r\n", b"\n").replace(b"\r", b"\n")


def reject_link_components(
    root: Path,
    relative: Path,
    where: str,
    *,
    leaf_kind: str | None = None,
) -> None:
    current = root
    parts = relative.parts
    for index, part in enumerate(parts):
        current = current / part
        try:
            is_link = current.is_symlink()
            native_junction = getattr(
                current, "is_junction", None
            )
            if native_junction is not None:
                is_link = is_link or native_junction()
            details = current.stat(follow_symlinks=False)
            if os.name == "nt":
                attributes = getattr(
                    details, "st_file_attributes", 0
                )
                is_link = is_link or bool(
                    attributes
                    & getattr(
                        stat,
                        "FILE_ATTRIBUTE_REPARSE_POINT",
                        0x400,
                    )
                )
            mode = details.st_mode
        except OSError as error:
            raise ContractError(
                f"{where}: cannot inspect {current}: {error}"
            ) from error
        if is_link:
            raise ContractError(
                f"{where}: symbolic or junction path is forbidden"
            )
        if index < len(parts) - 1 and not stat.S_ISDIR(mode):
            raise ContractError(
                f"{where}: intermediate component is not a directory"
            )
        if index == len(parts) - 1:
            if leaf_kind == "file" and not stat.S_ISREG(mode):
                raise ContractError(
                    f"{where}: leaf is not a regular file"
                )
            if leaf_kind == "directory" and not stat.S_ISDIR(mode):
                raise ContractError(
                    f"{where}: leaf is not a directory"
                )


def scan_bundle_tree(
    root: Path,
) -> tuple[set[str], set[str]]:
    files: set[str] = set()
    directories: set[str] = set()
    pending = [root]
    while pending:
        current = pending.pop()
        try:
            entries = list(os.scandir(current))
        except OSError as error:
            raise ContractError(
                f"Cannot enumerate bundle directory {current}: {error}"
            ) from error
        for entry in entries:
            path = Path(entry.path)
            try:
                is_link = entry.is_symlink()
                native_junction = getattr(
                    entry, "is_junction", None
                )
                if native_junction is not None:
                    is_link = is_link or native_junction()
                details = entry.stat(follow_symlinks=False)
                if os.name == "nt":
                    attributes = getattr(
                        details, "st_file_attributes", 0
                    )
                    is_link = is_link or bool(
                        attributes
                        & getattr(
                            stat,
                            "FILE_ATTRIBUTE_REPARSE_POINT",
                            0x400,
                        )
                    )
                mode = details.st_mode
            except OSError as error:
                raise ContractError(
                    f"Cannot inspect bundle path {path}: {error}"
                ) from error
            if is_link:
                raise ContractError(
                    "feed bundle contains symbolic or junction paths"
                )
            relative = path.relative_to(root).as_posix()
            if stat.S_ISDIR(mode):
                directories.add(relative)
                pending.append(path)
            elif stat.S_ISREG(mode):
                files.add(relative)
            else:
                raise ContractError(
                    f"feed bundle contains a non-regular entry: {relative}"
                )
    return files, directories


def load_json(path: Path) -> Any:
    try:
        mode = path.stat(follow_symlinks=False).st_mode
        if not stat.S_ISREG(mode):
            raise ContractError(
                f"{path}: expected a regular file"
            )
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as error:
        raise ContractError(f"Cannot read {path}: {error}") from error

    def no_duplicates(
        pairs: list[tuple[str, Any]]
    ) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, child in pairs:
            if key in result:
                raise ContractError(f"{path}: duplicate JSON key {key!r}")
            result[key] = child
        return result

    try:
        return json.loads(
            text,
            object_pairs_hook=no_duplicates,
            parse_constant=lambda value: (_ for _ in ()).throw(
                ContractError(f"{path}: invalid JSON constant {value}")
            ),
        )
    except (json.JSONDecodeError, RecursionError, ValueError) as error:
        raise ContractError(f"{path}: invalid JSON") from error


def _schema_ref(
    root_schema: dict[str, Any], reference: str
) -> Any:
    if (
        not isinstance(reference, str)
        or not reference.startswith("#/")
    ):
        raise SchemaDefinitionError(
            "Schema references must stay inside the local document"
        )
    current: Any = root_schema
    for segment in reference[2:].split("/"):
        segment = segment.replace("~1", "/").replace("~0", "~")
        if not isinstance(current, dict) or segment not in current:
            raise SchemaDefinitionError(
                f"Unresolved schema reference {reference}"
            )
        current = current[segment]
    return current


def _schema_object(value: Any, where: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise SchemaDefinitionError(
            f"{where}: schema must be an object"
        )
    return value


def _schema_integer(
    value: Any, where: str, *, minimum: int = 0
) -> int:
    if (
        type(value) is not int
        or value < minimum
    ):
        raise SchemaDefinitionError(
            f"{where}: expected an integer >= {minimum}"
        )
    return value


def _schema_number(value: Any, where: str) -> int | float:
    if (
        type(value) not in {int, float}
        or (
            type(value) is float
            and not math.isfinite(value)
        )
    ):
        raise SchemaDefinitionError(
            f"{where}: expected a finite number"
        )
    return value


def _validate_schema_definition(
    schema: Any,
    root_schema: dict[str, Any],
    *,
    path: str = "$schema",
    seen_refs: tuple[str, ...] = (),
    depth: int = 0,
    active_ids: frozenset[int] = frozenset(),
) -> None:
    if depth > MAX_JSON_DEPTH:
        raise SchemaDefinitionError(
            f"{path}: schema nesting exceeds {MAX_JSON_DEPTH} levels"
        )
    schema = _schema_object(schema, path)
    if any(not isinstance(key, str) for key in schema):
        raise SchemaDefinitionError(
            f"{path}: schema keywords must be strings"
        )
    unsupported = sorted(
        set(schema) - SUPPORTED_SCHEMA_KEYWORDS
    )
    if unsupported:
        raise SchemaDefinitionError(
            f"{path}: unsupported schema keyword {unsupported[0]!r}"
        )
    identity = id(schema)
    if identity in active_ids:
        raise SchemaDefinitionError(
            f"{path}: cyclic schema object is forbidden"
        )
    child_active_ids = active_ids | {identity}
    for keyword in ("$schema", "$id", "title", "description"):
        if keyword in schema and not isinstance(
            schema[keyword], str
        ):
            raise SchemaDefinitionError(
                f"{path}.{keyword}: expected string"
            )
    if "$ref" in schema:
        reference = schema["$ref"]
        target = _schema_ref(root_schema, reference)
        if reference in seen_refs:
            raise SchemaDefinitionError(
                f"{path}: cyclic schema reference {reference}"
            )
        _validate_schema_definition(
            target,
            root_schema,
            path=f"{path}.$ref",
            seen_refs=(*seen_refs, reference),
            depth=depth + 1,
            active_ids=child_active_ids,
        )
    for keyword in ("oneOf", "anyOf", "allOf"):
        if keyword in schema:
            options = schema[keyword]
            if not isinstance(options, list) or not options:
                raise SchemaDefinitionError(
                    f"{path}.{keyword}: expected a non-empty array"
                )
            for index, option in enumerate(options):
                _validate_schema_definition(
                    option,
                    root_schema,
                    path=f"{path}.{keyword}[{index}]",
                    seen_refs=seen_refs,
                    depth=depth + 1,
                    active_ids=child_active_ids,
                )
    for keyword in ("not", "if", "then", "else", "items", "contains"):
        if keyword in schema:
            _validate_schema_definition(
                schema[keyword],
                root_schema,
                path=f"{path}.{keyword}",
                seen_refs=seen_refs,
                depth=depth + 1,
                active_ids=child_active_ids,
            )
    if "properties" in schema:
        properties = _schema_object(
            schema["properties"], f"{path}.properties"
        )
        for key, child in properties.items():
            if not isinstance(key, str):
                raise SchemaDefinitionError(
                    f"{path}.properties: keys must be strings"
                )
            _validate_schema_definition(
                child,
                root_schema,
                path=f"{path}.properties.{key}",
                seen_refs=seen_refs,
                depth=depth + 1,
                active_ids=child_active_ids,
            )
    if "additionalProperties" in schema:
        additional = schema["additionalProperties"]
        if isinstance(additional, dict):
            _validate_schema_definition(
                additional,
                root_schema,
                path=f"{path}.additionalProperties",
                seen_refs=seen_refs,
                depth=depth + 1,
                active_ids=child_active_ids,
            )
        elif type(additional) is not bool:
            raise SchemaDefinitionError(
                f"{path}.additionalProperties: expected boolean or schema"
            )
    if "$defs" in schema:
        definitions = _schema_object(
            schema["$defs"], f"{path}.$defs"
        )
        for key, child in definitions.items():
            if not isinstance(key, str):
                raise SchemaDefinitionError(
                    f"{path}.$defs: keys must be strings"
                )
            _validate_schema_definition(
                child,
                root_schema,
                path=f"{path}.$defs.{key}",
                seen_refs=seen_refs,
                depth=depth + 1,
                active_ids=child_active_ids,
            )
    if "required" in schema:
        required = schema["required"]
        if (
            not isinstance(required, list)
            or any(
                not isinstance(item, str)
                for item in required
            )
        ):
            raise SchemaDefinitionError(
                f"{path}.required: expected string array"
            )
        if len(required) != len(set(required)):
            raise SchemaDefinitionError(
                f"{path}.required: contains duplicate property"
            )
    if "enum" in schema:
        enum = schema["enum"]
        if not isinstance(enum, list) or not enum:
            raise SchemaDefinitionError(
                f"{path}.enum: expected non-empty array"
            )
        for index, value in enumerate(enum):
            try:
                _assert_json_value(value, f"{path}.enum[{index}]")
            except ContractError as error:
                raise SchemaDefinitionError(
                    f"{path}.enum[{index}]: invalid JSON value"
                ) from error
    if "const" in schema:
        try:
            _assert_json_value(schema["const"], f"{path}.const")
        except ContractError as error:
            raise SchemaDefinitionError(
                f"{path}.const: invalid JSON value"
            ) from error
    if "type" in schema:
        expected_type = schema["type"]
        if isinstance(expected_type, str):
            type_values = [expected_type]
        elif (
            isinstance(expected_type, list)
            and expected_type
            and all(
                isinstance(item, str)
                for item in expected_type
            )
        ):
            type_values = expected_type
        else:
            raise SchemaDefinitionError(
                f"{path}.type: expected string or non-empty string array"
            )
        if len(type_values) != len(set(type_values)):
            raise SchemaDefinitionError(
                f"{path}.type: contains duplicate type"
            )
        if any(
            item
            not in {
                "null",
                "boolean",
                "integer",
                "number",
                "string",
                "array",
                "object",
            }
            for item in type_values
        ):
            raise SchemaDefinitionError(
                f"{path}.type: contains unsupported type"
            )
    if "pattern" in schema:
        if not isinstance(schema["pattern"], str):
            raise SchemaDefinitionError(
                f"{path}.pattern: expected string"
            )
        try:
            re.compile(schema["pattern"])
        except re.error as error:
            raise SchemaDefinitionError(
                f"{path}.pattern: invalid regular expression"
            ) from error
    if "format" in schema and schema["format"] != "date-time":
        raise SchemaDefinitionError(
            f"{path}.format: unsupported format"
        )
    if "uniqueItems" in schema and type(
        schema["uniqueItems"]
    ) is not bool:
        raise SchemaDefinitionError(
            f"{path}.uniqueItems: expected boolean"
        )
    for keyword in (
        "minProperties",
        "maxProperties",
        "minItems",
        "maxItems",
        "minLength",
        "maxLength",
    ):
        if keyword in schema:
            _schema_integer(
                schema[keyword], f"{path}.{keyword}"
            )
    for keyword in ("minimum", "maximum"):
        if keyword in schema:
            _schema_number(
                schema[keyword], f"{path}.{keyword}"
            )


def _json_value_key(value: Any) -> Any:
    if value is None:
        return ("null",)
    if type(value) is bool:
        return ("boolean", value)
    if type(value) in {int, float}:
        if type(value) is float:
            if not math.isfinite(value):
                raise ContractError(
                    "Non-finite numbers cannot be used in JSON"
                )
            return ("number", Fraction.from_float(value))
        return ("number", Fraction(value))
    if isinstance(value, str):
        return ("string", value)
    if isinstance(value, list):
        return (
            "array",
            tuple(_json_value_key(item) for item in value),
        )
    if isinstance(value, dict):
        if any(not isinstance(key, str) for key in value):
            raise ContractError(
                "JSON object keys must be strings"
            )
        return (
            "object",
            tuple(
                sorted(
                    (
                        key,
                        _json_value_key(child),
                    )
                    for key, child in value.items()
                )
            ),
        )
    return ("unknown", type(value).__name__, repr(value))


def _json_equal(left: Any, right: Any) -> bool:
    return _json_value_key(left) == _json_value_key(right)


def _assert_json_value(
    value: Any,
    path: str = "$",
    active: set[int] | None = None,
    depth: int = 0,
) -> None:
    if depth > MAX_JSON_DEPTH:
        raise ContractError(
            f"{path}: JSON nesting exceeds {MAX_JSON_DEPTH} levels"
        )
    active_ids = active if active is not None else set()
    if value is None or type(value) in {bool, int, str}:
        return
    if type(value) is float:
        if not math.isfinite(value):
            raise ContractError(
                f"{path}: non-finite JSON number is forbidden"
            )
        return
    if isinstance(value, list):
        identity = id(value)
        if identity in active_ids:
            raise ContractError(
                f"{path}: cyclic JSON container is forbidden"
            )
        active_ids.add(identity)
        for index, child in enumerate(value):
            _assert_json_value(
                child,
                f"{path}[{index}]",
                active_ids,
                depth + 1,
            )
        active_ids.remove(identity)
        return
    if isinstance(value, dict):
        identity = id(value)
        if identity in active_ids:
            raise ContractError(
                f"{path}: cyclic JSON container is forbidden"
            )
        active_ids.add(identity)
        for key, child in value.items():
            if not isinstance(key, str):
                raise ContractError(
                    f"{path}: JSON object keys must be strings"
                )
            _assert_json_value(
                child,
                f"{path}.{key}",
                active_ids,
                depth + 1,
            )
        active_ids.remove(identity)
        return
    raise ContractError(
        f"{path}: value is not a JSON type"
    )


def validate_schema_value(
    value: Any,
    schema: dict[str, Any],
    *,
    root_schema: dict[str, Any] | None = None,
    path: str = "$",
    ref_stack: tuple[str, ...] = (),
    definition_validated: bool = False,
) -> None:
    _assert_json_value(value, path)
    schema = _schema_object(schema, path)
    root = (
        _schema_object(root_schema, "$schema")
        if root_schema is not None
        else schema
    )
    if not definition_validated:
        _validate_schema_definition(root, root)
        if schema is not root:
            _validate_schema_definition(
                schema, root
            )
        definition_validated = True
    if "required" in schema:
        required_value = schema["required"]
        if (
            not isinstance(required_value, list)
            or any(
                not isinstance(item, str)
                for item in required_value
            )
        ):
            raise SchemaDefinitionError(
                f"{path}.required: expected a string array"
            )
    if "properties" in schema:
        _schema_object(
            schema["properties"], f"{path}.properties"
        )
    if "additionalProperties" in schema and (
        type(schema["additionalProperties"]) is not bool
        and not isinstance(
            schema["additionalProperties"], dict
        )
    ):
        raise SchemaDefinitionError(
            f"{path}.additionalProperties: "
            "expected a boolean or schema"
        )
    if "items" in schema:
        _schema_object(schema["items"], f"{path}.items")
    if "pattern" in schema and not isinstance(
        schema["pattern"], str
    ):
        raise SchemaDefinitionError(
            f"{path}.pattern: expected a string"
        )
    if "pattern" in schema:
        try:
            re.compile(schema["pattern"])
        except re.error as error:
            raise SchemaDefinitionError(
                f"{path}.pattern: invalid regular expression"
            ) from error
    if "format" in schema and not isinstance(
        schema["format"], str
    ):
        raise SchemaDefinitionError(
            f"{path}.format: expected a string"
        )
    if "uniqueItems" in schema and type(
        schema["uniqueItems"]
    ) is not bool:
        raise SchemaDefinitionError(
            f"{path}.uniqueItems: expected a boolean"
        )
    for keyword in (
        "minProperties",
        "maxProperties",
        "minItems",
        "maxItems",
        "minLength",
        "maxLength",
    ):
        if keyword in schema:
            _schema_integer(
                schema[keyword], f"{path}.{keyword}"
            )
    for keyword in ("minimum", "maximum"):
        if keyword in schema:
            _schema_number(
                schema[keyword], f"{path}.{keyword}"
            )
    if "$ref" in schema:
        reference = schema["$ref"]
        if reference in ref_stack:
            raise SchemaDefinitionError(
                f"Cyclic schema reference {reference}"
            )
        target = _schema_object(
            _schema_ref(root, reference),
            f"{path}.$ref",
        )
        validate_schema_value(
            value,
            target,
            root_schema=root,
            path=path,
            ref_stack=(*ref_stack, reference),
            definition_validated=True,
        )
    if "oneOf" in schema:
        matches = 0
        options = schema["oneOf"]
        if not isinstance(options, list) or not options:
            raise SchemaDefinitionError(
                f"{path}: oneOf must be a non-empty array"
            )
        for option in options:
            try:
                validate_schema_value(
                    value,
                    _schema_object(option, f"{path}.oneOf"),
                    root_schema=root,
                    path=path,
                    ref_stack=ref_stack,
                    definition_validated=True,
                )
            except SchemaDefinitionError:
                raise
            except ContractError:
                continue
            matches += 1
        if matches != 1:
            raise ContractError(
                f"{path}: expected exactly one schema branch"
            )
    if "anyOf" in schema:
        matches = 0
        options = schema["anyOf"]
        if not isinstance(options, list) or not options:
            raise SchemaDefinitionError(
                f"{path}: anyOf must be a non-empty array"
            )
        for option in options:
            try:
                validate_schema_value(
                    value,
                    _schema_object(option, f"{path}.anyOf"),
                    root_schema=root,
                    path=path,
                    ref_stack=ref_stack,
                    definition_validated=True,
                )
            except SchemaDefinitionError:
                raise
            except ContractError:
                continue
            matches += 1
        if matches == 0:
            raise ContractError(
                f"{path}: no anyOf branch matched"
            )
    if "not" in schema:
        try:
            validate_schema_value(
                value,
                _schema_object(schema["not"], f"{path}.not"),
                root_schema=root,
                path=path,
                ref_stack=ref_stack,
                definition_validated=True,
            )
        except SchemaDefinitionError:
            raise
        except ContractError:
            pass
        else:
            raise ContractError(
                f"{path}: value matched a forbidden schema"
            )
    if "allOf" in schema:
        options = schema["allOf"]
        if not isinstance(options, list) or not options:
            raise SchemaDefinitionError(
                f"{path}: allOf must be a non-empty array"
            )
        for option in options:
            validate_schema_value(
                value,
                _schema_object(option, f"{path}.allOf"),
                root_schema=root,
                path=path,
                ref_stack=ref_stack,
                definition_validated=True,
            )
    if "if" in schema:
        try:
            validate_schema_value(
                value,
                _schema_object(schema["if"], f"{path}.if"),
                root_schema=root,
                path=path,
                ref_stack=ref_stack,
                definition_validated=True,
            )
        except SchemaDefinitionError:
            raise
        except ContractError:
            if "else" in schema:
                validate_schema_value(
                    value,
                    _schema_object(schema["else"], f"{path}.else"),
                    root_schema=root,
                    path=path,
                    ref_stack=ref_stack,
                    definition_validated=True,
                )
        else:
            if "then" in schema:
                validate_schema_value(
                    value,
                    _schema_object(schema["then"], f"{path}.then"),
                    root_schema=root,
                    path=path,
                    ref_stack=ref_stack,
                    definition_validated=True,
                )
    if "const" in schema:
        try:
            _assert_json_value(schema["const"], f"{path}.const")
        except ContractError as error:
            raise SchemaDefinitionError(
                f"{path}.const: invalid JSON value"
            ) from error
        if not _json_equal(value, schema["const"]):
            raise ContractError(f"{path}: const value differs")
    if "enum" in schema:
        enum = schema["enum"]
        if not isinstance(enum, list) or not enum:
            raise SchemaDefinitionError(
                f"{path}: enum must be a non-empty array"
            )
        for index, option in enumerate(enum):
            try:
                _assert_json_value(
                    option, f"{path}.enum[{index}]"
                )
            except ContractError as error:
                raise SchemaDefinitionError(
                    f"{path}.enum[{index}]: invalid JSON value"
                ) from error
        if not any(_json_equal(value, option) for option in enum):
            raise ContractError(f"{path}: enum value is not allowed")
    has_type = "type" in schema
    expected_type = schema.get("type")
    if isinstance(expected_type, list) and has_type:
        if not expected_type:
            raise SchemaDefinitionError(
                f"{path}: type array must not be empty"
            )
        if any(not isinstance(item, str) for item in expected_type):
            raise SchemaDefinitionError(
                f"{path}: type array values must be strings"
            )
        allowed_types = set(expected_type)
        if any(
            item not in {
                "null",
                "boolean",
                "integer",
                "number",
                "string",
                "array",
                "object",
            }
            for item in allowed_types
        ):
            raise SchemaDefinitionError(
                f"{path}: type array contains an unsupported type"
            )
    elif isinstance(expected_type, str) and has_type:
        if expected_type not in {
            "null",
            "boolean",
            "integer",
            "number",
            "string",
            "array",
            "object",
        }:
            raise SchemaDefinitionError(
                f"{path}: unsupported type {expected_type!r}"
            )
        allowed_types = {expected_type}
    elif has_type:
        raise SchemaDefinitionError(
            f"{path}: type must be a string or string array"
        )
    else:
        allowed_types = set()
    if allowed_types:
        actual_type = (
            "null"
            if value is None
            else "boolean"
            if type(value) is bool
            else "integer"
            if (
                type(value) is int
                or (
                    type(value) is float
                    and math.isfinite(value)
                    and value.is_integer()
                )
            )
            else "number"
            if isinstance(value, (int, float)) and type(value) is not bool
            else "string"
            if isinstance(value, str)
            else "array"
            if isinstance(value, list)
            else "object"
            if isinstance(value, dict)
            else ""
        )
        if (
            actual_type not in allowed_types
            and not (
                actual_type == "integer"
                and "number" in allowed_types
            )
        ):
            raise ContractError(
                f"{path}: JSON type is not allowed"
            )
    object_keywords = {
        "required",
        "properties",
        "additionalProperties",
        "minProperties",
        "maxProperties",
    }
    if (
        object_keywords & set(schema)
        and isinstance(value, dict)
    ):
        if "minProperties" in schema and len(value) < _schema_integer(
            schema["minProperties"], f"{path}.minProperties"
        ):
            raise ContractError(f"{path}: object is too small")
        if "maxProperties" in schema and len(value) > _schema_integer(
            schema["maxProperties"], f"{path}.maxProperties"
        ):
            raise ContractError(f"{path}: object is too large")
        required_value = schema.get("required", [])
        if (
            not isinstance(required_value, list)
            or any(
                not isinstance(item, str)
                for item in required_value
            )
        ):
            raise SchemaDefinitionError(
                f"{path}.required: expected a string array"
            )
        required = set(required_value)
        missing = sorted(required - set(value))
        if missing:
            raise ContractError(f"{path}: missing {missing!r}")
        properties = _schema_object(
            schema.get("properties", {}), f"{path}.properties"
        )
        additional = schema.get("additionalProperties", True)
        if (
            type(additional) is not bool
            and not isinstance(additional, dict)
        ):
            raise SchemaDefinitionError(
                f"{path}: additionalProperties must be boolean or schema"
            )
        for key, child in value.items():
            if not isinstance(key, str):
                raise ContractError(f"{path}: object key is not a string")
            if key in properties:
                validate_schema_value(
                    child,
                    _schema_object(
                        properties[key],
                        f"{path}.properties.{key}",
                    ),
                    root_schema=root,
                    path=f"{path}.{key}",
                    ref_stack=ref_stack,
                    definition_validated=True,
                )
            elif additional is False:
                raise ContractError(
                    f"{path}: unexpected field {key!r}"
                )
            elif isinstance(additional, dict):
                validate_schema_value(
                    child,
                    additional,
                    root_schema=root,
                    path=f"{path}.{key}",
                    ref_stack=ref_stack,
                    definition_validated=True,
                )
    array_keywords = {
        "items",
        "minItems",
        "maxItems",
        "uniqueItems",
        "contains",
    }
    if (
        array_keywords & set(schema)
        and isinstance(value, list)
    ):
        minimum_items = (
            _schema_integer(
                schema["minItems"], f"{path}.minItems"
            )
            if "minItems" in schema
            else 0
        )
        if len(value) < minimum_items:
            raise ContractError(f"{path}: array is too short")
        if "maxItems" in schema and len(value) > _schema_integer(
            schema["maxItems"], f"{path}.maxItems"
        ):
            raise ContractError(f"{path}: array is too long")
        if (
            "uniqueItems" in schema
            and type(schema["uniqueItems"]) is not bool
        ):
            raise SchemaDefinitionError(
                f"{path}.uniqueItems: expected a boolean"
            )
        if schema.get("uniqueItems") is True:
            encoded = [
                _json_value_key(item) for item in value
            ]
            if len(encoded) != len(set(encoded)):
                raise ContractError(f"{path}: array values are not unique")
        if "contains" in schema:
            contains_schema = _schema_object(
                schema["contains"], f"{path}.contains"
            )
            matches = 0
            for index, item in enumerate(value):
                try:
                    validate_schema_value(
                        item,
                        contains_schema,
                        root_schema=root,
                        path=f"{path}[{index}]",
                        ref_stack=ref_stack,
                        definition_validated=True,
                    )
                except SchemaDefinitionError:
                    raise
                except ContractError:
                    continue
                matches += 1
            if matches == 0:
                raise ContractError(
                    f"{path}: contains constraint was not met"
                )
        if "items" in schema:
            item_schema = _schema_object(
                schema["items"], f"{path}.items"
            )
            for index, item in enumerate(value):
                validate_schema_value(
                    item,
                    item_schema,
                    root_schema=root,
                    path=f"{path}[{index}]",
                    ref_stack=ref_stack,
                    definition_validated=True,
                )
    string_keywords = {
        "minLength",
        "maxLength",
        "pattern",
        "format",
    }
    if (
        string_keywords & set(schema)
        and isinstance(value, str)
    ):
        if any(
            ord(character) < 0x20 or ord(character) > 0x7E
            for character in value
        ):
            raise ContractError(
                f"{path}: expected printable ASCII"
            )
        minimum_length = (
            _schema_integer(
                schema["minLength"], f"{path}.minLength"
            )
            if "minLength" in schema
            else 0
        )
        if len(value) < minimum_length:
            raise ContractError(f"{path}: string is too short")
        if "maxLength" in schema and len(value) > _schema_integer(
            schema["maxLength"], f"{path}.maxLength"
        ):
            raise ContractError(f"{path}: string is too long")
        if "pattern" in schema and not isinstance(
            schema["pattern"], str
        ):
            raise SchemaDefinitionError(
                f"{path}.pattern: expected a string"
            )
        if "format" in schema and schema["format"] != "date-time":
            raise SchemaDefinitionError(
                f"{path}.format: unsupported format"
            )
        try:
            pattern_match = (
                re.search(schema["pattern"], value)
                if "pattern" in schema
                else True
            )
        except re.error as error:
            raise SchemaDefinitionError(
                f"{path}.pattern: invalid regular expression"
            ) from error
        if pattern_match is None:
            raise ContractError(f"{path}: string pattern differs")
        if schema.get("format") == "date-time":
            parse_time(value, path)
    numeric_keywords = {"minimum", "maximum"}
    if (
        numeric_keywords & set(schema)
        and type(value) in {int, float}
        and type(value) is not bool
    ):
        if (
            type(value) is float
            and not math.isfinite(value)
        ):
            raise ContractError(
                f"{path}: number must be finite"
            )
        if (
            "minimum" in schema
            and value < _schema_number(
                schema["minimum"], f"{path}.minimum"
            )
        ):
            raise ContractError(f"{path}: value is below minimum")
        if (
            "maximum" in schema
            and value > _schema_number(
                schema["maximum"], f"{path}.maximum"
            )
        ):
            raise ContractError(f"{path}: value exceeds maximum")
    # Type membership is checked once above; do not require every member of a
    # union after one member has matched.


def validate_pinned_feed_event(
    root: Path, value: Any
) -> dict[str, Any]:
    pin = _pin_payload(root)
    verify_feed_pin(root)
    event = require_object(value, "$")
    event_type = event.get("type")
    schema_paths = {
        "feed.resource.changed.v2": (
            "contracts/feed/resource-changed-v2.schema.json"
        ),
        "feed.resource.deleted.v2": (
            "contracts/feed/resource-deleted-v2.schema.json"
        ),
        "feed.subscription.connected.v2": (
            "contracts/feed/subscription-connected-v2.schema.json"
        ),
    }
    if (
        not isinstance(event_type, str)
        or event_type not in schema_paths
    ):
        raise ContractError("$.type: pinned feed event type is not allowed")
    bundle_root = root / Path(*pin["bundleRoot"].split("/"))
    schema_path = bundle_root / Path(
        *schema_paths[event_type].split("/")
    )
    schema = require_object(
        load_json(schema_path), f"{schema_path}"
    )
    validate_schema_value(event, schema, root_schema=schema)
    data = require_object(event["data"], "$.data")
    subscription = parse_feed_subscription_id(
        event["source"]
    )
    if data["subscriptionId"] != subscription:
        raise ContractError(
            "$.data.subscriptionId: differs from event source"
        )
    event_time = parse_time(event["time"], "$.time")
    if event_type == "feed.subscription.connected.v2":
        if (
            type(data["connectionGeneration"]) is not int
            or data["connectionGeneration"] < 1
            or data["connectionGeneration"] > MAX_SAFE_INTEGER
        ):
            raise ContractError(
                "$.data.connectionGeneration: exceeds safe bound"
            )
        if parse_time(
            data["connectedAt"], "$.data.connectedAt"
        ) != event_time:
            raise ContractError(
                "$.time: must equal connectedAt"
            )
        expected_id = (
            "subscription-"
            + hashlib.sha256(
                (
                    f"{subscription}|"
                    f"{data['connectionGeneration']}|"
                    f"{data['connectedAt']}"
                ).encode("utf-8")
            ).hexdigest()[:32]
        )
        if event["id"] != expected_id:
            raise ContractError(
                "$.id: control event identifier is not deterministic"
            )
        return event
    subject_subscription, subject_type = parse_feed_arm_subject(
        event["subject"]
    )
    if subject_subscription != subscription:
        raise ContractError(
            "$.subject: subscription differs from event source"
        )
    if subject_type != data["resourceType"]:
        raise ContractError(
            "$.data.resourceType: differs from subject provider type"
        )
    occurred = parse_time(
        data["occurredAt"], "$.data.occurredAt"
    )
    observed = parse_time(
        data["observedAt"], "$.data.observedAt"
    )
    if occurred > observed or event_time != observed:
        raise ContractError(
            "$.time: must be the observed event time"
        )
    return event


def parse_feed_subscription_id(source: Any) -> str:
    value = require_string(source, "$.source", maximum=128)
    prefix = "urn:herald:subscription:"
    if not value.startswith(prefix):
        raise ContractError(
            "$.source: expected a Herald subscription source"
        )
    identifier = value[len(prefix):]
    try:
        canonical = str(uuid.UUID(identifier))
    except ValueError as error:
        raise ContractError("$.source: invalid subscription ID") from error
    if identifier != canonical:
        raise ContractError(
            "$.source: subscription ID must be lowercase canonical"
        )
    return canonical


def parse_feed_arm_subject(value: Any) -> tuple[str, str]:
    subject = require_string(value, "$.subject", maximum=1024)
    if (
        not subject.startswith("/")
        or any(character in subject for character in "?#&=\\;%")
    ):
        raise ContractError("$.subject: invalid ARM resource ID")
    parts = subject[1:].split("/")
    if (
        len(parts) < 8
        or parts[0] != "subscriptions"
        or parts[2] != "resourceGroups"
        or parts[4] != "providers"
        or any(not part for part in parts)
    ):
        raise ContractError("$.subject: invalid ARM resource ID")
    if re.fullmatch(
        r"[A-Za-z0-9][A-Za-z0-9._()-]{0,79}",
        parts[3],
    ) is None:
        raise ContractError("$.subject: invalid resource group")
    try:
        subscription = str(uuid.UUID(parts[1]))
    except ValueError as error:
        raise ContractError("$.subject: invalid subscription ID") from error
    if subscription != parts[1]:
        raise ContractError(
            "$.subject: subscription ID is not canonical"
        )
    provider_parts = parts[5:]
    if (
        len(provider_parts) < 3
        or len(provider_parts) % 2 == 0
        or re.fullmatch(
            r"[A-Za-z][A-Za-z0-9]*(?:-[A-Za-z0-9]+)*"
            r"(?:\.[A-Za-z][A-Za-z0-9]*(?:-[A-Za-z0-9]+)*)+",
            provider_parts[0],
        )
        is None
    ):
        raise ContractError("$.subject: invalid provider resource path")
    types: list[str] = []
    index = 1
    while index < len(provider_parts):
        if provider_parts[index].casefold() == "providers":
            raise ContractError(
                "$.subject: nested providers are not admitted"
            )
        if re.fullmatch(
            r"[A-Za-z][A-Za-z0-9]*(?:-[A-Za-z0-9]+)*",
            provider_parts[index],
        ) is None or re.fullmatch(
            r"[A-Za-z0-9][A-Za-z0-9._()-]*",
            provider_parts[index + 1],
        ) is None:
            raise ContractError(
                "$.subject: invalid provider type/name pair"
            )
        types.append(provider_parts[index])
        index += 2
    resource_type = f"{parts[5]}/{'/'.join(types)}"
    return subscription, resource_type


def validate_target(
    value: Any, where: str = "$.target"
) -> dict[str, str]:
    target = require_object(value, where)
    require_exact_keys(
        target, {"resourceId", "incarnation"}, where
    )
    require_string(
        target["resourceId"],
        f"{where}.resourceId",
        maximum=256,
        pattern=SYMBOL,
    )
    require_string(
        target["incarnation"],
        f"{where}.incarnation",
        maximum=128,
        pattern=SYMBOL,
    )
    return target


def validate_approval(
    value: Any, *, as_of: datetime | None = None
) -> dict[str, Any]:
    approval = require_object(value, "$")
    require_exact_keys(
        approval,
        {
            "schemaVersion",
            "kind",
            "id",
            "generation",
            "scopeId",
            "artifactKind",
            "artifactHash",
            "operationHash",
            "operation",
            "reviewer",
            "approvedAt",
            "expiresAt",
            "revokedAt",
        },
        "$",
    )
    if (
        type(approval["schemaVersion"]) is not int
        or approval["schemaVersion"] != 1
        or approval["kind"] != "approval"
    ):
        raise ContractError("$.kind/schemaVersion: invalid approval")
    require_string(approval["id"], "$.id", pattern=SYMBOL)
    require_string(approval["scopeId"], "$.scopeId", pattern=SYMBOL)
    if (
        type(approval["generation"]) is not int
        or approval["generation"] < 1
        or approval["generation"] > MAX_SAFE_INTEGER
    ):
        raise ContractError("$.generation: expected a positive integer")
    if (
        not isinstance(approval["artifactKind"], str)
        or approval["artifactKind"]
        not in {
            "rule_operation",
            "plan",
            "card",
        }
    ):
        raise ContractError("$.artifactKind: kind is not allowed")
    require_hash(approval["artifactHash"], "$.artifactHash")
    require_hash(
        approval["operationHash"], "$.operationHash"
    )
    if (
        not isinstance(approval["operation"], str)
        or approval["operation"] not in OPERATIONS
    ):
        raise ContractError("$.operation: operation is not allowed")
    require_string(approval["reviewer"], "$.reviewer", pattern=SYMBOL)
    approved = parse_time(approval["approvedAt"], "$.approvedAt")
    expires = parse_time(approval["expiresAt"], "$.expiresAt")
    if expires <= approved:
        raise ContractError("$.expiresAt: must follow approvedAt")
    if expires - approved > timedelta(days=366):
        raise ContractError(
            "$.expiresAt: approval lifetime exceeds 366 days"
        )
    if as_of is None:
        raise ContractError("as_of is required for approval validation")
    as_of = require_utc_instant(as_of, "as_of")
    if approval["revokedAt"] is not None:
        revoked = parse_time(
            approval["revokedAt"], "$.revokedAt"
        )
        if revoked < approved:
            raise ContractError("$.revokedAt: precedes approvedAt")
        if revoked >= expires:
            raise ContractError(
                "$.revokedAt: cannot follow the approval expiry"
            )
        if as_of >= revoked:
            raise ContractError("$.revokedAt: approval is revoked")
    if as_of < approved or as_of >= expires:
        raise ContractError("approval: not current")
    reject_executable_content(approval)
    return approval


def validate_card(value: Any) -> dict[str, Any]:
    card = require_object(value, "$")
    require_exact_keys(
        card,
        {
            "schemaVersion",
            "kind",
            "id",
            "version",
            "purpose",
            "scenario",
            "signalTypes",
            "dimensions",
            "evidenceHashes",
            "limitations",
            "epoch",
            "contentHash",
        },
        "$",
    )
    if (
        type(card["schemaVersion"]) is not int
        or card["schemaVersion"] != 1
        or card["kind"] != "card"
    ):
        raise ContractError("$.kind/schemaVersion: invalid card")
    require_string(
        card["id"],
        "$.id",
        maximum=112,
        pattern=CARD_ID,
    )
    if (
        type(card["version"]) is not int
        or card["version"] < 1
        or card["version"] > MAX_SAFE_INTEGER
    ):
        raise ContractError("$.version: expected a positive integer")
    require_string(
        card["purpose"], "$.purpose", maximum=128, pattern=SYMBOL
    )
    require_string(
        card["scenario"], "$.scenario", maximum=128, pattern=SYMBOL
    )
    require_unique_strings(
        card["signalTypes"],
        "$.signalTypes",
        item_pattern=SYMBOL,
        item_maximum=128,
    )
    require_unique_strings(
        card["limitations"],
        "$.limitations",
        item_pattern=SYMBOL,
        item_maximum=128,
    )
    require_string(card["epoch"], "$.epoch", maximum=128, pattern=SYMBOL)
    evidence_hashes = card["evidenceHashes"]
    if (
        not isinstance(evidence_hashes, list)
        or not 1 <= len(evidence_hashes) <= MAX_LIST_ITEMS
    ):
        raise ContractError(
            "$.evidenceHashes: expected 1..25 values"
        )
    for index, value_hash in enumerate(evidence_hashes):
        require_hash(
            value_hash, f"$.evidenceHashes[{index}]"
        )
    dimensions = card["dimensions"]
    if (
        not isinstance(dimensions, list)
        or not 1 <= len(dimensions) <= MAX_DIMENSIONS
    ):
        raise ContractError(
            f"$.dimensions: expected 1..{MAX_DIMENSIONS} dimensions"
        )
    seen_dimensions: set[bytes] = set()
    seen_names: set[str] = set()
    finite_series = 1
    for index, raw_dimension in enumerate(dimensions):
        dimension = require_object(
            raw_dimension, f"$.dimensions[{index}]"
        )
        require_exact_keys(
            dimension,
            {"name", "values"},
            f"$.dimensions[{index}]",
        )
        name = require_string(
            dimension["name"],
            f"$.dimensions[{index}].name",
            pattern=SYMBOL,
        )
        if name in seen_names:
            raise ContractError(
                f"$.dimensions[{index}].name: duplicate dimension name"
            )
        seen_names.add(name)
        values = dimension["values"]
        if (
            not isinstance(values, list)
            or not 1 <= len(values) <= MAX_VALUES_PER_DIMENSION
        ):
            raise ContractError(
                f"$.dimensions[{index}].values: "
                f"expected 1..{MAX_VALUES_PER_DIMENSION} values"
            )
        typed_values: list[tuple[type[Any], Any]] = []
        for value_index, item in enumerate(values):
            if isinstance(item, bool) or not isinstance(
                item, (str, int)
            ):
                raise ContractError(
                    f"$.dimensions[{index}].values[{value_index}]: "
                    "expected a string or integer"
                )
            if isinstance(item, str):
                require_string(
                    item,
                    f"$.dimensions[{index}].values[{value_index}]",
                    maximum=128,
                    pattern=SYMBOL,
                )
            elif abs(item) > MAX_SAFE_INTEGER:
                raise ContractError(
                    f"$.dimensions[{index}].values[{value_index}]: "
                    "integer exceeds the canonical JSON safe bound"
                )
            typed_values.append((type(item), item))
        if len(set(typed_values)) != len(typed_values):
            raise ContractError(
                f"$.dimensions[{index}].values: values must be unique"
            )
        dimension_bytes = canonical_json_bytes(dimension)
        if dimension_bytes in seen_dimensions:
            raise ContractError(
                f"$.dimensions[{index}]: duplicate dimension object"
            )
        seen_dimensions.add(dimension_bytes)
        finite_series *= len(values)
    if finite_series > MAX_SERIES:
        raise ContractError(
            f"$.dimensions: finite series product exceeds {MAX_SERIES}"
        )
    expected_hash = document_hash(
        card, excluded={"contentHash"}
    )
    require_hash(card["contentHash"], "$.contentHash")
    if card["contentHash"] != expected_hash:
        raise ContractError(
            "$.contentHash: does not match canonical card content"
        )
    reject_executable_content(card)
    return card


def validate_rule_operation(
    value: Any, *, as_of: datetime | None = None
) -> dict[str, Any]:
    operation = require_object(value, "$")
    kind = operation.get("operation")
    common = {
        "schemaVersion",
        "kind",
        "operation",
        "id",
        "generation",
        "scopeId",
        "target",
        "approvalRef",
        "observedAt",
        "expiresAt",
        "idempotencyKey",
    }
    if kind == "upsert":
        require_exact_keys(
            operation,
            common
            | {
                "modelRef",
                "cardRef",
                "routeKey",
                "expectedRuleHashes",
                "proposedCostMicrosUsd",
            },
            "$",
        )
        model_ref = require_string(
            operation["modelRef"], "$.modelRef", maximum=128
        )
        if MODEL_REF.fullmatch(model_ref) is None:
            raise ContractError("$.modelRef: invalid model reference")
        card_reference = require_string(
            operation["cardRef"], "$.cardRef", maximum=129
        )
        if CARD_REF.fullmatch(card_reference) is None:
            raise ContractError("$.cardRef: invalid card reference")
        card_version = int(card_reference.rsplit(":", 1)[1])
        if card_version > MAX_SAFE_INTEGER:
            raise ContractError(
                "$.cardRef: version exceeds safe integer bound"
            )
        route_key = require_string(
            operation["routeKey"], "$.routeKey", maximum=128
        )
        if ROUTE_KEY.fullmatch(route_key) is None:
            raise ContractError("$.routeKey: invalid route key")
        hashes = operation["expectedRuleHashes"]
        if (
            not isinstance(hashes, list)
            or not 1 <= len(hashes) <= MAX_LIST_ITEMS
        ):
            raise ContractError(
                "$.expectedRuleHashes: expected 1..25 hashes"
            )
        for index, rule_hash in enumerate(hashes):
            require_hash(
                rule_hash,
                f"$.expectedRuleHashes[{index}]",
            )
        if (
            type(operation["proposedCostMicrosUsd"]) is not int
            or operation["proposedCostMicrosUsd"] < 0
            or operation["proposedCostMicrosUsd"]
            > 100_000_000
        ):
            raise ContractError(
                "$.proposedCostMicrosUsd: expected 0..100000000"
            )
    elif kind == "cleanup":
        require_exact_keys(
            operation,
            common
            | {
                "ownershipEvidenceHash",
                "absenceEvidenceHash",
                "reason",
            },
            "$",
        )
        require_hash(
            operation["ownershipEvidenceHash"],
            "$.ownershipEvidenceHash",
        )
        require_hash(
            operation["absenceEvidenceHash"],
            "$.absenceEvidenceHash",
        )
        if (
            not isinstance(operation["reason"], str)
            or operation["reason"]
            not in {
                "verified_target_absence",
                "authorized_teardown",
                "authorized_rule_retirement",
            }
        ):
            raise ContractError("$.reason: cleanup reason is not allowed")
    else:
        raise ContractError("$.operation: operation type is not allowed")
    if (
        type(operation["schemaVersion"]) is not int
        or operation["schemaVersion"] != 1
        or operation["kind"] != "rule_operation"
    ):
        raise ContractError("$.kind/schemaVersion: invalid operation")
    require_string(operation["id"], "$.id", pattern=SYMBOL)
    require_string(
        operation["scopeId"], "$.scopeId", pattern=SYMBOL
    )
    if (
        type(operation["generation"]) is not int
        or operation["generation"] < 1
        or operation["generation"] > MAX_SAFE_INTEGER
    ):
        raise ContractError("$.generation: expected a positive integer")
    validate_target(operation["target"])
    require_string(
        operation["approvalRef"], "$.approvalRef", pattern=SYMBOL
    )
    require_string(
        operation["idempotencyKey"],
        "$.idempotencyKey",
        pattern=SYMBOL,
    )
    observed = parse_time(operation["observedAt"], "$.observedAt")
    expires = parse_time(operation["expiresAt"], "$.expiresAt")
    if expires <= observed:
        raise ContractError("$.expiresAt: must follow observedAt")
    if expires - observed > timedelta(days=1):
        raise ContractError(
            "$.expiresAt: operation lifetime exceeds 24 hours"
        )
    if as_of is not None:
        as_of = require_utc_instant(as_of, "as_of")
        if as_of < observed or as_of >= expires:
            raise ContractError("rule operation: not current")
    reject_executable_content(operation)
    return operation


def validate_cost_hold(
    value: Any, *, as_of: datetime | None = None
) -> dict[str, Any]:
    hold = require_object(value, "$")
    require_exact_keys(
        hold,
        {
            "schemaVersion",
            "kind",
            "id",
            "operationId",
            "scopeId",
            "amountMicrosUsd",
            "month",
            "status",
            "createdAt",
            "expiresAt",
        },
        "$",
    )
    if (
        type(hold["schemaVersion"]) is not int
        or hold["schemaVersion"] != 1
        or hold["kind"] != "cost_hold"
    ):
        raise ContractError("$.kind/schemaVersion: invalid cost hold")
    require_string(hold["id"], "$.id", pattern=SYMBOL)
    require_string(
        hold["operationId"], "$.operationId", pattern=SYMBOL
    )
    require_string(hold["scopeId"], "$.scopeId", pattern=SYMBOL)
    if (
        type(hold["amountMicrosUsd"]) is not int
        or hold["amountMicrosUsd"] < 0
        or hold["amountMicrosUsd"] > 100_000_000
    ):
        raise ContractError(
            "$.amountMicrosUsd: expected 0..100000000"
        )
    require_string(
        hold["month"], "$.month", pattern=UINT_MONTH
    )
    if (
        not isinstance(hold["status"], str)
        or hold["status"] not in HOLD_STATUSES
    ):
        raise ContractError("$.status: hold status is not allowed")
    created = parse_time(hold["createdAt"], "$.createdAt")
    expires = parse_time(hold["expiresAt"], "$.expiresAt")
    if (
        f"{created.year:04d}-{created.month:02d}"
        != hold["month"]
    ):
        raise ContractError(
            "$.month: must match createdAt UTC month"
        )
    if expires <= created:
        raise ContractError("$.expiresAt: must follow createdAt")
    if expires - created > timedelta(days=31):
        raise ContractError(
            "$.expiresAt: cost hold lifetime exceeds 31 days"
        )
    if as_of is not None:
        as_of = require_utc_instant(as_of, "as_of")
        if as_of < created or as_of >= expires:
            raise ContractError("cost hold: not current")
    reject_executable_content(hold)
    return hold


def validate_outcome(value: Any) -> dict[str, Any]:
    outcome = require_object(value, "$")
    require_exact_keys(
        outcome,
        {
            "schemaVersion",
            "kind",
            "id",
            "operationId",
            "scopeId",
            "primary",
            "reasonCode",
            "recordedAt",
        },
        "$",
    )
    if (
        type(outcome["schemaVersion"]) is not int
        or outcome["schemaVersion"] != 1
        or outcome["kind"] != "outcome"
    ):
        raise ContractError("$.kind/schemaVersion: invalid outcome")
    require_string(outcome["id"], "$.id", pattern=SYMBOL)
    require_string(
        outcome["operationId"], "$.operationId", pattern=SYMBOL
    )
    require_string(
        outcome["scopeId"], "$.scopeId", pattern=SYMBOL
    )
    if (
        not isinstance(outcome["primary"], str)
        or outcome["primary"] not in OUTCOMES
    ):
        raise ContractError("$.primary: outcome is not allowed")
    require_string(
        outcome["reasonCode"], "$.reasonCode", pattern=SYMBOL
    )
    parse_time(outcome["recordedAt"], "$.recordedAt")
    reject_executable_content(outcome)
    return outcome


def validate_operator_command(value: Any) -> dict[str, Any]:
    command = require_object(value, "$")
    require_exact_keys(
        command,
        {
            "schemaVersion",
            "kind",
            "id",
            "command",
            "scopeId",
            "approvalRef",
            "requestedBy",
            "requestedAt",
            "idempotencyKey",
        },
        "$",
    )
    if (
        type(command["schemaVersion"]) is not int
        or command["schemaVersion"] != 1
        or command["kind"] != "operator_command"
    ):
        raise ContractError(
            "$.kind/schemaVersion: invalid operator command"
        )
    require_string(command["id"], "$.id", pattern=SYMBOL)
    if (
        not isinstance(command["command"], str)
        or command["command"] not in COMMANDS
    ):
        raise ContractError("$.command: operator command is not allowed")
    require_string(
        command["scopeId"], "$.scopeId", pattern=SYMBOL
    )
    require_string(
        command["approvalRef"], "$.approvalRef", pattern=SYMBOL
    )
    requested_by = require_string(
        command["requestedBy"], "$.requestedBy", maximum=128
    )
    if re.fullmatch(
        r"command:[A-Za-z0-9][A-Za-z0-9._-]{0,119}",
        requested_by,
    ) is None:
        raise ContractError(
            "$.requestedBy: expected a reviewed command reference"
        )
    parse_time(command["requestedAt"], "$.requestedAt")
    require_string(
        command["idempotencyKey"],
        "$.idempotencyKey",
        pattern=SYMBOL,
    )
    reject_executable_content(command)
    return command


def validate_telemetry(value: Any) -> dict[str, Any]:
    telemetry = require_object(value, "$")
    require_exact_keys(
        telemetry,
        {
            "schemaVersion",
            "kind",
            "id",
            "assessmentId",
            "scopeId",
            "outcome",
            "inputHashes",
            "recordedAt",
            "reasonCode",
            "measures",
        },
        "$",
    )
    if (
        type(telemetry["schemaVersion"]) is not int
        or telemetry["schemaVersion"] != 1
        or telemetry["kind"] != "telemetry"
    ):
        raise ContractError("$.kind/schemaVersion: invalid telemetry")
    require_string(telemetry["id"], "$.id", pattern=SYMBOL)
    require_string(
        telemetry["assessmentId"],
        "$.assessmentId",
        pattern=SYMBOL,
    )
    require_string(
        telemetry["scopeId"], "$.scopeId", pattern=SYMBOL
    )
    if (
        not isinstance(telemetry["outcome"], str)
        or telemetry["outcome"] not in OUTCOMES
    ):
        raise ContractError("$.outcome: outcome is not allowed")
    hashes = telemetry["inputHashes"]
    if not isinstance(hashes, list) or not 1 <= len(hashes) <= 25:
        raise ContractError("$.inputHashes: expected 1..25 hashes")
    for index, value_hash in enumerate(hashes):
        require_hash(value_hash, f"$.inputHashes[{index}]")
    parse_time(telemetry["recordedAt"], "$.recordedAt")
    require_string(
        telemetry["reasonCode"], "$.reasonCode", pattern=SYMBOL
    )
    measures = require_object(telemetry["measures"], "$.measures")
    require_exact_keys(
        measures,
        {
            "admittedResources",
            "rulesPending",
            "lastObservedAgeSeconds",
        },
        "$.measures",
    )
    for key, measure in measures.items():
        if (
            type(measure) is not int
            or measure < 0
            or measure > 1_000_000_000
        ):
            raise ContractError(
                f"$.measures.{key}: expected 0..1000000000"
            )
    reject_executable_content(telemetry)
    return telemetry


def validate_document(
    value: Any, *, as_of: datetime | None = None
) -> dict[str, Any]:
    document = require_object(value, "$")
    if as_of is not None:
        as_of = require_utc_instant(as_of, "as_of")
    kind = document.get("kind")
    if not isinstance(kind, str):
        raise ContractError("$.kind: expected a string")
    validators = {
        "card": validate_card,
        "outcome": validate_outcome,
        "operator_command": validate_operator_command,
        "telemetry": validate_telemetry,
    }
    if kind == "approval":
        return validate_approval(document, as_of=as_of)
    if kind == "rule_operation":
        return validate_rule_operation(
            document, as_of=as_of
        )
    if kind == "cost_hold":
        return validate_cost_hold(document, as_of=as_of)
    validator = validators.get(kind)
    if validator is None:
        raise ContractError("$.kind: document kind is not allowed")
    return validator(document)


def validate_operation_bundle(
    operation_value: Any,
    approval_value: Any,
    *,
    card_value: Any | None = None,
    as_of: datetime | None = None,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any] | None]:
    operation = validate_rule_operation(
        operation_value, as_of=as_of
    )
    approval = validate_approval(
        approval_value, as_of=as_of
    )
    if (
        approval["id"] != operation["approvalRef"]
        or approval["scopeId"] != operation["scopeId"]
        or approval["generation"] != operation["generation"]
        or approval["operation"] != operation["operation"]
    ):
        raise ContractError(
            "approval does not bind the operation scope, generation and type"
        )
    if (
        approval["operationHash"]
        != document_hash(operation)
    ):
        raise ContractError(
            "approval does not bind the exact operation digest"
        )
    if operation["operation"] == "cleanup":
        if (
            approval["artifactKind"] != "rule_operation"
            or approval["artifactHash"]
            != document_hash(operation)
        ):
            raise ContractError(
                "cleanup approval does not bind the exact operation"
            )
        if card_value is not None:
            raise ContractError(
                "cleanup must not carry an active card"
            )
        return operation, approval, None
    card = validate_card(card_value)
    card_ref_parts = operation["cardRef"].rsplit(":", 1)
    if (
        len(card_ref_parts) != 2
        or card_ref_parts[0] != card["id"]
        or card_ref_parts[1] != str(card["version"])
    ):
        raise ContractError(
            "cardRef does not identify the approved card version"
        )
    if (
        approval["artifactKind"] != "card"
        or approval["artifactHash"] != card["contentHash"]
    ):
        raise ContractError(
            "approval does not bind the exact card digest"
        )
    return operation, approval, card


def _pin_payload(
    root: Path, pin_relative: Path = PIN_PATH
) -> dict[str, Any]:
    relative_pin = Path(pin_relative)
    if (
        relative_pin.is_absolute()
        or relative_pin.as_posix() != PIN_PATH.as_posix()
    ):
        raise ContractError("feed-pin: pin path is not canonical")
    pin_path = root / relative_pin
    reject_link_components(
        root.resolve(),
        relative_pin,
        "feed-pin",
        leaf_kind="file",
    )
    canonical_pin_path = (root / PIN_PATH).resolve()
    if pin_path.resolve() != canonical_pin_path:
        raise ContractError("feed-pin: pin path is not canonical")
    pin = require_object(
        load_json(pin_path), "feed-pin"
    )
    require_exact_keys(
        pin,
        {
            "schemaVersion",
            "name",
            "majorVersion",
            "bundleRoot",
            "manifest",
            "bundleSha256",
            "sourceCommit",
        },
        "feed-pin",
    )
    if (
        type(pin["schemaVersion"]) is not int
        or pin["schemaVersion"] != 1
        or pin["name"] != "herald-feed-contract"
        or type(pin["majorVersion"]) is not int
        or pin["majorVersion"] != 2
    ):
        raise ContractError(
            "feed-pin: expected the Herald v2 feed contract"
        )
    require_hash(pin["bundleSha256"], "feed-pin.bundleSha256")
    require_string(
        pin["sourceCommit"],
        "feed-pin.sourceCommit",
        minimum=40,
        maximum=40,
        pattern=COMMIT,
    )
    bundle_root_value = require_string(
        pin["bundleRoot"], "feed-pin.bundleRoot", maximum=180
    )
    manifest_value = require_string(
        pin["manifest"], "feed-pin.manifest", maximum=180
    )
    if (
        bundle_root_value != "contracts/feed/herald-v2"
        or manifest_value
        != "contracts/feed/bundle-manifest.json"
    ):
        raise ContractError("feed-pin: bundle paths are not exact")
    reject_link_components(
        root.resolve(),
        Path(bundle_root_value),
        "feed-pin.bundleRoot",
        leaf_kind="directory",
    )
    reject_link_components(
        root.resolve(),
        Path(bundle_root_value) / Path(manifest_value),
        "feed-pin.manifest",
        leaf_kind="file",
    )
    resolved_root = (root / Path(*bundle_root_value.split("/"))).resolve()
    resolved_manifest = (
        resolved_root / Path(*manifest_value.split("/"))
    ).resolve()
    if (
        resolved_root != root.resolve()
        and not resolved_root.is_relative_to(root.resolve())
    ):
        raise ContractError("feed-pin: bundle root escapes the checkout")
    if not resolved_manifest.is_relative_to(resolved_root):
        raise ContractError("feed-pin: manifest escapes the bundle root")
    return pin


def verify_feed_pin(
    root: Path, pin_relative: Path = PIN_PATH
) -> dict[str, Any]:
    pin = _pin_payload(root, pin_relative)
    bundle_root = root / Path(*pin["bundleRoot"].split("/"))
    expected_files = {
        "contracts/feed/resource-changed-v2.schema.json",
        "contracts/feed/resource-deleted-v2.schema.json",
        "contracts/feed/subscription-connected-v2.schema.json",
        "contracts/feed/verify_bundle.py",
        "registry/schema/replay-command.schema.json",
        "registry/schema/subscriber-registry.schema.json",
        "docs/contracts/README.md",
    }
    allowed_disk_files = expected_files | {
        "contracts/feed/bundle-manifest.json"
    }
    disk_files, disk_directories = scan_bundle_tree(bundle_root)
    if disk_files != allowed_disk_files:
        raise ContractError(
            "feed bundle contains unlisted or missing files"
        )
    expected_directories = {
        parent.as_posix()
        for relative in allowed_disk_files
        for parent in Path(relative).parents
        if parent != Path(".")
    }
    if disk_directories != expected_directories:
        raise ContractError(
            "feed bundle contains unlisted or missing directories"
        )
    manifest = require_object(
        load_json(bundle_root / Path(*pin["manifest"].split("/"))),
        "feed-manifest",
    )
    require_exact_keys(
        manifest,
        {
            "schemaVersion",
            "bundle",
            "majorVersion",
            "files",
            "bundleSha256",
        },
        "feed-manifest",
    )
    if (
        type(manifest["schemaVersion"]) is not int
        or manifest["schemaVersion"] != 1
        or manifest["bundle"] != "herald-feed-contract"
        or type(manifest["majorVersion"]) is not int
        or manifest["majorVersion"] != pin["majorVersion"]
    ):
        raise ContractError(
            "feed-manifest: identity differs from pin"
        )
    if manifest["bundleSha256"] != pin["bundleSha256"]:
        raise ContractError(
            "feed-pin: aggregate digest differs from the manifest"
        )
    files = manifest["files"]
    if not isinstance(files, list):
        raise ContractError("feed-manifest.files: expected an array")
    entries: list[dict[str, str]] = []
    for index, raw_entry in enumerate(files):
        entry = require_object(
            raw_entry, f"feed-manifest.files[{index}]"
        )
        require_exact_keys(
            entry, {"path", "sha256"}, f"feed-manifest.files[{index}]"
        )
        relative = require_string(
            entry["path"],
            f"feed-manifest.files[{index}].path",
            maximum=180,
        )
        if (
            relative not in expected_files
            or "\\" in relative
            or relative.startswith("/")
            or ".." in Path(relative).parts
        ):
            raise ContractError(
                "feed-manifest.files: path is outside the pinned set"
            )
        require_hash(
            entry["sha256"], f"feed-manifest.files[{index}].sha256"
        )
        path = bundle_root / Path(*relative.split("/"))
        try:
            actual = hashlib.sha256(
                normalized_bundle_bytes(path.read_bytes())
            ).hexdigest()
        except OSError as error:
            raise ContractError(
                f"Cannot read pinned bundle file {relative}: {error}"
            ) from error
        if actual != entry["sha256"]:
            raise ContractError(
                f"feed-manifest: digest differs for {relative}"
            )
        entries.append(entry)
    if (
        len(entries) != len(expected_files)
        or [item["path"] for item in entries]
        != sorted(expected_files)
    ):
        raise ContractError(
            "feed-manifest.files: incomplete, duplicated or unsorted"
        )
    payload = {
        "bundle": manifest["bundle"],
        "files": entries,
        "majorVersion": manifest["majorVersion"],
        "schemaVersion": manifest["schemaVersion"],
    }
    aggregate = hashlib.sha256(
        canonical_json_bytes(payload)
    ).hexdigest()
    if aggregate != manifest["bundleSha256"]:
        raise ContractError(
            "feed-manifest.bundleSha256: aggregate differs"
        )
    return manifest


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(
        description="Validate Augur's typed offline contracts."
    )
    subcommands = result.add_subparsers(dest="command", required=True)
    verify = subcommands.add_parser("verify-feed-pin")
    verify.add_argument(
        "--pin", default=str(PIN_PATH)
    )
    validate = subcommands.add_parser("validate")
    validate.add_argument("--path", required=True)
    validate.add_argument("--as-of")
    feed = subcommands.add_parser("validate-feed-event")
    feed.add_argument("--path", required=True)
    operation_bundle = subcommands.add_parser(
        "validate-operation"
    )
    operation_bundle.add_argument("--operation", required=True)
    operation_bundle.add_argument("--approval", required=True)
    operation_bundle.add_argument("--card")
    operation_bundle.add_argument("--as-of", required=True)
    return result


def main() -> int:
    args = parser().parse_args()
    try:
        if args.command == "verify-feed-pin":
            manifest = verify_feed_pin(ROOT, Path(args.pin))
            print(
                "Feed contract pin: pass "
                + manifest["bundleSha256"]
            )
            return 0
        if args.command == "validate-feed-event":
            validate_pinned_feed_event(
                ROOT, load_json(Path(args.path))
            )
            print("Feed event: pass")
            return 0
        if args.command == "validate-operation":
            if args.card is not None:
                card = load_json(Path(args.card))
                if card is None:
                    raise ContractError(
                        "--card cannot contain JSON null"
                    )
            else:
                card = None
            validate_operation_bundle(
                load_json(Path(args.operation)),
                load_json(Path(args.approval)),
                card_value=card,
                as_of=parse_time(args.as_of, "--as-of"),
            )
            print("Operation bundle: pass")
            return 0
        as_of = (
            parse_time(args.as_of, "--as-of")
            if args.as_of is not None
            else None
        )
        validate_document(load_json(Path(args.path)), as_of=as_of)
        print("Contract: pass")
        return 0
    except (ContractError, OSError) as error:
        print(f"contract error: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
