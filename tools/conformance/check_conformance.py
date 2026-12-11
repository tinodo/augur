#!/usr/bin/env python3
"""Fail closed on development profile, deployment and trust-policy drift."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import unquote, urlsplit


ROOT = Path(__file__).resolve().parents[2]
DEFAULT_POLICY = ROOT / "config" / "development" / "conformance-policy.json"
SHA256 = re.compile(r"^[0-9a-f]{64}$")
ARM_SEGMENT = re.compile(r"^[A-Za-z0-9._()-]+$")
ARM_PROVIDER_NAMESPACE = re.compile(
    r"^[A-Za-z][A-Za-z0-9]*"
    r"(?:-[A-Za-z0-9]+)*"
    r"(?:\.[A-Za-z][A-Za-z0-9]*(?:-[A-Za-z0-9]+)*)+$"
)
ARM_RESOURCE_TYPE = re.compile(
    r"^[A-Za-z][A-Za-z0-9]*(?:-[A-Za-z0-9]+)*$"
)
DNS_LABEL = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$"
)
UUID_PATTERN = re.compile(
    r"^[0-9a-fA-F]{8}-"
    r"[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{12}$"
)
ROOT_KEYS = {
    "schema_version",
    "plan_version",
    "product",
    "environment_class",
    "network_profile",
    "network",
    "resources",
    "modules",
    "principals",
    "connections",
    "knowledge_records",
    "deployment_steps",
}


class ConformanceError(RuntimeError):
    pass


@dataclass(frozen=True)
class Finding:
    code: str
    path: str
    message: str

    def as_dict(self) -> dict[str, str]:
        return {
            "code": self.code,
            "path": self.path,
            "message": self.message,
        }


def sha256_bytes(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def read_bytes(path: Path) -> bytes:
    try:
        return path.read_bytes()
    except OSError as error:
        raise ConformanceError(f"Cannot read {path}: {error}") from error


def load_json_bytes(raw: bytes, path: Path) -> Any:
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as error:
        raise ConformanceError(f"{path}: expected UTF-8 JSON") from error

    def no_duplicate_keys(
        pairs: list[tuple[str, Any]]
    ) -> dict[str, Any]:
        value: dict[str, Any] = {}
        for key, child in pairs:
            if key in value:
                raise ConformanceError(
                    f"{path}: duplicate JSON key {key!r}"
                )
            value[key] = child
        return value

    try:
        return json.loads(
            text,
            object_pairs_hook=no_duplicate_keys,
            parse_constant=lambda value: (_ for _ in ()).throw(
                ConformanceError(
                    f"{path}: invalid JSON constant {value}"
                )
            ),
        )
    except json.JSONDecodeError as error:
        raise ConformanceError(
            f"{path}: invalid JSON at line {error.lineno}, column {error.colno}"
        ) from error
    except ValueError as error:
        raise ConformanceError(f"{path}: invalid JSON value: {error}") from error


def load_json(path: Path) -> Any:
    return load_json_bytes(read_bytes(path), path)


def require_dict(value: Any, path: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ConformanceError(f"{path}: expected an object")
    return value


def require_list(value: Any, path: str) -> list[Any]:
    if not isinstance(value, list):
        raise ConformanceError(f"{path}: expected an array")
    return value


def require_string(value: Any, path: str) -> str:
    if not isinstance(value, str) or not value:
        raise ConformanceError(f"{path}: expected a non-empty string")
    return value


def invalid_json_text_findings(
    value: Any, path: str = "$"
) -> list[Finding]:
    findings: list[Finding] = []
    if isinstance(value, dict):
        for key, child in value.items():
            key_text = str(key)
            child_path = f"{path}.{key_text}"
            if any(not 0x20 <= ord(character) <= 0x7E for character in key_text):
                findings.append(
                    Finding(
                        "non_printable_ascii",
                        child_path,
                        "JSON keys must contain printable ASCII only",
                    )
                )
            findings.extend(invalid_json_text_findings(child, child_path))
    elif isinstance(value, list):
        for index, child in enumerate(value):
            findings.extend(
                invalid_json_text_findings(child, f"{path}[{index}]")
            )
    elif isinstance(value, str) and any(
        not 0x20 <= ord(character) <= 0x7E for character in value
    ):
        findings.append(
            Finding(
                "non_printable_ascii",
                path,
                "JSON values must contain printable ASCII only",
            )
        )
    return findings


def canonical_scalar(value: Any) -> str:
    return value.casefold() if isinstance(value, str) else str(value).casefold()


def normalized_identifier(value: object) -> str:
    return re.sub(r"[^a-z0-9]", "", str(value).casefold())


def normalized_app_setting_name(value: str) -> str:
    return value.casefold().replace(":", "__")


def walk(
    value: Any, path: str = "$"
) -> Iterable[tuple[str, str, Any, bool]]:
    if isinstance(value, dict):
        for key, child in value.items():
            key_text = str(key)
            child_path = f"{path}.{key_text}"
            yield child_path, key_text, child, False
            yield from walk(child, child_path)
    elif isinstance(value, list):
        for index, child in enumerate(value):
            child_path = f"{path}[{index}]"
            if isinstance(child, (dict, list)):
                yield from walk(child, child_path)
            else:
                yield child_path, f"[{index}]", child, True


def is_active(value: Any) -> bool:
    if value is None or value is False or value == 0:
        return False
    if isinstance(value, str):
        folded = value.strip().casefold()
        return folded not in {"", "0", "false", "none", "disabled"}
    if isinstance(value, (list, dict, tuple, set)):
        return bool(value)
    return True


def case_insensitive_duplicates(
    value: Any, path: str = "$"
) -> list[str]:
    findings: list[str] = []
    if isinstance(value, dict):
        seen: dict[str, str] = {}
        for key, child in value.items():
            normalized = str(key).casefold()
            if normalized in seen:
                findings.append(
                    f"{path}.{key} conflicts with {seen[normalized]!r}"
                )
            else:
                seen[normalized] = str(key)
            findings.extend(
                case_insensitive_duplicates(child, f"{path}.{key}")
            )
    elif isinstance(value, list):
        for index, child in enumerate(value):
            findings.extend(
                case_insensitive_duplicates(child, f"{path}[{index}]")
            )
    return findings


def recursive_matching_values(value: Any, name: str) -> list[Any]:
    normalized = name.casefold()
    values: list[Any] = []
    if isinstance(value, dict):
        for key, child in value.items():
            if str(key).casefold() == normalized:
                values.append(child)
            values.extend(recursive_matching_values(child, name))
    elif isinstance(value, list):
        for child in value:
            values.extend(recursive_matching_values(child, name))
    return values


def property_at_path(
    value: Any, path: tuple[str, ...]
) -> tuple[bool, Any]:
    current = value
    for segment in path:
        if not isinstance(current, dict):
            return False, None
        matches = [
            child
            for key, child in current.items()
            if str(key).casefold() == segment.casefold()
        ]
        if len(matches) != 1:
            return False, None
        current = matches[0]
    return True, current


def property_occurrences(
    value: Any,
    names: set[str],
    path: tuple[str, ...] = (),
) -> list[tuple[tuple[str, ...], Any]]:
    normalized = {name.casefold() for name in names}
    occurrences: list[tuple[tuple[str, ...], Any]] = []
    if isinstance(value, dict):
        for key, child in value.items():
            child_path = (*path, str(key))
            if str(key).casefold() in normalized:
                occurrences.append((child_path, child))
            occurrences.extend(
                property_occurrences(child, names, child_path)
            )
    elif isinstance(value, list):
        for index, child in enumerate(value):
            occurrences.extend(
                property_occurrences(child, names, (*path, str(index)))
            )
    return occurrences


def case_insensitive_fields(
    value: Any, expected: set[str]
) -> dict[str, Any] | None:
    if not isinstance(value, dict):
        return None
    normalized_expected = {item.casefold() for item in expected}
    normalized: dict[str, Any] = {}
    for key, child in value.items():
        folded = str(key).casefold()
        if folded in normalized or folded not in normalized_expected:
            return None
        normalized[folded] = child
    if set(normalized) != normalized_expected:
        return None
    return normalized


def valid_dns_host(value: Any, *, require_fqdn: bool = True) -> bool:
    if (
        not isinstance(value, str)
        or not value
        or not value.isascii()
        or len(value) > 253
        or value.endswith(".")
    ):
        return False
    labels = value.split(".")
    numeric_ipv4_labels = (
        len(labels) <= 4
        and all(
            re.fullmatch(
                r"(?:[0-9]+|0[xX][0-9A-Fa-f]*)", label
            )
            for label in labels
        )
    )
    return (
        bool(labels)
        and (not require_fqdn or len(labels) > 1)
        and all(DNS_LABEL.fullmatch(label) for label in labels)
        and not (len(labels) > 1 and labels[-1].isdigit())
        and not numeric_ipv4_labels
        and not re.fullmatch(
            r"(?:[0-9]+|0[xX][0-9A-Fa-f]*)", labels[-1]
        )
    )


def valid_resource_name(value: Any) -> bool:
    if (
        not isinstance(value, str)
        or not value
        or value != value.strip()
    ):
        return False
    parts = value.split("/")
    return all(
        part not in {".", ".."}
        and not part.endswith(".")
        and ARM_SEGMENT.fullmatch(part) is not None
        for part in parts
    )


def valid_event_subscription_child(value: Any) -> bool:
    return (
        isinstance(value, str)
        and re.fullmatch(
            r"[A-Za-z0-9](?:[A-Za-z0-9-]{1,62}[A-Za-z0-9])",
            value,
        )
        is not None
    )


def effective_property_path(
    rule: dict[str, Any], rule_name: str
) -> tuple[str, ...]:
    paths = rule.get("property_paths")
    if not isinstance(paths, dict):
        return ()
    selected = paths.get(rule_name)
    if not isinstance(selected, list) or not all(
        isinstance(part, str) and part for part in selected
    ):
        return ()
    return tuple(selected)


def valid_arm_provider_chain(parts: list[str]) -> bool:
    if (
        len(parts) < 3
        or ARM_PROVIDER_NAMESPACE.fullmatch(parts[0]) is None
    ):
        return False
    index = 1
    pairs_in_provider = 0
    while index < len(parts):
        if parts[index].casefold() == "providers":
            if (
                pairs_in_provider == 0
                or
                index + 3 >= len(parts)
                or ARM_PROVIDER_NAMESPACE.fullmatch(parts[index + 1])
                is None
            ):
                return False
            index += 2
            pairs_in_provider = 0
            continue
        if (
            parts[index].casefold() == "providers"
            or
            index + 1 >= len(parts)
            or ARM_RESOURCE_TYPE.fullmatch(parts[index]) is None
            or not parts[index + 1]
        ):
            return False
        index += 2
        pairs_in_provider += 1
    return pairs_in_provider > 0


def scope_reference_matches_class(
    reference: object, scope_class: object
) -> bool:
    if not isinstance(reference, str) or not isinstance(scope_class, str):
        return False
    if reference != reference.strip():
        return False
    if not reference.startswith("/"):
        parts = reference.split(":", 2)
        return (
            len(parts) == 3
            and parts[0] == "synthetic"
            and parts[1] == scope_class
            and valid_resource_name(parts[2])
        )
    raw_parts = reference[1:].split("/")
    if any(
        not part
        or part in {".", ".."}
        or part.endswith(".")
        or ARM_SEGMENT.fullmatch(part) is None
        for part in raw_parts
    ):
        return False
    parts = [part.casefold() for part in raw_parts]
    if len(parts) < 2 or parts[0] != "subscriptions":
        return False
    if UUID_PATTERN.fullmatch(parts[1]) is None:
        return False
    if scope_class == "subscription_read_only":
        return len(parts) == 2
    if len(parts) >= 4 and parts[2] == "resourcegroups":
        if scope_class == "resource_group":
            return len(parts) == 4
        if scope_class != "resource":
            return False
        return (
            len(parts) >= 8
            and parts[4] == "providers"
            and valid_arm_provider_chain(raw_parts[5:])
        )
    return False


def arm_provider_segments(reference: str) -> list[str] | None:
    if not reference.startswith("/"):
        return None
    if not scope_reference_matches_class(reference, "resource"):
        return None
    parts = reference.strip("/").split("/")
    lowered = [part.casefold() for part in parts]
    if (
        len(lowered) < 8
        or lowered[0] != "subscriptions"
        or lowered[2] != "resourcegroups"
        or lowered[4] != "providers"
    ):
        return None
    return lowered[5:]


def destination_resource_matches_endpoint(
    resource_id: str, endpoint_type: object
) -> bool:
    if not isinstance(endpoint_type, str):
        return False
    segments = arm_provider_segments(resource_id)
    if segments is None:
        return False
    contracts = {
        "StorageQueue": (
            "microsoft.storage",
            "storageaccounts",
        ),
        "StorageBlob": (
            "microsoft.storage",
            "storageaccounts",
        ),
        "ServiceBusQueue": (
            "microsoft.servicebus",
            "namespaces",
            "queues",
        ),
        "ServiceBusTopic": (
            "microsoft.servicebus",
            "namespaces",
            "topics",
        ),
        "EventHub": (
            "microsoft.eventhub",
            "namespaces",
            "eventhubs",
        ),
        "AzureFunction": (
            "microsoft.web",
            "sites",
            "functions",
        ),
    }
    expected = contracts.get(endpoint_type)
    if expected is None:
        return False
    if endpoint_type in {"StorageQueue", "StorageBlob"}:
        return len(segments) == 3 and (
            segments[0],
            segments[1],
        ) == expected
    if endpoint_type in {"AzureFunction"}:
        return len(segments) == 5 and (
            segments[0],
            segments[1],
            segments[3],
        ) == expected
    return len(segments) == 5 and (
        segments[0],
        segments[1],
        segments[3],
    ) == expected


def resolve_application_insights(
    inventory: dict[str, Any],
    raw: dict[str, Any],
    package: str,
) -> tuple[dict[str, Any] | None, bool]:
    reference = raw.get("application_insights_ref")
    if not isinstance(reference, str) or not reference:
        return None, False
    resources = inventory.get("resources")
    if not isinstance(resources, list):
        return None, False
    components = [
        candidate
        for candidate in resources
        if (
            isinstance(candidate, dict)
            and str(candidate.get("type", "")).casefold()
            == "microsoft.insights/components"
            and str(candidate.get("name", "")).casefold()
            == reference.casefold()
            and candidate.get("package") == package
        )
    ]
    if len(components) != 1:
        return None, False
    component = components[0]
    properties = component.get("properties")
    if not isinstance(properties, dict):
        return None, False
    present, local_auth_disabled = property_at_path(
        properties, ("DisableLocalAuth",)
    )
    if not present or local_auth_disabled is not True:
        return None, False
    for endpoint_name in ("ingestion_endpoint", "live_endpoint"):
        endpoint_present, endpoint = property_at_path(
            properties, (endpoint_name,)
        )
        if endpoint_present and (
            not isinstance(endpoint, str)
            or not endpoint.casefold().startswith("https://")
            or not valid_connection_target(endpoint)
        ):
            return None, False
    connections = inventory.get("connections")
    connection_valid = isinstance(connections, list) and any(
        isinstance(connection, dict)
        and isinstance(connection.get("target"), str)
        and (
            connection["target"].casefold() == reference.casefold()
            or arm_id_matches_resource(
                connection["target"],
                "Microsoft.Insights/components",
                resolved_resource_instance_names(component),
            )
        )
        and connection.get("package") == package
        and connection.get("auth_mode") == "managed_identity"
        and connection.get("stored_secret") is False
        and isinstance(connection.get("identity_ref"), str)
        and isinstance(raw.get("identity_ref"), str)
        and canonical_identity_id(connection["identity_ref"])
        == canonical_identity_id(raw["identity_ref"])
        for connection in connections
    )
    return properties, connection_valid


def canonical_identity_id(value: str) -> str:
    return value.casefold()


def decoded_text_forms(value: str) -> list[str]:
    forms = [value]
    while True:
        decoded = unquote(forms[-1])
        if decoded == forms[-1]:
            break
        forms.append(decoded)
    return forms


def url_has_forbidden_credential(value: str) -> bool:
    for candidate in decoded_text_forms(value):
        lowered = candidate.casefold()
        if any(
            marker in lowered
            for marker in (
                "accountkey=",
                "sharedaccesssignature=",
                "client" + "secret=",
                "secret=",
                "instrumentationkey=",
                "password=",
                "access_token=",
                "bearer ",
            )
        ):
            return True
        for token in re.split(r"[&;?#]", candidate):
            key, separator, _ = token.partition("=")
            key = key.strip().casefold()
            if separator and key in {
                "sig",
                "se",
                "sp",
                "sv",
                "sastoken",
                "token",
                "accountkey",
                "sharedaccesskey",
                "sharedaccesssignature",
                "client" + "secret",
                "secret",
            }:
                return True
        try:
            parsed = urlsplit(candidate)
        except ValueError:
            return True
        if parsed.username is not None or parsed.password is not None:
            return True
        path_markers = {
            "apikey",
            "accesskey",
            "accountkey",
            "clientsecret",
            "connectionstring",
            "instrumentationkey",
            "password",
            "sas",
            "secret",
            "sharedkey",
            "sig",
            "token",
            "sharedaccesskey",
            "sharedaccesssignature",
        }
        sas_path_keys = {
            "sig",
            "se",
            "sp",
            "sv",
            "ss",
            "srt",
            "sr",
            "st",
            "spr",
        }
        if any(
            marker in re.findall(r"[a-z0-9]+", segment.casefold())
            for marker in path_markers
            for segment in parsed.path.split("/")
            if segment
        ):
            return True
        if any(
            marker in normalized_identifier(segment)
            for marker in {
                "accesskey",
                "accountkey",
                "apikey",
                "clientsecret",
                "connectionstring",
                "instrumentationkey",
                "password",
                "sastoken",
                "sharedkey",
                "sharedaccesssignature",
            }
            for segment in parsed.path.split("/")
            if segment
        ):
            return True
        if any(
            separator
            and key.casefold() in sas_path_keys
            for segment in parsed.path.split("/")
            for key, separator, _ in [segment.partition("=")]
            if segment
        ):
            return True
        query_parts = [
            item.partition("=")[0].casefold()
            for item in parsed.query.split("&")
            if item
        ]
        if any(
            key in {
                "sig",
                "se",
                "sp",
                "sv",
                "sastoken",
                "token",
                "secret",
            }
            for key in query_parts
        ):
            return True
    return False


def contains_inline_credential(
    value: Any, policy: dict[str, Any]
) -> bool:
    if not isinstance(value, str):
        return False
    return any(
        any(
            normalized_identifier(marker)
            in normalized_identifier(form)
            for marker in policy["forbidden_credential_markers"]
        )
        or any(
            marker in form.casefold()
            for marker in policy[
                "forbidden_credential_value_markers"
            ]
        )
        or re.search(r"\bbearer\s+\S", form, flags=re.IGNORECASE)
        for form in decoded_text_forms(value)
    ) or url_has_forbidden_credential(value)


def valid_connection_target(value: Any) -> bool:
    if not isinstance(value, str) or not value or value != value.strip():
        return False
    if (
        not value.isascii()
        or "\\" in value
        or "%" in value
        or ";" in value
        or any(
            character in '[]<>"|`{}^'
            for character in value
        )
        or any(
            not 0x20 <= ord(character) <= 0x7E
            for form in decoded_text_forms(value)
            for character in form
        )
        or any(
            re.search(r"%(?![0-9A-Fa-f]{2})", form)
            for form in decoded_text_forms(value)
        )
        or any("\\" in form for form in decoded_text_forms(value))
        or any(
            re.search(
                r"%(?:2f|3f|23|26|5c)",
                form,
                flags=re.IGNORECASE,
            )
            for form in decoded_text_forms(value)
        )
        or any(
            character.isspace() or ord(character) < 0x20 or ord(character) == 0x7F
            for character in value
        )
        or any(
            character.isspace()
            or ord(character) < 0x20
            or ord(character) == 0x7F
            for form in decoded_text_forms(value)
            for character in form
        )
    ):
        return False
    if "://" not in value:
        if value.casefold().startswith(("http:", "https:")):
            return False
        if value.startswith("/"):
            return (
                scope_reference_matches_class(value, "resource")
                and not url_has_forbidden_credential(value)
            )
        return (
            re.fullmatch(
                r"[A-Za-z0-9][A-Za-z0-9._/-]*",
                value,
            )
            is not None
            and not url_has_forbidden_credential(value)
        )
    try:
        parsed = urlsplit(value)
        port = parsed.port
    except ValueError:
        return False
    if (
        parsed.scheme.casefold() != "https"
        or parsed.hostname is None
        or not valid_dns_host(parsed.hostname)
        or parsed.hostname != parsed.hostname.strip()
        or any(
            character.isspace()
            for character in parsed.hostname
        )
        or parsed.username is not None
        or parsed.password is not None
        or ":" in parsed.netloc
        or parsed.query
        or parsed.fragment
        or "?" in value
        or "#" in value
        or url_has_forbidden_credential(value)
        or any(
            "//" in path_form
            for path_form in decoded_text_forms(parsed.path)
        )
        or any(
            segment in {".", ".."}
            for path_form in decoded_text_forms(parsed.path)
            for segment in path_form.split("/")
        )
    ):
        return False
    return port is None


def valid_entra_identifier(value: Any) -> bool:
    if (
        not isinstance(value, str)
        or not value
        or not value.isascii()
        or "\\" in value
        or "%" in value
        or ";" in value
        or any(
            character in '[]<>"|`{}^'
            for character in value
        )
        or any(
            not 0x20 <= ord(character) <= 0x7E
            for form in decoded_text_forms(value)
            for character in form
        )
        or any(
            re.search(r"%(?![0-9A-Fa-f]{2})", form)
            for form in decoded_text_forms(value)
        )
        or any("\\" in form for form in decoded_text_forms(value))
        or any(
            re.search(
                r"%(?:2f|3f|23|26|5c)",
                form,
                flags=re.IGNORECASE,
            )
            for form in decoded_text_forms(value)
        )
        or any(character.isspace() for character in value)
        or any(
            character.isspace()
            or ord(character) < 0x20
            or ord(character) == 0x7F
            for form in decoded_text_forms(value)
            for character in form
        )
    ):
        return False
    if UUID_PATTERN.fullmatch(value):
        return True
    if value.casefold().startswith("api://"):
        try:
            parsed = urlsplit(value)
            port = parsed.port
        except ValueError:
            return False
        return (
            parsed.scheme.casefold() == "api"
            and parsed.hostname is not None
            and valid_dns_host(parsed.hostname, require_fqdn=False)
            and value == value.strip()
            and parsed.username is None
            and parsed.password is None
            and ":" not in parsed.netloc
            and port is None
            and not parsed.query
            and not parsed.fragment
            and "?" not in value
            and "#" not in value
            and not url_has_forbidden_credential(value)
            and not any(
                "//" in path_form
                for path_form in decoded_text_forms(parsed.path)
            )
            and all(
                segment not in {".", ".."}
                for path_form in decoded_text_forms(parsed.path)
                for segment in path_form.split("/")
            )
        )
    return (
        value.casefold().startswith("https://")
        and valid_connection_target(value)
    )


def valid_blob_container_name(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    return (
        3 <= len(value) <= 63
        and re.fullmatch(
            r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?",
            value,
        )
        is not None
        and "--" not in value
    )


def valid_storage_table_name(value: Any) -> bool:
    return (
        isinstance(value, str)
        and 3 <= len(value) <= 63
        and re.fullmatch(r"[A-Za-z][A-Za-z0-9]*", value) is not None
    )


def arm_id_matches_resource(
    reference: str,
    resource_type: str,
    resource_names: str | tuple[str, ...],
) -> bool:
    segments = arm_provider_segments(reference)
    if segments is None:
        return False
    type_parts = resource_type.casefold().split("/")
    if len(type_parts) < 2 or len(segments) < 3:
        return False
    if segments[0] != type_parts[0]:
        return False
    for index, provider_type in enumerate(type_parts[1:]):
        segment_index = 1 + index * 2
        if (
            segment_index >= len(segments)
            or segments[segment_index] != provider_type
        ):
            return False
    expected_names = (
        (resource_names,)
        if isinstance(resource_names, str)
        else resource_names
    )
    expected_count = len(type_parts[1:])
    expected_length = 1 + 2 * expected_count
    if (
        len(segments) != expected_length
        or len(expected_names) != expected_count
    ):
        return False
    return all(
        segments[2 + index * 2] == expected_name.casefold()
        for index, expected_name in enumerate(expected_names)
    )


def resolved_resource_instance_names(
    resource: dict[str, Any],
) -> tuple[str, ...]:
    resource_type = resource.get("type")
    resource_name = resource.get("name")
    if (
        not isinstance(resource_type, str)
        or not isinstance(resource_name, str)
    ):
        return ()
    expected_count = len(resource_type.split("/")) - 1
    name_parts = tuple(resource_name.split("/"))
    if len(name_parts) == expected_count:
        return name_parts
    parent_ref = resource.get("parent_ref")
    if not isinstance(parent_ref, str):
        return ()
    leaf_name = name_parts[-1]
    folded_type = resource_type.casefold()
    if (
        folded_type
        in {
            "microsoft.storage/storageaccounts/"
            "blobservices/containers",
            "microsoft.storage/storageaccounts/"
            "queueservices/queues",
            "microsoft.storage/storageaccounts/"
            "tableservices/tables",
        }
        and expected_count == 3
    ):
        return parent_ref, "default", leaf_name
    if expected_count == 2:
        return parent_ref, leaf_name
    return ()


def resource_public_exposure(
    resource: dict[str, Any],
    policy: dict[str, Any],
    inventory: dict[str, Any],
) -> bool:
    properties = resource.get("properties")
    resource_type = resource.get("type")
    rule = (
        resource_rule(policy, resource_type)
        if isinstance(resource_type, str)
        else None
    )
    if rule is None:
        return False
    if isinstance(properties, dict):
        for control_name in (
            "public_network_access",
            "public_ingestion",
            "public_query",
        ):
            control_path = effective_property_path(rule, control_name)
            if not control_path:
                continue
            present, value = property_at_path(properties, control_path)
            if (
                present
                and isinstance(value, str)
                and value.casefold() == "enabled"
            ):
                return True
    parent_type = rule.get("required_parent_type")
    parent_ref = resource.get("parent_ref")
    if (
        isinstance(resource_type, str)
        and resource_type.casefold().endswith("/eventsubscriptions")
        and isinstance(resource.get("name"), str)
        and "/" in resource["name"]
    ):
        parent_type = resource_type.rsplit("/", 1)[0]
        parent_ref = resource["name"].rsplit("/", 1)[0]
    rows = inventory.get("resources")
    if (
        not isinstance(parent_type, str)
        or not isinstance(parent_ref, str)
        or not isinstance(rows, list)
    ):
        return False
    parents = [
        candidate
        for candidate in rows
        if isinstance(candidate, dict)
        and isinstance(candidate.get("name"), str)
        and str(candidate.get("type", "")).casefold()
        == parent_type.casefold()
        and candidate["name"].casefold() == parent_ref.casefold()
        and candidate.get("package") == resource.get("package")
    ]
    return (
        len(parents) == 1
        and resource_public_exposure(parents[0], policy, inventory)
    )


def parse_semicolon_settings(
    value: object,
) -> dict[str, str] | None:
    if not isinstance(value, str):
        return None
    parsed: dict[str, str] = {}
    for item in value.split(";"):
        if not item.strip():
            return None
        key, separator, child = item.partition("=")
        if not separator or not key.strip():
            return None
        normalized = key.strip().casefold()
        if normalized in parsed:
            return None
        parsed[normalized] = child.strip()
    return parsed


def allowed_string_list(value: Any, path: str) -> set[str]:
    values = require_list(value, path)
    return {
        require_string(item, f"{path}[{index}]")
        for index, item in enumerate(values)
    }


def product_policy(
    policy: dict[str, Any], product: str
) -> tuple[str, dict[str, Any]]:
    products = require_dict(policy["products"], "policy.products")
    normalized = product.casefold()
    for name, value in products.items():
        if name.casefold() == normalized:
            return name, require_dict(value, f"policy.products.{name}")
    raise ConformanceError(f"Unknown product {product!r}")


def validate_policy(policy_value: Any) -> dict[str, Any]:
    policy = require_dict(policy_value, "policy")
    if invalid_json_text_findings(policy, "policy"):
        raise ConformanceError(
            "policy: keys and values must contain printable ASCII only"
        )
    required = {
        "schema_version",
        "plan_version",
        "environment_class",
        "network_profile",
        "zero_network_metrics",
        "products",
        "resources",
        "forbidden_resource_type_prefixes",
        "forbidden_capacity_properties",
        "approved_modules",
        "principal_kinds",
        "principal_scope_classes",
        "connection_auth_modes",
        "forbidden_credential_markers",
        "forbidden_exact_app_setting_names",
        "forbidden_credential_value_markers",
        "allowed_knowledge_kinds",
        "allowed_knowledge_provenance",
        "forbidden_knowledge_properties",
        "allowed_deployment_steps",
        "allowed_deployment_sources",
    }
    if set(policy) != required:
        missing = sorted(required - set(policy))
        extra = sorted(set(policy) - required)
        raise ConformanceError(
            f"policy: keys differ (missing={missing!r}, extra={extra!r})"
        )
    if type(policy["schema_version"]) is not int or policy["schema_version"] != 1:
        raise ConformanceError("policy: schema_version must be 1")
    require_string(policy["plan_version"], "policy.plan_version")
    require_string(
        policy["environment_class"], "policy.environment_class"
    )
    require_string(
        policy["network_profile"], "policy.network_profile"
    )
    for key in (
        "zero_network_metrics",
        "forbidden_resource_type_prefixes",
        "forbidden_capacity_properties",
        "principal_kinds",
        "principal_scope_classes",
        "connection_auth_modes",
        "forbidden_credential_markers",
        "forbidden_exact_app_setting_names",
        "forbidden_credential_value_markers",
        "allowed_knowledge_kinds",
        "allowed_knowledge_provenance",
        "forbidden_knowledge_properties",
        "allowed_deployment_steps",
        "allowed_deployment_sources",
    ):
        allowed_string_list(policy[key], f"policy.{key}")
    require_list(policy["approved_modules"], "policy.approved_modules")
    products = require_dict(policy["products"], "policy.products")
    if not products:
        raise ConformanceError("policy.products must not be empty")
    for name, item in products.items():
        product = require_dict(item, f"policy.products.{name}")
        if set(product) != {"prefix", "packages"}:
            raise ConformanceError(
                f"policy.products.{name}: keys must be prefix and packages"
            )
        require_string(product["prefix"], f"policy.products.{name}.prefix")
        if not allowed_string_list(
            product["packages"], f"policy.products.{name}.packages"
        ):
            raise ConformanceError(
                f"policy.products.{name}.packages must not be empty"
            )
    resources = require_dict(policy["resources"], "policy.resources")
    allowed_rule_keys = {
        "kinds",
        "skus",
        "requires_identity",
        "requires_server_farm",
        "minimum_tls_version",
        "scm_tls_version",
        "tls_versions",
        "requires_https",
        "shared_key_access",
        "allow_blob_public_access",
        "disable_local_auth",
        "public_network_access",
        "public_access",
        "public_ingestion",
        "public_query",
        "sku_path",
        "sku_fields",
        "sku_values",
        "required_properties",
        "property_paths",
        "publishing_credentials_allowed",
        "required_parent_type",
        "required_names",
        "requires_delivery_identity",
        "delivery_identity_types",
        "delivery_endpoint_types",
        "deployment_blob_endpoint_suffixes",
    }
    for resource_type, item in resources.items():
        rule = require_dict(item, f"policy.resources.{resource_type}")
        if set(rule) - allowed_rule_keys:
            raise ConformanceError(
                f"policy.resources.{resource_type}: "
                f"unapproved controls {sorted(set(rule) - allowed_rule_keys)!r}"
            )
        missing_rule_keys = {"kinds", "skus"} - set(rule)
        if missing_rule_keys:
            raise ConformanceError(
                f"policy.resources.{resource_type}: "
                f"missing controls {sorted(missing_rule_keys)!r}"
            )
        for key in ("kinds", "skus"):
            allowed_string_list(rule[key], f"policy.resources.{resource_type}.{key}")
        if "sku_path" in rule:
            path_values = rule["sku_path"]
            if not isinstance(path_values, list) or not all(
                isinstance(item, str) and item
                for item in path_values
            ):
                raise ConformanceError(
                    f"policy.resources.{resource_type}.sku_path: "
                    "expected path parts"
                )
        if "sku_fields" in rule:
            allowed_string_list(
                rule["sku_fields"],
                f"policy.resources.{resource_type}.sku_fields",
            )
        if "sku_values" in rule:
            values = require_dict(
                rule["sku_values"],
                f"policy.resources.{resource_type}.sku_values",
            )
            for key, value in values.items():
                require_string(
                    value,
                    f"policy.resources.{resource_type}.sku_values.{key}",
                )
        if "required_properties" in rule:
            require_dict(
                rule["required_properties"],
                f"policy.resources.{resource_type}.required_properties",
            )
        if "required_parent_type" in rule:
            require_string(
                rule["required_parent_type"],
                f"policy.resources.{resource_type}.required_parent_type",
            )
        if "required_names" in rule:
            allowed_string_list(
                rule["required_names"],
                f"policy.resources.{resource_type}.required_names",
            )
        if "delivery_identity_types" in rule:
            allowed_string_list(
                rule["delivery_identity_types"],
                f"policy.resources.{resource_type}.delivery_identity_types",
            )
        if "delivery_endpoint_types" in rule:
            allowed_string_list(
                rule["delivery_endpoint_types"],
                f"policy.resources.{resource_type}.delivery_endpoint_types",
            )
        if "deployment_blob_endpoint_suffixes" in rule:
            allowed_string_list(
                rule["deployment_blob_endpoint_suffixes"],
                f"policy.resources.{resource_type}."
                "deployment_blob_endpoint_suffixes",
            )
        if (
            resource_type.casefold() == "microsoft.web/sites"
            and not rule.get("deployment_blob_endpoint_suffixes")
        ):
            raise ConformanceError(
                "policy.resources.microsoft.web/sites: deployment blob "
                "endpoint suffixes are required"
            )
        if (
            "required_names" in rule
            and "required_parent_type" not in rule
        ):
            raise ConformanceError(
                f"policy.resources.{resource_type}: "
                "required names need a parent type"
            )
        if "required_parent_type" in rule:
            require_string(
                rule["required_parent_type"],
                f"policy.resources.{resource_type}.required_parent_type",
            )
        if "required_names" in rule:
            allowed_string_list(
                rule["required_names"],
                f"policy.resources.{resource_type}.required_names",
            )
        if "property_paths" in rule:
            paths = require_dict(
                rule["property_paths"],
                f"policy.resources.{resource_type}.property_paths",
            )
            for control, control_path in paths.items():
                if (
                    not isinstance(control_path, list)
                    or not control_path
                    or not all(
                        isinstance(part, str) and part
                        for part in control_path
                    )
                ):
                    raise ConformanceError(
                        f"policy.resources.{resource_type}."
                        f"property_paths.{control}: expected path parts"
                    )
        if "tls_versions" in rule:
            allowed_string_list(
                rule["tls_versions"],
                f"policy.resources.{resource_type}.tls_versions",
            )
        if rule["skus"] and (
            "sku_path" not in rule or "sku_fields" not in rule
        ):
            raise ConformanceError(
                f"policy.resources.{resource_type}: allowlisted SKUs "
                "need sku_path and sku_fields"
            )
        property_controls = {
            "minimum_tls_version",
            "scm_tls_version",
            "requires_https",
            "shared_key_access",
            "allow_blob_public_access",
            "disable_local_auth",
            "public_network_access",
            "public_access",
            "public_ingestion",
            "public_query",
            "publishing_credentials_allowed",
        }
        property_paths = rule.get("property_paths", {})
        missing_paths = {
            control
            for control in property_controls
            if control in rule and control not in property_paths
        }
        if missing_paths:
            raise ConformanceError(
                f"policy.resources.{resource_type}: missing effective "
                f"property paths {sorted(missing_paths)!r}"
            )
        if (
            rule.get("requires_server_farm")
            and "server_farm" not in property_paths
        ):
            raise ConformanceError(
                f"policy.resources.{resource_type}: missing effective "
                "server farm path"
            )
        if (
            {"minimum_tls_version", "scm_tls_version"} & set(rule)
            and "tls_versions" not in rule
        ):
            raise ConformanceError(
                f"policy.resources.{resource_type}: minimum_tls_version "
                "needs provider-specific tls_versions"
            )
        if rule.get("requires_delivery_identity") and (
            not rule.get("delivery_identity_types")
            or not rule.get("delivery_endpoint_types")
        ):
            raise ConformanceError(
                f"policy.resources.{resource_type}: delivery identity "
                "requires identity and endpoint allowlists"
            )
        for key in (
            "requires_identity",
            "requires_https",
            "shared_key_access",
            "allow_blob_public_access",
            "disable_local_auth",
            "publishing_credentials_allowed",
            "requires_delivery_identity",
            "requires_server_farm",
        ):
            if key in rule and type(rule[key]) is not bool:
                raise ConformanceError(
                    f"policy.resources.{resource_type}.{key}: "
                    "expected a boolean"
                )
        for key in (
            "minimum_tls_version",
            "scm_tls_version",
            "public_network_access",
            "public_access",
            "public_ingestion",
            "public_query",
        ):
            if key in rule:
                require_string(
                    rule[key], f"policy.resources.{resource_type}.{key}"
                )
    for index, module in enumerate(policy["approved_modules"]):
        if not isinstance(module, dict) or set(module) != {
            "name",
            "version",
            "sha256",
        }:
            raise ConformanceError(
                f"policy.approved_modules[{index}]: "
                "expected name, version and sha256"
            )
        for key in ("name", "version"):
            require_string(
                module[key], f"policy.approved_modules[{index}].{key}"
            )
        digest = module["sha256"]
        if not isinstance(digest, str) or SHA256.fullmatch(digest) is None:
            raise ConformanceError(
                f"policy.approved_modules[{index}].sha256: "
                "expected lowercase SHA-256"
            )
    return policy


def prefix_findings(
    product: str,
    product_rule: dict[str, Any],
    all_products: dict[str, Any],
    resource: dict[str, Any],
    path: str,
) -> list[Finding]:
    findings: list[Finding] = []
    expected = product_rule["prefix"].casefold()
    other_prefixes = {
        require_string(rule["prefix"], f"policy.products.{name}.prefix").casefold()
        for name, rule in all_products.items()
        if rule is not product_rule
    }
    explicit: list[tuple[str, str, bool]] = []
    for key in ("ownership_marker", "resource_prefix"):
        if key in resource:
            explicit.append(
                (
                    f"{path}.{key}",
                    str(resource[key]).casefold(),
                    False,
                )
            )
    tags = resource.get("tags")
    if isinstance(tags, dict):
        for key, value in tags.items():
            normalized_tag = str(key).casefold()
            if str(key) != str(key).strip():
                findings.append(
                    Finding(
                        "legacy_or_wrong_prefix",
                        f"{path}.tags.{key}",
                        "tag key cannot have surrounding whitespace",
                    )
                )
            tag_segments = [
                segment.strip()
                for segment in normalized_tag.split("/")
            ]
            if any(
                segment.startswith("ap-")
                or any(
                    segment.startswith(prefix)
                    for prefix in other_prefixes
                )
                for segment in tag_segments
            ):
                findings.append(
                    Finding(
                        "legacy_or_wrong_prefix",
                        f"{path}.tags.{key}",
                        f"tag key uses a forbidden product prefix: {key!r}",
                    )
                )
            if (
                "prefix" in str(key).casefold()
                or "marker" in str(key).casefold()
                or "ownership" in str(key).casefold()
                or normalized_tag == "product"
            ):
                explicit.append(
                    (
                        f"{path}.tags.{key}",
                        str(value).casefold(),
                        normalized_tag == "product",
                    )
                )
    name = resource.get("name")
    if isinstance(name, str):
        marker_segments = [
            segment.strip()
            for segment in name.casefold().split("/")
        ]
        if any(
            segment.startswith("ap-")
            or any(
                segment.startswith(prefix)
                for prefix in other_prefixes
            )
            for segment in marker_segments
        ):
            findings.append(
                Finding(
                    "legacy_or_wrong_prefix",
                    f"{path}.name",
                    f"resource name uses a forbidden product prefix: {name!r}",
                )
            )
    for field_path, value, exact_product_allowed in explicit:
        if value.startswith("ap-"):
            findings.append(
                Finding(
                    "legacy_prefix",
                    field_path,
                    "legacy ap- prefix is forbidden",
                )
            )
        elif (
            exact_product_allowed
            and value == product.casefold()
        ):
            continue
        elif not value.startswith(expected):
            findings.append(
                Finding(
                    "wrong_product_prefix",
                    field_path,
                    f"marker must use the {expected!r} product prefix",
                )
            )
    return findings


def has_forbidden_product_marker(
    value: Any,
    product_rule: dict[str, Any],
    all_products: dict[str, Any],
) -> bool:
    if not isinstance(value, str):
        return False
    other_products = {
        normalized_identifier(rule["prefix"])
        for rule in all_products.values()
        if rule is not product_rule
    }
    for form in decoded_text_forms(value):
        folded = form.casefold()
        tokens = re.findall(r"[a-z0-9]+", folded)
        normalized = normalized_identifier(form)
        if "ap" in tokens or any(
            product in tokens or product in normalized
            for product in other_products
        ):
            return True
    return False


def resource_rule(
    policy: dict[str, Any], resource_type: str
) -> dict[str, Any] | None:
    resources = require_dict(policy["resources"], "policy.resources")
    for allowed_type, value in resources.items():
        if allowed_type.casefold() == resource_type.casefold():
            return require_dict(value, f"policy.resources.{allowed_type}")
    return None


def check_event_delivery_identity(
    raw: dict[str, Any],
    inventory: dict[str, Any],
    rule: dict[str, Any],
    package: str,
    principals: dict[str, dict[str, Any]],
    path: str,
) -> tuple[list[Finding], set[str]]:
    findings: list[Finding] = []
    identity_ids: set[str] = set()
    properties = raw.get("properties")
    if not isinstance(properties, dict):
        return [
            Finding(
                "event_delivery",
                f"{path}.properties",
                "event subscription properties are required",
            )
        ], identity_ids
    resource_name = raw.get("name")
    if isinstance(resource_name, str):
        child_name = resource_name.rsplit("/", 1)[-1]
        if not valid_event_subscription_child(child_name):
            findings.append(
                Finding(
                    "event_delivery_identity",
                    f"{path}.name",
                    "event subscription leaf must be 3-64 ASCII "
                    "alphanumerics or hyphens and cannot end in a hyphen",
                )
            )
    direct_destination, _ = property_at_path(
        properties, ("destination",)
    )
    if direct_destination:
        findings.append(
            Finding(
                "event_delivery",
                f"{path}.properties.destination",
                "direct destination delivery is not authenticated by resource identity",
            )
        )
    present, delivery = property_at_path(
        properties, ("deliveryWithResourceIdentity",)
    )
    if not present or not isinstance(delivery, dict):
        findings.append(
            Finding(
                "event_delivery",
                f"{path}.properties.deliveryWithResourceIdentity",
                "managed-identity event delivery is required",
            )
        )
        return findings, identity_ids
    delivery_fields = case_insensitive_fields(
        delivery, {"identity", "destination"}
    )
    if delivery_fields is None:
        findings.append(
            Finding(
                "event_delivery",
                f"{path}.properties.deliveryWithResourceIdentity",
                "managed delivery fields must be exactly identity and destination",
            )
        )
        return findings, identity_ids
    identity = delivery_fields["identity"]
    destination = delivery_fields["destination"]
    if not isinstance(identity, dict):
        findings.append(
            Finding(
                "event_delivery_identity",
                f"{path}.properties.deliveryWithResourceIdentity.identity",
                "delivery identity must be an object",
            )
        )
    else:
        identity_fields = case_insensitive_fields(
            identity, {"type", "userAssignedIdentity"}
        )
        if identity_fields is None:
            findings.append(
                Finding(
                    "event_delivery_identity",
                    f"{path}.properties.deliveryWithResourceIdentity.identity",
                    "identity fields must be exactly type and "
                    "userAssignedIdentity",
                )
            )
            return findings, identity_ids
        identity_type = identity_fields["type"]
        if identity_type not in rule["delivery_identity_types"]:
            findings.append(
                Finding(
                    "event_delivery_identity",
                    f"{path}.properties.deliveryWithResourceIdentity.identity.type",
                    f"identity type {identity_type!r} is not allowed",
                )
            )
        user_assigned = identity_fields["userassignedidentity"]
        if (
            identity_type == "UserAssigned"
            and (
                not isinstance(user_assigned, str)
                or not user_assigned
            )
        ):
            findings.append(
                Finding(
                    "event_delivery_identity",
                    f"{path}.properties.deliveryWithResourceIdentity.identity."
                    "userAssignedIdentity",
                    "user-assigned identity reference is required",
                )
            )
        elif isinstance(user_assigned, str):
            identity_id = canonical_identity_id(user_assigned)
            principal = principals.get(identity_id)
            if principal is None:
                findings.append(
                    Finding(
                        "event_delivery_identity",
                        f"{path}.properties.deliveryWithResourceIdentity.identity."
                        "userAssignedIdentity",
                        "identity reference is not an approved principal",
                    )
                )
            elif principal["package"] != package:
                findings.append(
                    Finding(
                        "event_delivery_identity",
                        f"{path}.properties.deliveryWithResourceIdentity.identity."
                        "userAssignedIdentity",
                        "delivery identity crosses package boundaries",
                    )
                )
            elif principal["kind"] != "user_assigned_managed_identity":
                findings.append(
                    Finding(
                        "event_delivery_identity",
                        f"{path}.properties.deliveryWithResourceIdentity.identity."
                        "userAssignedIdentity",
                        "referenced principal must be user-assigned",
                    )
                )
            else:
                identity_ids.add(identity_id)
            if raw.get("identity_ref") is not None and (
                canonical_identity_id(str(raw["identity_ref"]))
                != identity_id
            ):
                findings.append(
                    Finding(
                        "event_delivery_identity",
                        f"{path}.identity_ref",
                        "resource and delivery identity references differ",
                    )
                )
            parent_name = raw.get("parent_ref")
            name_parent = ""
            if isinstance(raw.get("name"), str) and "/" in raw["name"]:
                name_parent, child_name = raw["name"].rsplit("/", 1)
                if (
                    not name_parent
                    or name_parent != name_parent.strip()
                    or not child_name
                    or child_name != child_name.strip()
                ):
                    findings.append(
                        Finding(
                            "event_delivery_identity",
                            f"{path}.name",
                            "event subscription name must contain trimmed "
                            "non-empty parent and child segments",
                        )
                    )
            if not isinstance(parent_name, str):
                if not name_parent:
                    findings.append(
                        Finding(
                            "event_delivery_identity",
                            f"{path}.name",
                            "event subscription name must include its parent "
                            "topic or provide parent_ref",
                        )
                    )
                    parent_name = ""
                else:
                    parent_name = name_parent
            elif name_parent and name_parent.casefold() != parent_name.casefold():
                findings.append(
                    Finding(
                        "event_delivery_identity",
                        f"{path}.parent_ref",
                        "parent_ref must match the parent in the event "
                        "subscription name",
                    )
                )
            suffix = "/eventsubscriptions"
            parent_type = (
                raw["type"][: -len(suffix)]
                if raw["type"].casefold().endswith(suffix)
                else raw["type"]
            )
            parent_rows = [
                candidate
                for candidate in inventory["resources"]
                if isinstance(candidate, dict)
                and str(candidate.get("type", "")).casefold()
                == parent_type.casefold()
                and isinstance(candidate.get("name"), str)
                and candidate["name"].casefold()
                == str(parent_name).casefold()
                and candidate.get("package") == package
            ]
            if len(parent_rows) != 1 or (
                not isinstance(
                    parent_rows[0].get("identity_ref"), str
                )
                or canonical_identity_id(
                    parent_rows[0]["identity_ref"]
                )
                != identity_id
            ):
                findings.append(
                    Finding(
                        "event_delivery_identity",
                        f"{path}.properties.deliveryWithResourceIdentity."
                        "identity.userAssignedIdentity",
                        "the parent topic must attach the same approved "
                        "delivery identity",
                    )
                )
    if not isinstance(destination, dict):
        findings.append(
            Finding(
                "event_delivery_destination",
                f"{path}.properties.deliveryWithResourceIdentity.destination",
                "authenticated delivery destination is required",
            )
        )
        return findings, identity_ids
    destination_fields = case_insensitive_fields(
        destination, {"endpointType", "properties"}
    )
    if destination_fields is None:
        findings.append(
            Finding(
                "event_delivery_destination",
                f"{path}.properties.deliveryWithResourceIdentity.destination",
                "destination fields must be exactly endpointType and properties",
            )
        )
        return findings, identity_ids
    endpoint_type = destination_fields["endpointtype"]
    if endpoint_type not in rule["delivery_endpoint_types"]:
        findings.append(
            Finding(
                "event_delivery_destination",
                f"{path}.properties.deliveryWithResourceIdentity.destination."
                "endpointType",
                f"endpoint type {endpoint_type!r} is not allowed",
            )
        )
    destination_properties = destination_fields["properties"]
    if not isinstance(destination_properties, dict):
        findings.append(
            Finding(
                "event_delivery_destination",
                f"{path}.properties.deliveryWithResourceIdentity.destination."
                "properties",
                "destination properties are required",
            )
        )
        return findings, identity_ids
    if endpoint_type == "WebHook":
        webhook_fields = case_insensitive_fields(
            destination_properties,
            {
                "endpointUrl",
                "minimumTlsVersionAllowed",
                "azureActiveDirectoryApplicationIdOrUri",
                "azureActiveDirectoryTenantId",
            },
        )
        if webhook_fields is None:
            findings.append(
                Finding(
                    "event_delivery_destination",
                    f"{path}.properties.deliveryWithResourceIdentity.destination."
                    "properties",
                    "webhook destination fields do not match the provider contract",
                )
            )
            return findings, identity_ids
        endpoint_url = webhook_fields["endpointurl"]
        if not (
            isinstance(endpoint_url, str)
            and endpoint_url.casefold().startswith("https://")
            and valid_connection_target(endpoint_url)
        ):
            findings.append(
                Finding(
                    "event_delivery_destination",
                    f"{path}.properties.deliveryWithResourceIdentity.destination."
                    "properties.endpointUrl",
                    "webhook endpoint must be credential-free HTTPS",
                )
            )
        tls = webhook_fields["minimumtlsversionallowed"]
        if tls != "1.2":
            findings.append(
                Finding(
                    "event_delivery_destination",
                    f"{path}.properties.deliveryWithResourceIdentity.destination."
                    "properties.minimumTlsVersionAllowed",
                    "webhook TLS minimum must be 1.2",
                )
            )
        for key in (
            "azureActiveDirectoryApplicationIdOrUri",
            "azureActiveDirectoryTenantId",
        ):
            binding = webhook_fields[key.casefold()]
            if (
                not isinstance(binding, str)
                or not binding.strip()
            ):
                findings.append(
                    Finding(
                        "event_delivery_destination",
                        f"{path}.properties.deliveryWithResourceIdentity.destination."
                        f"properties.{key}",
                        "Entra application and tenant binding is required",
                    )
                )
        app_binding = webhook_fields[
            "azureactivedirectoryapplicationidoruri"
        ]
        if (
            isinstance(app_binding, str)
            and app_binding
            and not valid_entra_identifier(app_binding)
        ):
            findings.append(
                Finding(
                    "event_delivery_destination",
                    f"{path}.properties.deliveryWithResourceIdentity.destination."
                    "properties.azureActiveDirectoryApplicationIdOrUri",
                    "Entra application binding must be a UUID or URI",
                )
            )
        tenant = webhook_fields["azureactivedirectorytenantid"]
        if (
            isinstance(tenant, str)
            and UUID_PATTERN.fullmatch(tenant) is None
        ):
            findings.append(
                Finding(
                    "event_delivery_destination",
                    f"{path}.properties.deliveryWithResourceIdentity.destination."
                    "properties.azureActiveDirectoryTenantId",
                    "tenant binding must be a UUID",
                )
            )
    else:
        expected_properties = {
            "resourceId"
        }
        if endpoint_type == "StorageQueue":
            expected_properties.add("queueName")
        elif endpoint_type == "StorageBlob":
            expected_properties.add("blobContainerName")
        provider_fields = case_insensitive_fields(
            destination_properties, expected_properties
        )
        if provider_fields is None:
            findings.append(
                Finding(
                    "event_delivery_destination",
                    f"{path}.properties.deliveryWithResourceIdentity.destination."
                    "properties",
                    f"{endpoint_type!r} destination fields do not match the "
                    "provider contract",
                )
            )
            return findings, identity_ids
        resource_id = provider_fields["resourceid"]
        if not (
            isinstance(resource_id, str)
            and destination_resource_matches_endpoint(
                resource_id, endpoint_type
            )
        ):
            findings.append(
                Finding(
                    "event_delivery_destination",
                    f"{path}.properties.deliveryWithResourceIdentity.destination."
                    "properties.resourceId",
                    "destination resourceId does not match the endpoint "
                    "provider contract",
                )
            )
        if (
            endpoint_type == "StorageQueue"
            and (
                not isinstance(
                    provider_fields.get("queuename"), str
                )
                or not valid_blob_container_name(
                    provider_fields.get("queuename")
                )
            )
        ):
            findings.append(
                Finding(
                    "event_delivery_destination",
                    f"{path}.properties.deliveryWithResourceIdentity.destination."
                    "properties.queueName",
                    "StorageQueue destination requires a queue name",
                )
            )
    direct_dead, _ = property_at_path(
        properties, ("deadLetterDestination",)
    )
    if direct_dead:
        findings.append(
            Finding(
                "event_delivery",
                f"{path}.properties.deadLetterDestination",
                "direct dead-letter delivery is not authenticated",
            )
        )
    dead_present, dead_delivery = property_at_path(
        properties, ("deadLetterWithResourceIdentity",)
    )
    if dead_present:
        if not isinstance(dead_delivery, dict):
            findings.append(
                Finding(
                    "event_delivery",
                    f"{path}.properties.deadLetterWithResourceIdentity",
                    "dead-letter delivery identity must be an object",
                )
            )
        else:
            dead_fields = case_insensitive_fields(
                dead_delivery, {"identity", "deadLetterDestination"}
            )
            if dead_fields is None:
                findings.append(
                    Finding(
                        "event_delivery",
                        f"{path}.properties.deadLetterWithResourceIdentity",
                        "dead-letter fields must be exactly identity and "
                        "deadLetterDestination",
                    )
                )
                return findings, identity_ids
            dead_rule = dict(rule)
            dead_rule["delivery_endpoint_types"] = ["StorageBlob"]
            managed_dead = {
                "identity": dead_fields["identity"],
                "destination": dead_fields["deadletterdestination"],
            }
            dead_raw = {
                **raw,
                "properties": {
                    "deliveryWithResourceIdentity": managed_dead
                },
            }
            dead_findings, dead_identities = check_event_delivery_identity(
                dead_raw,
                inventory,
                dead_rule,
                package,
                principals,
                f"{path}.deadLetter",
            )
            findings.extend(dead_findings)
            identity_ids.update(dead_identities)
            dead_destination = managed_dead.get("destination")
            if isinstance(dead_destination, dict):
                normalized_dead_destination = case_insensitive_fields(
                    dead_destination, {"endpointType", "properties"}
                )
                dead_endpoint_type = (
                    normalized_dead_destination.get("endpointtype")
                    if normalized_dead_destination is not None
                    else None
                )
                dead_properties = (
                    normalized_dead_destination.get("properties")
                    if normalized_dead_destination is not None
                    else None
                )
                if (
                    dead_endpoint_type == "StorageBlob"
                    and (
                        not isinstance(dead_properties, dict)
                        or case_insensitive_fields(
                            dead_properties,
                            {"resourceId", "blobContainerName"},
                        )
                        is None
                        or not valid_blob_container_name(
                            case_insensitive_fields(
                                dead_properties,
                                {"resourceId", "blobContainerName"},
                            )["blobcontainername"]
                        )
                    )
                ):
                    findings.append(
                        Finding(
                            "event_delivery_destination",
                            f"{path}.properties.deadLetterWithResourceIdentity."
                            "destination.properties.blobContainerName",
                            "dead-letter StorageBlob requires a container",
                        )
                    )
    return findings, identity_ids


def check_root(
    inventory: dict[str, Any], policy: dict[str, Any]
) -> list[Finding]:
    findings: list[Finding] = []
    if set(inventory) != ROOT_KEYS:
        findings.append(
            Finding(
                "inventory_keys",
                "$",
                "inventory keys must be exactly "
                f"{sorted(ROOT_KEYS)!r}; got {sorted(inventory)!r}",
            )
        )
    if (
        type(inventory.get("schema_version")) is not int
        or inventory.get("schema_version") != 1
    ):
        findings.append(
            Finding(
                "schema_version",
                "$.schema_version",
                "schema_version must be 1",
            )
        )
    if inventory.get("plan_version") != policy["plan_version"]:
        findings.append(
            Finding(
                "plan_version",
                "$.plan_version",
                f"plan_version must be {policy['plan_version']!r}",
            )
        )
    environment = inventory.get("environment_class")
    if environment != policy["environment_class"]:
        findings.append(
            Finding(
                "environment",
                "$.environment_class",
                "only the development environment is admitted by this policy",
            )
        )
    profile = inventory.get("network_profile")
    if profile != policy["network_profile"]:
        findings.append(
            Finding(
                "network_profile",
                "$.network_profile",
                f"network_profile must be {policy['network_profile']!r}",
            )
        )
    network = inventory.get("network")
    if not isinstance(network, dict):
        findings.append(
            Finding(
                "network_shape",
                "$.network",
                "network metrics object is required",
            )
        )
    else:
        expected = set(policy["zero_network_metrics"])
        if set(network) != expected:
            findings.append(
                Finding(
                    "network_metrics",
                    "$.network",
                    "network metrics must match the development-public zero set",
                )
            )
        for key in expected:
            value = network.get(key)
            if type(value) is not int or value != 0:
                findings.append(
                    Finding(
                        "nonzero_network_meter",
                        f"$.network.{key}",
                        f"{key} must be exactly 0",
                    )
                )
    return findings


def check_resources(
    inventory: dict[str, Any],
    policy: dict[str, Any],
    product_rule: dict[str, Any],
    packages: set[str],
    principals: dict[str, dict[str, Any]],
) -> list[Finding]:
    findings: list[Finding] = []
    resources = inventory.get("resources")
    if not isinstance(resources, list):
        return [
            Finding(
                "resources_shape",
                "$.resources",
                "resources must be an array",
            )
        ]
    forbidden_prefixes = {
        item.casefold() for item in policy["forbidden_resource_type_prefixes"]
    }
    forbidden_properties = {
        normalized_identifier(item)
        for item in policy["forbidden_capacity_properties"]
    }
    seen_identity_packages: dict[str, set[str]] = {}
    products = require_dict(policy["products"], "policy.products")
    accepted_resources: list[dict[str, Any]] = []
    for index, raw in enumerate(resources):
        path = f"$.resources[{index}]"
        if not isinstance(raw, dict):
            findings.append(
                Finding("resource_shape", path, "resource must be an object")
            )
            continue
        resource_type = raw.get("type")
        if not isinstance(resource_type, str) or not resource_type:
            findings.append(
                Finding(
                    "resource_type",
                    f"{path}.type",
                    "resource type is required",
                )
            )
            continue
        name = raw.get("name")
        if not isinstance(name, str) or not name.strip():
            findings.append(
                Finding(
                    "resource_name",
                    f"{path}.name",
                    "resource name must be a non-empty string",
                )
            )
        elif name != name.strip():
            findings.append(
                Finding(
                    "resource_name",
                    f"{path}.name",
                    "resource name cannot have surrounding whitespace",
                )
            )
        elif not valid_resource_name(name):
            findings.append(
                Finding(
                    "resource_name",
                    f"{path}.name",
                    "resource name has invalid or ambiguous segments",
                )
            )
        elif (
            (len(resource_type.split("/")) == 2 and "/" in name)
            or len(name.split("/")) > len(resource_type.split("/")) - 1
        ):
            findings.append(
                Finding(
                    "resource_name",
                    f"{path}.name",
                    "resource name contains too many provider child segments",
                )
            )
        folded_type = resource_type.casefold()
        if any(
            folded_type == prefix or folded_type.startswith(prefix + "/")
            for prefix in forbidden_prefixes
        ):
            findings.append(
                Finding(
                    "forbidden_resource_type",
                    f"{path}.type",
                    f"{resource_type} is forbidden in the public development profile",
                )
            )
        rule = resource_rule(policy, resource_type)
        if rule is None:
            findings.append(
                Finding(
                    "unknown_resource_type",
                    f"{path}.type",
                    f"{resource_type} is not allowlisted",
                )
            )
            continue
        allowed_keys = {
            "type",
            "name",
            "package",
            "kind",
            "sku",
            "lifecycle",
            "approved_existing_dependency",
            "identity_ref",
            "properties",
            "ownership_marker",
            "resource_prefix",
            "tags",
            "api_version",
            "location",
            "source_path",
            "parent_ref",
            "application_insights_ref",
        }
        if set(raw) - allowed_keys:
            findings.append(
                Finding(
                    "resource_keys",
                    path,
                    f"unapproved resource fields: {sorted(set(raw) - allowed_keys)!r}",
                )
            )
        if "tags" in raw and not isinstance(raw["tags"], dict):
            findings.append(
                Finding(
                    "resource_tags",
                    f"{path}.tags",
                    "tags must be an object when present",
                )
            )
        elif isinstance(raw.get("tags"), dict):
            for tag_key, tag_value in raw["tags"].items():
                tag_path = f"{path}.tags.{tag_key}"
                if not isinstance(tag_value, str):
                    findings.append(
                        Finding(
                            "resource_tags",
                            tag_path,
                            "tag values must be strings",
                        )
                    )
                    continue
                if contains_inline_credential(tag_key, policy):
                    findings.append(
                        Finding(
                            "stored_secret",
                            tag_path,
                            "tag key can contain an inline authentication secret",
                        )
                    )
                if (
                    has_forbidden_product_marker(
                        tag_key, product_rule, products
                    )
                    or has_forbidden_product_marker(
                        tag_value, product_rule, products
                    )
                ):
                    findings.append(
                        Finding(
                            "legacy_or_wrong_prefix",
                            tag_path,
                            "tag data uses a forbidden product or legacy "
                            "prefix",
                        )
                    )
                if contains_inline_credential(tag_value, policy):
                    findings.append(
                        Finding(
                            "stored_secret",
                            tag_path,
                            "tag value contains an inline credential or SAS value",
                        )
                    )
        for metadata_field in ("location", "api_version", "source_path"):
            if metadata_field not in raw:
                continue
            metadata_value = raw[metadata_field]
            metadata_path = f"{path}.{metadata_field}"
            if (
                not isinstance(metadata_value, str)
                or not metadata_value
                or metadata_value != metadata_value.strip()
            ):
                findings.append(
                    Finding(
                        "resource_metadata",
                        metadata_path,
                        f"{metadata_field} must be a non-empty trimmed string",
                    )
                )
            elif contains_inline_credential(metadata_value, policy):
                findings.append(
                    Finding(
                        "stored_secret",
                        metadata_path,
                        f"{metadata_field} contains an inline credential value",
                    )
                )
            if has_forbidden_product_marker(
                metadata_value, product_rule, products
            ):
                findings.append(
                    Finding(
                        "legacy_or_wrong_prefix",
                        metadata_path,
                        f"{metadata_field} uses a forbidden product or "
                        "legacy prefix",
                    )
                )
        for marker_field in ("ownership_marker", "resource_prefix"):
            if marker_field not in raw:
                continue
            marker_value = raw[marker_field]
            if (
                not isinstance(marker_value, str)
                or not marker_value
                or marker_value != marker_value.strip()
            ):
                findings.append(
                    Finding(
                        "resource_metadata",
                        f"{path}.{marker_field}",
                        f"{marker_field} must be a non-empty trimmed string",
                    )
                )
        for identifier_field in (
            "name",
            "ownership_marker",
            "resource_prefix",
            "parent_ref",
            "application_insights_ref",
            "identity_ref",
            "source_path",
        ):
            identifier_value = raw.get(identifier_field)
            if (
                isinstance(identifier_value, str)
                and contains_inline_credential(
                    identifier_value, policy
                )
            ):
                findings.append(
                    Finding(
                        "stored_secret",
                        f"{path}.{identifier_field}",
                        f"{identifier_field} contains an inline "
                        "credential value",
                    )
                )
            if has_forbidden_product_marker(
                identifier_value, product_rule, products
            ):
                findings.append(
                    Finding(
                        "legacy_or_wrong_prefix",
                        f"{path}.{identifier_field}",
                        f"{identifier_field} uses a forbidden product "
                        "or legacy prefix",
                    )
                )
        if (
            "application_insights_ref" in raw
            and resource_type.casefold() != "microsoft.web/sites"
        ):
            findings.append(
                Finding(
                    "telemetry_authentication",
                    f"{path}.application_insights_ref",
                    "application_insights_ref is only valid on Function apps",
                )
            )
        if (
            "application_insights_ref" in raw
            and (
                not isinstance(raw["application_insights_ref"], str)
                or not raw["application_insights_ref"].strip()
            )
        ):
            findings.append(
                Finding(
                    "telemetry_authentication",
                    f"{path}.application_insights_ref",
                    "application_insights_ref must be a non-empty string",
                )
            )
        if "parent_ref" in raw and (
            not isinstance(raw["parent_ref"], str)
            or not raw["parent_ref"]
            or raw["parent_ref"] != raw["parent_ref"].strip()
        ):
            findings.append(
                Finding(
                    "resource_parent",
                    f"{path}.parent_ref",
                    "parent_ref must be a non-empty string",
                )
            )
        required_parent_type = rule.get("required_parent_type")
        if required_parent_type is not None:
            name = raw.get("name")
            required_names = rule.get("required_names")
            if required_names is not None and (
                not isinstance(name, str)
                or name.casefold()
                not in {
                    str(item).casefold()
                    for item in required_names
                }
            ):
                findings.append(
                    Finding(
                        "resource_name",
                        f"{path}.name",
                        f"name must be one of {required_names!r}",
                    )
                )
            if (
                not isinstance(raw.get("parent_ref"), str)
                or not raw.get("parent_ref")
                or raw["parent_ref"] != raw["parent_ref"].strip()
            ):
                findings.append(
                    Finding(
                        "resource_parent",
                        f"{path}.parent_ref",
                        f"{required_parent_type} parent_ref is required",
                    )
                )
        elif "parent_ref" in raw:
            findings.append(
                Finding(
                    "resource_parent",
                    f"{path}.parent_ref",
                    "parent_ref is not valid for this resource type",
                )
            )
        package = raw.get("package")
        if not isinstance(package, str) or package not in packages:
            findings.append(
                Finding(
                    "package_boundary",
                    f"{path}.package",
                    f"package {package!r} is outside the selected product",
                )
            )
        if required_parent_type is not None:
            parent_ref = raw.get("parent_ref")
            matching_parents = [
                candidate
                for candidate in inventory["resources"]
                if isinstance(candidate, dict)
                and str(candidate.get("type", "")).casefold()
                == str(required_parent_type).casefold()
                and isinstance(candidate.get("name"), str)
                and isinstance(parent_ref, str)
                and candidate["name"].casefold() == parent_ref.casefold()
                and candidate.get("package") == package
            ]
            if len(matching_parents) != 1:
                findings.append(
                    Finding(
                        "resource_parent",
                        f"{path}.parent_ref",
                        f"{required_parent_type} parent_ref must resolve to one "
                        "same-package parent resource",
                    )
                )
            if (
                rule.get("required_names") is None
                and isinstance(name, str)
                and "/" in name
                and isinstance(parent_ref, str)
                and name.split("/", 1)[0].casefold()
                != parent_ref.casefold()
            ):
                findings.append(
                    Finding(
                        "resource_parent",
                        f"{path}.name",
                        "qualified child name must use its resolved "
                        "same-package parent",
                    )
                )
            storage_child_types = {
                "microsoft.storage/storageaccounts/"
                "blobservices/containers": "blob_container",
                "microsoft.storage/storageaccounts/"
                "queueservices/queues": "queue",
                "microsoft.storage/storageaccounts/"
                "tableservices/tables": "table",
            }
            storage_child_kind = storage_child_types.get(
                resource_type.casefold()
            )
            if (
                storage_child_kind is not None
                and isinstance(name, str)
            ):
                name_parts = name.split("/")
                if len(name_parts) > 1 and (
                    len(name_parts) != 3
                    or name_parts[1].casefold() != "default"
                ):
                    findings.append(
                        Finding(
                            "resource_name",
                            f"{path}.name",
                            "qualified Storage child names must use "
                            "<account>/default/<child>",
                        )
                    )
                child_name = name_parts[-1]
                child_name_valid = (
                    valid_storage_table_name(child_name)
                    if storage_child_kind == "table"
                    else valid_blob_container_name(child_name)
                )
                if not child_name_valid:
                    findings.append(
                        Finding(
                            "resource_name",
                            f"{path}.name",
                            f"{storage_child_kind} name is not a valid "
                            "provider name",
                        )
                    )
        kind = raw.get("kind")
        allowed_kinds = {
            canonical_scalar(item) for item in rule["kinds"]
        }
        kind_present = "kind" in raw
        if (
            kind_present
            and (
                not isinstance(kind, str)
                or canonical_scalar(kind) not in allowed_kinds
            )
        ):
            findings.append(
                Finding(
                    "resource_kind",
                    f"{path}.kind",
                    f"kind {kind!r} is not allowlisted for {resource_type}",
                )
            )
        if allowed_kinds and not kind_present:
            findings.append(
                Finding(
                    "resource_kind",
                    f"{path}.kind",
                    f"kind is required for {resource_type}",
                )
            )
        lifecycle = raw.get("lifecycle", "new")
        if not isinstance(lifecycle, str) or lifecycle not in {
            "new",
            "existing",
        }:
            findings.append(
                Finding(
                    "resource_lifecycle",
                    f"{path}.lifecycle",
                    "lifecycle must be new or existing",
                )
            )
        if (
            "approved_existing_dependency" in raw
            and type(raw["approved_existing_dependency"]) is not bool
        ):
            findings.append(
                Finding(
                    "existing_dependency",
                    f"{path}.approved_existing_dependency",
                    "approved_existing_dependency must be a boolean",
                )
            )
        if lifecycle == "existing":
            if raw.get("approved_existing_dependency") is not True:
                findings.append(
                    Finding(
                        "existing_dependency",
                        f"{path}.approved_existing_dependency",
                        "an existing dependency requires explicit approval",
                    )
                )
        elif raw.get("approved_existing_dependency") is True:
            findings.append(
                Finding(
                    "existing_dependency",
                    f"{path}.approved_existing_dependency",
                    "a new resource cannot be marked as an existing dependency",
                )
            )
        properties = raw.get("properties", {})
        if not isinstance(properties, dict):
            findings.append(
                Finding(
                    "resource_properties",
                    f"{path}.properties",
                    "properties must be an object",
                )
            )
            properties = {}
        if resource_type.casefold() == "microsoft.insights/components":
            instrumentation_present, instrumentation_reference = (
                property_at_path(
                    properties, ("instrumentation_key_ref",)
                )
            )
            if instrumentation_present and (
                not isinstance(instrumentation_reference, str)
                or not instrumentation_reference
                or instrumentation_reference
                != instrumentation_reference.strip()
            ):
                findings.append(
                    Finding(
                        "telemetry_authentication",
                        f"{path}.properties.instrumentation_key_ref",
                        "Application Insights instrumentation reference "
                        "must be a non-empty trimmed string",
                    )
                )
            for endpoint_name in (
                "ingestion_endpoint",
                "live_endpoint",
            ):
                endpoint_present, endpoint = property_at_path(
                    properties, (endpoint_name,)
                )
                if endpoint_present and (
                    not isinstance(endpoint, str)
                    or not endpoint.casefold().startswith("https://")
                    or not valid_connection_target(endpoint)
                ):
                    findings.append(
                        Finding(
                            "telemetry_authentication",
                            f"{path}.properties.{endpoint_name}",
                            "Application Insights endpoints must be "
                            "credential-free HTTPS targets",
                        )
                    )
        for collision in case_insensitive_duplicates(
            properties, f"{path}.properties"
        ):
            findings.append(
                Finding(
                    "case_duplicate_property",
                    path,
                    collision,
                )
            )
        allowed_skus = {
            canonical_scalar(item) for item in rule["skus"]
        }
        sku_occurrences = property_occurrences(
            raw, {"sku"}
        )
        if not allowed_skus and sku_occurrences:
            findings.append(
                Finding(
                    "resource_sku",
                    path,
                    f"SKU must be omitted for {resource_type}",
                )
            )
        if allowed_skus:
            expected_sku_path = tuple(rule["sku_path"])
            unexpected_sku_paths = [
                candidate_path
                for candidate_path, _ in sku_occurrences
                if tuple(part.casefold() for part in candidate_path)
                != tuple(part.casefold() for part in expected_sku_path)
            ]
            if unexpected_sku_paths:
                findings.append(
                    Finding(
                        "resource_sku",
                        ".".join((path, *(unexpected_sku_paths[0]))),
                        f"SKU must be at {'.'.join(expected_sku_path)!r}",
                    )
                )
            present, sku_value = property_at_path(raw, expected_sku_path)
            if not present:
                findings.append(
                    Finding(
                        "resource_sku",
                        f"{path}.{'.'.join(expected_sku_path)}",
                        f"an allowlisted SKU is required for {resource_type}",
                    )
                )
            else:
                sku_fields = case_insensitive_fields(
                    sku_value,
                    {
                        str(field)
                        for field in rule["sku_fields"]
                    },
                )
                if sku_fields is None:
                    findings.append(
                        Finding(
                            "resource_sku",
                            f"{path}.{'.'.join(expected_sku_path)}",
                            "SKU object has an unexpected or missing field",
                        )
                    )
                else:
                    sku_name = sku_fields.get("name")
                    if (
                        not isinstance(sku_name, str)
                        or canonical_scalar(sku_name)
                        not in allowed_skus
                    ):
                        findings.append(
                            Finding(
                                "resource_sku",
                                f"{path}.{'.'.join(expected_sku_path)}.name",
                                f"SKU {sku_name!r} is not allowlisted for "
                                f"{resource_type}",
                            )
                        )
                    for field, expected_value in rule.get(
                        "sku_values", {}
                    ).items():
                        actual = sku_fields.get(field.casefold())
                        if (
                            not isinstance(actual, str)
                            or actual.casefold()
                            != expected_value.casefold()
                        ):
                            findings.append(
                                Finding(
                                    "resource_sku",
                                    f"{path}.{'.'.join(expected_sku_path)}."
                                    f"{field}",
                                    f"must equal {expected_value!r}",
                                )
                            )
        for property_path, expected_value in rule.get(
            "required_properties", {}
        ).items():
            present, actual_value = property_at_path(
                properties, tuple(property_path.split("."))
            )
            if (
                not present
                or type(actual_value) is not type(expected_value)
                or actual_value != expected_value
            ):
                findings.append(
                    Finding(
                        "resource_property",
                        f"{path}.properties.{property_path}",
                        f"must equal {expected_value!r}",
                    )
                )
        telemetry_locator_name_paths: set[str] = set()
        telemetry_locator_value_paths: set[str] = set()
        app_settings_present, app_setting_rows = property_at_path(
            properties, ("siteConfig", "appSettings")
        )
        if (
            resource_type.casefold() == "microsoft.web/sites"
            and app_settings_present
            and isinstance(app_setting_rows, list)
        ):
            for setting_index, setting_row in enumerate(app_setting_rows):
                setting_fields = case_insensitive_fields(
                    setting_row, {"name", "value"}
                )
                if (
                    setting_fields is not None
                    and isinstance(setting_fields.get("name"), str)
                    and setting_fields["name"].casefold()
                    in {
                        "applicationinsights_connection_string",
                        "appinsights_instrumentationkey",
                    }
                ):
                    setting_base = (
                        f"{path}.properties.siteConfig.appSettings"
                        f"[{setting_index}]"
                    )
                    telemetry_locator_name_paths.add(
                        f"{setting_base}.name".casefold()
                    )
                    telemetry_locator_value_paths.add(
                        f"{setting_base}.value".casefold()
                    )
        for child_path, key, value, is_list_item in walk(
            properties, f"{path}.properties"
        ):
            normalized = normalized_identifier(key)
            if (
                not is_list_item
                and re.fullmatch(r"[A-Za-z0-9_]+", key) is None
            ):
                findings.append(
                    Finding(
                        "resource_property_key",
                        child_path,
                        "provider property keys must contain only letters, "
                        "digits and underscores",
                    )
                )
            allow_shared_key_control = (
                not is_list_item
                and resource_type.casefold()
                == "microsoft.storage/storageaccounts"
                and key.casefold() == "allowsharedkeyaccess"
                and child_path.casefold()
                == f"{path}.properties.allowsharedkeyaccess".casefold()
            )
            instrumentation_key_reference = (
                not is_list_item
                and resource_type.casefold()
                == "microsoft.insights/components"
                and key.casefold() == "instrumentation_key_ref"
                and child_path.casefold()
                == f"{path}.properties.instrumentation_key_ref".casefold()
            )
            if (
                normalized in forbidden_properties
                and is_active(value)
            ):
                findings.append(
                    Finding(
                        "forbidden_capacity_or_network",
                        child_path,
                        f"{key} has a forbidden active value",
                    )
                )
            if (
                not is_list_item
                and contains_inline_credential(key, policy)
                and not (
                    allow_shared_key_control
                    or instrumentation_key_reference
                )
            ):
                findings.append(
                    Finding(
                        "stored_secret",
                        child_path,
                        f"{key} can contain an inline authentication secret",
                    )
                )
            known_telemetry_locator_field = (
                child_path.casefold()
                in telemetry_locator_name_paths
                | telemetry_locator_value_paths
            )
            if (
                contains_inline_credential(value, policy)
                and not known_telemetry_locator_field
            ):
                findings.append(
                    Finding(
                        "stored_secret",
                        child_path,
                        "property contains an inline credential or SAS value",
                    )
                )
            if (
                (
                    not is_list_item
                    and has_forbidden_product_marker(
                        key, product_rule, products
                    )
                )
                or has_forbidden_product_marker(
                    value, product_rule, products
                )
            ):
                findings.append(
                    Finding(
                        "legacy_or_wrong_prefix",
                        child_path,
                        "provider property data uses a forbidden product "
                        "or legacy prefix",
                    )
                )
        required = {
            "minimumTlsVersion": "minimum_tls_version",
            "scmMinTlsVersion": "scm_tls_version",
            "supportsHttpsTrafficOnly": "requires_https",
            "allowSharedKeyAccess": "shared_key_access",
            "allowBlobPublicAccess": "allow_blob_public_access",
            "disableLocalAuth": "disable_local_auth",
            "publicNetworkAccess": "public_network_access",
            "publicAccess": "public_access",
            "publicNetworkAccessForIngestion": "public_ingestion",
            "publicNetworkAccessForQuery": "public_query",
            "allow": "publishing_credentials_allowed",
        }
        for property_name, rule_name in required.items():
            expected = rule.get(rule_name)
            if expected is None:
                continue
            expected_path = effective_property_path(rule, rule_name)
            if not expected_path:
                findings.append(
                    Finding(
                        "endpoint_policy",
                        f"{path}.properties.{property_name}",
                        "effective property path is missing from policy",
                    )
                )
                continue
            present, actual = property_at_path(
                properties, expected_path
            )
            aliases = {property_name, expected_path[-1]}
            if rule_name == "minimum_tls_version":
                aliases.add("minTlsVersion")
            unexpected_locations = [
                actual_path
                for actual_path, _ in property_occurrences(
                    properties, aliases
                )
                if tuple(part.casefold() for part in actual_path)
                != tuple(part.casefold() for part in expected_path)
            ]
            if unexpected_locations:
                findings.append(
                    Finding(
                        "endpoint_policy_location",
                        ".".join((path, "properties", *(
                            unexpected_locations[0]
                        ))),
                        f"{property_name} appears outside its effective path "
                        f"{'.'.join(expected_path)!r}",
                    )
                )
            if not present:
                findings.append(
                    Finding(
                        "endpoint_policy",
                        f"{path}.properties.{'.'.join(expected_path)}",
                        f"must equal {expected!r}",
                    )
                )
                continue
            if rule_name in {
                "minimum_tls_version",
                "scm_tls_version",
            }:
                accepted = {
                    str(value).casefold()
                    for value in rule.get("tls_versions", [])
                }
                if (
                    not isinstance(actual, str)
                    or actual.casefold() not in accepted
                ):
                    findings.append(
                        Finding(
                            "endpoint_policy",
                            f"{path}.properties.{'.'.join(expected_path)}",
                            "must use an allowed provider-specific TLS token "
                            f"{sorted(accepted)!r}",
                        )
                    )
            elif type(expected) is bool:
                if type(actual) is not bool or actual is not expected:
                    findings.append(
                        Finding(
                            "endpoint_policy",
                            f"{path}.properties.{'.'.join(expected_path)}",
                            f"must be boolean {expected!r}",
                        )
                    )
            elif (
                not isinstance(actual, str)
                or actual.casefold() != str(expected).casefold()
            ):
                findings.append(
                    Finding(
                        "endpoint_policy",
                        f"{path}.properties.{'.'.join(expected_path)}",
                        f"must equal {expected!r}",
                    )
                )
        all_app_settings = property_occurrences(
            properties, {"appSettings"}
        )
        effective_app_path = ("siteConfig", "appSettings")
        exact_app_settings = [
            value
            for actual_path, value in all_app_settings
            if tuple(
                part.casefold() for part in actual_path
            )
            == tuple(
                part.casefold() for part in effective_app_path
            )
        ]
        unexpected_app_settings = [
            actual_path
            for actual_path, _ in all_app_settings
            if tuple(
                part.casefold() for part in actual_path
            )
            != tuple(
                part.casefold() for part in effective_app_path
            )
        ]
        if (
            resource_type.casefold() != "microsoft.web/sites"
            and all_app_settings
        ):
            findings.append(
                Finding(
                    "app_settings",
                    path,
                    "appSettings is valid only on Function apps",
                )
            )
        if (
            resource_type.casefold() == "microsoft.web/sites"
            and unexpected_app_settings
        ):
            findings.append(
                Finding(
                    "app_settings",
                    ".".join(
                        (
                            path,
                            "properties",
                            *unexpected_app_settings[0],
                        )
                    ),
                    "appSettings is allowed only at the effective "
                    "siteConfig.appSettings path",
                )
            )
        if (
            resource_type.casefold() == "microsoft.web/sites"
            and not exact_app_settings
        ):
            findings.append(
                Finding(
                    "host_storage",
                    f"{path}.properties.siteConfig.appSettings",
                    "Function apps require managed-identity host storage "
                    "settings",
                )
            )
        (
            resolved_telemetry_properties,
            resolved_telemetry_connection,
        ) = resolve_application_insights(inventory, raw, package)
        if (
            "application_insights_ref" in raw
            and (
                resolved_telemetry_properties is None
                or not resolved_telemetry_connection
            )
        ):
            findings.append(
                Finding(
                    "telemetry_authentication",
                    f"{path}.application_insights_ref",
                    "Application Insights reference must resolve to a "
                    "same-package Entra-only component and matching "
                    "managed-identity connection",
                )
            )
        for app_index, settings in enumerate(
            exact_app_settings
        ):
            app_path = f"{path}.properties.appSettings[{app_index}]"
            if not isinstance(settings, list):
                findings.append(
                    Finding(
                        "app_settings",
                        app_path,
                        "appSettings must be a name/value array",
                    )
                )
                continue
            parsed_settings: list[
                tuple[str, dict[str, Any]]
            ] = []
            for setting_index, setting in enumerate(settings):
                setting_path = f"{app_path}[{setting_index}]"
                setting_fields = case_insensitive_fields(
                    setting, {"name", "value"}
                )
                if (
                    setting_fields is None
                    or not isinstance(setting_fields["name"], str)
                    or not isinstance(setting_fields["value"], str)
                    or not setting_fields["name"]
                    or setting_fields["name"] != setting_fields["name"].strip()
                    or "%" in setting_fields["name"]
                ):
                    findings.append(
                        Finding(
                            "app_settings",
                            setting_path,
                            "app setting must contain string name and value",
                        )
                    )
                    continue
                parsed_settings.append(
                    (setting_path, setting_fields)
                )
            normalized_names = [
                normalized_app_setting_name(setting_fields["name"])
                for _, setting_fields in parsed_settings
            ]
            if len(normalized_names) != len(set(normalized_names)):
                findings.append(
                    Finding(
                        "app_settings",
                        app_path,
                        "app setting names must be unique",
                    )
                )
            normalized_settings = {
                normalized_app_setting_name(
                    setting_fields["name"]
                ): setting_fields["value"]
                for _, setting_fields in parsed_settings
            }
            allowed_host_storage_names = {
                "azurewebjobsstorage__accountname",
                "azurewebjobsstorage__credential",
                "azurewebjobsstorage__clientid",
                "azurewebjobsstorage__blobserviceuri",
                "azurewebjobsstorage__managedidentityresourceid",
            }
            if (
                resource_type.casefold() == "microsoft.web/sites"
                and any(
                    (
                        name.startswith("azurewebjobsstorage__")
                        or normalized_identifier(name).startswith(
                            "azurewebjobsstorage"
                        )
                    )
                    and name not in allowed_host_storage_names
                    for name in normalized_settings
                )
            ):
                findings.append(
                    Finding(
                        "host_storage",
                        f"{path}.properties.siteConfig.appSettings",
                        "Function host storage selectors must use only "
                        "approved account, credential, identity and Blob "
                        "endpoint fields",
                    )
                )
            resource_principal = (
                principals.get(
                    canonical_identity_id(raw["identity_ref"])
                )
                if isinstance(raw.get("identity_ref"), str)
                else None
            )
            if resource_type.casefold() == "microsoft.web/sites":
                account_name = normalized_settings.get(
                    "azurewebjobsstorage__accountname"
                )
                if account_name is not None and (
                    not isinstance(account_name, str)
                    or not account_name
                    or account_name != account_name.strip()
                ):
                    findings.append(
                        Finding(
                            "host_storage",
                            f"{path}.properties.siteConfig.appSettings."
                            "AzureWebJobsStorage__accountName",
                            "host storage accountName must be a non-empty "
                            "trimmed string",
                        )
                    )
                credential = normalized_settings.get(
                    "azurewebjobsstorage__credential"
                )
                client_id_setting = normalized_settings.get(
                    "azurewebjobsstorage__clientid"
                )
                blob_service_uri = normalized_settings.get(
                    "azurewebjobsstorage__blobserviceuri"
                )
                managed_identity_resource = normalized_settings.get(
                    "azurewebjobsstorage__managedidentityresourceid"
                )
                effective_account = (
                    account_name
                    if isinstance(account_name, str)
                    and account_name
                    else None
                )
                if isinstance(blob_service_uri, str):
                    blob_uri_valid = valid_connection_target(
                        blob_service_uri
                    )
                    parsed_blob = (
                        urlsplit(blob_service_uri)
                        if blob_uri_valid
                        else None
                    )
                    blob_host = (
                        parsed_blob.hostname.casefold()
                        if parsed_blob is not None
                        and parsed_blob.hostname is not None
                        else ""
                    )
                    if not blob_uri_valid or (
                        parsed_blob is not None
                        and parsed_blob.path.strip("/")
                    ):
                        findings.append(
                            Finding(
                                "host_storage",
                                f"{path}.properties.siteConfig.appSettings."
                                "AzureWebJobsStorage__blobServiceUri",
                                "blob service URI must be a credential-free "
                                "HTTPS service root",
                            )
                        )
                    uri_account = blob_host.split(".", 1)[0]
                    allowed_uri_hosts = {
                        f"{uri_account}.{suffix.casefold()}"
                        for suffix in rule[
                            "deployment_blob_endpoint_suffixes"
                        ]
                        if uri_account
                    }
                    if (
                        uri_account
                        and blob_host not in allowed_uri_hosts
                    ):
                        findings.append(
                            Finding(
                                "host_storage",
                                f"{path}.properties.siteConfig.appSettings."
                                "AzureWebJobsStorage__blobServiceUri",
                                "blob service URI must use an allowed "
                                "Azure Blob endpoint suffix",
                            )
                        )
                    if effective_account is not None:
                        if (
                            uri_account
                            != effective_account.casefold()
                        ):
                            findings.append(
                                Finding(
                                    "host_storage",
                                    f"{path}.properties.siteConfig.appSettings."
                                    "AzureWebJobsStorage__blobServiceUri",
                                    "blob URI and account name selectors differ",
                                )
                            )
                    else:
                        effective_account = uri_account
                elif blob_service_uri is not None:
                    findings.append(
                        Finding(
                            "host_storage",
                            f"{path}.properties.siteConfig.appSettings."
                            "AzureWebJobsStorage__blobServiceUri",
                            "blob service URI must be a string",
                        )
                    )
                storage_matches = [
                    resource
                    for resource in inventory["resources"]
                    if isinstance(resource, dict)
                    and str(resource.get("type", "")).casefold()
                    == "microsoft.storage/storageaccounts"
                    and resource.get("package") == package
                    and isinstance(resource.get("name"), str)
                    and resource["name"].casefold()
                    == str(effective_account).casefold()
                ]
                if (
                    not isinstance(effective_account, str)
                    or len(storage_matches) != 1
                ):
                    findings.append(
                        Finding(
                            "host_storage",
                            f"{path}.properties.siteConfig.appSettings."
                            "AzureWebJobsStorage__accountName",
                            "host storage account must resolve to one "
                            "same-package storage account",
                        )
                    )
                if (
                    not isinstance(credential, str)
                    or credential.casefold() != "managedidentity"
                ):
                    findings.append(
                        Finding(
                            "host_storage",
                            f"{path}.properties.siteConfig.appSettings."
                            "AzureWebJobsStorage__credential",
                            "host storage credential must be managedidentity",
                        )
                    )
                if resource_principal is not None:
                    if (
                        resource_principal["kind"]
                        == "user_assigned_managed_identity"
                    ):
                        identity_selectors = [
                            selector
                            for selector in (
                                client_id_setting,
                                managed_identity_resource,
                            )
                            if selector is not None
                        ]
                        if len(identity_selectors) != 1:
                            findings.append(
                                Finding(
                                    "host_storage",
                                    f"{path}.properties.siteConfig.appSettings",
                                    "exactly one clientId or "
                                    "managedIdentityResourceId is required",
                                )
                            )
                        elif client_id_setting is not None and (
                            client_id_setting.casefold()
                            != str(
                                resource_principal.get("client_id", "")
                            ).casefold()
                        ):
                            findings.append(
                                Finding(
                                    "host_storage",
                                    f"{path}.properties.siteConfig.appSettings."
                                    "AzureWebJobsStorage__clientId",
                                    "client ID must match the approved "
                                    "user-assigned principal",
                                )
                            )
                        elif managed_identity_resource is not None and (
                            canonical_identity_id(
                                str(managed_identity_resource)
                            )
                            != canonical_identity_id(
                                str(raw.get("identity_ref", ""))
                            )
                        ):
                            findings.append(
                                Finding(
                                    "host_storage",
                                    f"{path}.properties.siteConfig.appSettings."
                                    "AzureWebJobsStorage__managedIdentityResourceId",
                                    "managed identity resource must match the "
                                    "approved principal",
                                )
                            )
                    elif (
                        client_id_setting is not None
                        or managed_identity_resource is not None
                    ):
                        findings.append(
                            Finding(
                                "host_storage",
                                f"{path}.properties.siteConfig.appSettings",
                                "system-assigned identity must omit "
                                "clientId and managedIdentityResourceId",
                            )
                        )
                deployment_present, deployment_auth = property_at_path(
                    properties,
                    (
                        "functionAppConfig",
                        "deployment",
                        "storage",
                        "authentication",
                    ),
                )
                storage_present, deployment_storage = property_at_path(
                    properties,
                    (
                        "functionAppConfig",
                        "deployment",
                        "storage",
                    ),
                )
                deployment_storage_fields = (
                    case_insensitive_fields(
                        deployment_storage,
                        {"type", "value", "authentication"},
                    )
                    if storage_present
                    and isinstance(deployment_storage, dict)
                    else None
                )
                if not (
                    deployment_storage_fields is not None
                    and deployment_storage_fields["type"]
                    == "blobContainer"
                    and valid_connection_target(
                        deployment_storage_fields["value"]
                    )
                ):
                    findings.append(
                        Finding(
                            "deployment_storage",
                            f"{path}.properties.functionAppConfig.deployment."
                            "storage",
                            "deployment storage must use a "
                            "credential-free HTTPS blob-container URL",
                        )
                    )
                elif isinstance(effective_account, str):
                    parsed_storage = urlsplit(
                        deployment_storage_fields["value"]
                    )
                    hostname = (
                        parsed_storage.hostname.casefold()
                        if parsed_storage.hostname is not None
                        else ""
                    )
                    allowed_hosts = {
                        f"{effective_account.casefold()}.{suffix.casefold()}"
                        for suffix in rule[
                            "deployment_blob_endpoint_suffixes"
                        ]
                    }
                    if (
                        hostname not in allowed_hosts
                        or len(
                            [
                                segment
                                for segment in parsed_storage.path.split(
                                    "/"
                                )
                                if segment
                            ]
                        )
                        != 1
                        or not valid_blob_container_name(
                            parsed_storage.path.strip("/")
                        )
                    ):
                        findings.append(
                            Finding(
                                "deployment_storage",
                                f"{path}.properties.functionAppConfig.deployment."
                                "storage.value",
                                "deployment storage URL must use the selected "
                                "host storage account",
                            )
                        )
                if not (
                    deployment_present
                    and isinstance(deployment_auth, dict)
                    and resource_principal is not None
                ):
                    findings.append(
                        Finding(
                            "deployment_storage",
                            f"{path}.properties.functionAppConfig.deployment."
                            "storage.authentication",
                            "deployment storage authentication is required",
                        )
                    )
                elif (
                    resource_principal["kind"]
                    == "user_assigned_managed_identity"
                ):
                    auth_fields = case_insensitive_fields(
                        deployment_auth,
                        {"type", "userAssignedIdentityResourceId"},
                    )
                    auth_identity = (
                        auth_fields.get(
                            "userassignedidentityresourceid"
                        )
                        if auth_fields is not None
                        else None
                    )
                    if (
                        auth_fields is None
                        or auth_fields["type"] != "UserAssignedIdentity"
                        or not isinstance(auth_identity, str)
                        or canonical_identity_id(
                            auth_identity
                        )
                        != canonical_identity_id(
                            str(raw.get("identity_ref", ""))
                        )
                    ):
                        findings.append(
                            Finding(
                                "deployment_storage",
                                f"{path}.properties.functionAppConfig.deployment."
                                "storage.authentication",
                                "deployment storage must use the approved "
                                "user-assigned identity",
                            )
                        )
                else:
                    auth_fields = case_insensitive_fields(
                        deployment_auth, {"type"}
                    )
                    if (
                        auth_fields is None
                        or auth_fields["type"] != "SystemAssignedIdentity"
                    ):
                        findings.append(
                            Finding(
                                "deployment_storage",
                                f"{path}.properties.functionAppConfig.deployment."
                                "storage.authentication",
                                "deployment storage must use "
                                "system-assigned identity only",
                            )
                        )
            telemetry_auth = normalized_settings.get(
                "applicationinsights_authentication_string", ""
            )
            auth_fields = parse_semicolon_settings(telemetry_auth)
            telemetry_auth_valid = False
            if (
                isinstance(auth_fields, dict)
                and auth_fields.get("authorization", "").casefold()
                == "aad"
                and resource_principal is not None
            ):
                auth_keys = set(auth_fields)
                if (
                    resource_principal["kind"]
                    == "system_assigned_managed_identity"
                ):
                    telemetry_auth_valid = (
                        auth_keys <= {"authorization"}
                    )
                elif (
                    resource_principal["kind"]
                    == "user_assigned_managed_identity"
                ):
                    telemetry_auth_valid = (
                        auth_keys <= {"authorization", "clientid"}
                        and auth_fields.get(
                            "clientid", ""
                        ).casefold()
                        == str(
                            resource_principal.get("client_id", "")
                        ).casefold()
                    )
            telemetry_component_properties = (
                resolved_telemetry_properties
            )
            telemetry_connection_valid = (
                resolved_telemetry_connection
            )
            telemetry_locator_seen = False
            telemetry_locator_valid = True
            for setting_path, setting_fields in parsed_settings:
                exact_name = normalized_app_setting_name(
                    setting_fields["name"]
                )
                compact_name = normalized_identifier(
                    setting_fields["name"]
                )
                aad_connection_locator = (
                    exact_name
                    in {
                        "applicationinsights_connection_string",
                        "appinsights_instrumentationkey",
                    }
                    and telemetry_auth_valid
                    and telemetry_connection_valid
                )
                if exact_name in {
                    "applicationinsights_connection_string",
                    "appinsights_instrumentationkey",
                }:
                    telemetry_locator_seen = True
                if aad_connection_locator and (
                    telemetry_component_properties is None
                ):
                    aad_connection_locator = False
                if aad_connection_locator:
                    locator_name = normalized_app_setting_name(
                        setting_fields["name"]
                    )
                    locator_value = setting_fields["value"]
                    _, component_key = property_at_path(
                        telemetry_component_properties,
                        ("instrumentation_key_ref",),
                    )
                    if (
                        not isinstance(component_key, str)
                        or not component_key
                    ):
                        aad_connection_locator = False
                    elif locator_name == "appinsights_instrumentationkey":
                        aad_connection_locator = (
                            locator_value == component_key
                        )
                    else:
                        locator_fields = parse_semicolon_settings(
                            locator_value
                        )
                        locator_keys = (
                            set(locator_fields)
                            if isinstance(locator_fields, dict)
                            else set()
                        )
                        aad_connection_locator = (
                            isinstance(locator_fields, dict)
                            and locator_keys
                            <= {
                                "instrumentationkey",
                                "ingestionendpoint",
                                "liveendpoint",
                            }
                            and locator_fields.get("instrumentationkey")
                            == component_key
                        )
                        for locator_field, component_field in (
                            ("ingestionendpoint", "ingestion_endpoint"),
                            ("liveendpoint", "live_endpoint"),
                        ):
                            if (
                                isinstance(locator_fields, dict)
                                and locator_field in locator_fields
                            ):
                                endpoint = locator_fields[locator_field]
                                _, expected_endpoint = property_at_path(
                                    telemetry_component_properties,
                                    (component_field,),
                                )
                                aad_connection_locator = (
                                    aad_connection_locator
                                    and valid_connection_target(endpoint)
                                    and endpoint.casefold().startswith(
                                        "https://"
                                    )
                                    and endpoint == expected_endpoint
                                )
                        for component_field in (
                            "ingestion_endpoint",
                            "live_endpoint",
                        ):
                            _, component_endpoint = property_at_path(
                                telemetry_component_properties,
                                (component_field,),
                            )
                            if (
                                component_endpoint is not None
                                and not valid_connection_target(
                                    component_endpoint
                                )
                                or (
                                    isinstance(component_endpoint, str)
                                    and not component_endpoint.casefold()
                                    .startswith("https://")
                                )
                            ):
                                aad_connection_locator = False
                if exact_name in {
                    "applicationinsights_connection_string",
                    "appinsights_instrumentationkey",
                }:
                    telemetry_locator_valid = (
                        telemetry_locator_valid
                        and aad_connection_locator
                    )
                if not aad_connection_locator and (
                    contains_inline_credential(
                        setting_fields["name"], policy
                    )
                    or compact_name
                    in {
                        normalized_identifier(name)
                        for name in policy[
                            "forbidden_exact_app_setting_names"
                        ]
                    }
                ):
                    findings.append(
                        Finding(
                            "stored_secret",
                            f"{setting_path}.name",
                            f"app setting {setting_fields['name']!r} can contain credentials",
                        )
                    )
                if (
                    contains_inline_credential(
                        setting_fields["value"], policy
                    )
                    and not aad_connection_locator
                ):
                    findings.append(
                        Finding(
                            "stored_secret",
                            f"{setting_path}.value",
                            "app setting contains an inline credential value",
                        )
                    )
            if (
                telemetry_locator_seen
                and not (
                    telemetry_auth_valid
                    and telemetry_connection_valid
                    and telemetry_locator_valid
                )
            ):
                findings.append(
                    Finding(
                        "telemetry_authentication",
                        f"{path}.application_insights_ref",
                        "Application Insights connection-string locator "
                        "requires an exact Entra-authenticated component "
                        "and managed-identity connection",
                    )
                )
            if (
                "applicationinsights_authentication_string"
                in normalized_settings
                and not telemetry_auth_valid
            ):
                findings.append(
                    Finding(
                        "telemetry_authentication",
                        f"{path}.properties.siteConfig.appSettings."
                        "APPLICATIONINSIGHTS_AUTHENTICATION_STRING",
                        "Application Insights authentication must use the "
                        "approved managed-identity principal",
                    )
                )
        identity_ref = raw.get("identity_ref")
        if "identity_ref" in raw:
            if not isinstance(identity_ref, str) or not identity_ref:
                findings.append(
                    Finding(
                        "identity_reference",
                        f"{path}.identity_ref",
                        "identity_ref must be a non-empty string when present",
                    )
                )
            principal = (
                principals.get(canonical_identity_id(identity_ref))
                if isinstance(identity_ref, str) and identity_ref
                else None
            )
            if principal is None:
                findings.append(
                    Finding(
                        "identity_reference",
                        f"{path}.identity_ref",
                        "identity_ref must name an approved principal",
                    )
                )
            else:
                if principal["package"] != package:
                    findings.append(
                        Finding(
                            "identity_boundary",
                            f"{path}.identity_ref",
                            "resource identity belongs to a different package",
                        )
                    )
                canonical_id = canonical_identity_id(identity_ref)
                if isinstance(package, str):
                    seen_identity_packages.setdefault(
                        canonical_id, set()
                    ).add(package)
        elif rule.get("requires_identity"):
            findings.append(
                Finding(
                    "identity_reference",
                    f"{path}.identity_ref",
                    "resource requires an approved package identity",
                )
            )
        if rule.get("requires_server_farm"):
            farm_path = tuple(
                rule["property_paths"]["server_farm"]
            )
            present, farm_reference = property_at_path(
                properties, farm_path
            )
            matching_farms: list[dict[str, Any]] = []
            if isinstance(farm_reference, str) and farm_reference:
                farm_name = farm_reference.rstrip("/").rsplit("/", 1)[-1]
                farm_type_valid = (
                    "/" not in farm_reference
                    or arm_id_matches_resource(
                        farm_reference,
                        "microsoft.web/serverfarms",
                        farm_name,
                    )
                )
                matching_farms = [
                    candidate
                    for candidate in require_list(
                        inventory.get("resources"),
                        "$.resources",
                    )
                    if isinstance(candidate, dict)
                    and str(
                        candidate.get("type", "")
                    ).casefold()
                    == "microsoft.web/serverfarms"
                    and str(candidate.get("name", "")).casefold()
                    == farm_name.casefold()
                    and candidate.get("package") == package
                ]
            else:
                farm_type_valid = False
            if (
                not present
                or not isinstance(farm_reference, str)
                or not farm_reference
                or not farm_type_valid
                or len(matching_farms) != 1
            ):
                findings.append(
                    Finding(
                        "server_farm",
                        f"{path}.properties.{'.'.join(farm_path)}",
                        "Function app must reference exactly one approved "
                        "same-package Flex server farm",
                    )
                )
        if rule.get("requires_delivery_identity"):
            delivery_findings, delivery_identities = (
                check_event_delivery_identity(
                    raw,
                    inventory,
                    rule,
                    package,
                    principals,
                    path,
                )
            )
            findings.extend(delivery_findings)
            for delivery_identity in delivery_identities:
                if isinstance(package, str):
                    seen_identity_packages.setdefault(
                        delivery_identity, set()
                    ).add(package)
        findings.extend(
            prefix_findings(
                inventory["product"],
                product_rule,
                products,
                raw,
                path,
            )
        )
        accepted_resources.append(raw)
    for child_type, child_rule in require_dict(
        policy["resources"], "policy.resources"
    ).items():
        if "required_parent_type" not in child_rule:
            continue
        if "required_names" not in child_rule:
            continue
        parent_type = child_rule["required_parent_type"].casefold()
        required_names = {
            str(name).casefold() for name in child_rule["required_names"]
        }
        parents = [
            item
            for item in accepted_resources
            if isinstance(item.get("type"), str)
            and item["type"].casefold() == parent_type
            and isinstance(item.get("name"), str)
        ]
        children = [
            item
            for item in accepted_resources
            if isinstance(item.get("type"), str)
            and item["type"].casefold() == child_type.casefold()
        ]
        for parent in parents:
            found = {
                item["name"].casefold()
                for item in children
                if isinstance(item.get("name"), str)
                and isinstance(item.get("parent_ref"), str)
                and item["parent_ref"].casefold()
                == parent["name"].casefold()
                and item.get("package") == parent.get("package")
            }
            missing = required_names - found
            if missing:
                findings.append(
                    Finding(
                        "required_child_resource",
                        "$.resources",
                        f"{parent['name']} lacks {child_type} "
                        f"children {sorted(missing)!r}",
                    )
                )
    for identity_ref, packages_using_identity in seen_identity_packages.items():
        if len(packages_using_identity) > 1:
            findings.append(
                Finding(
                    "shared_identity",
                    "$.resources",
                    f"identity {identity_ref!r} crosses package boundaries "
                    f"{sorted(packages_using_identity)!r}",
                )
            )
    return findings


def check_principals(
    inventory: dict[str, Any],
    policy: dict[str, Any],
    packages: set[str],
) -> tuple[list[Finding], dict[str, dict[str, Any]]]:
    findings: list[Finding] = []
    rows = inventory.get("principals")
    if not isinstance(rows, list):
        return (
            [
                Finding(
                    "principals_shape",
                    "$.principals",
                    "principals must be an array",
                )
            ],
            {},
        )
    allowed_kinds = set(policy["principal_kinds"])
    allowed_scopes = set(policy["principal_scope_classes"])
    principals: dict[str, dict[str, Any]] = {}
    client_id_packages: dict[str, set[str]] = {}
    _, product_rule = product_policy(
        policy, str(inventory.get("product", ""))
    )
    products = require_dict(policy["products"], "policy.products")
    for index, value in enumerate(rows):
        path = f"$.principals[{index}]"
        if not isinstance(value, dict):
            findings.append(
                Finding("principal_shape", path, "principal must be an object")
            )
            continue
        required = {
            "id",
            "package",
            "kind",
            "approved",
            "scope_class",
            "scope_reference",
        }
        principal_kind = value.get("kind")
        if (
            not isinstance(principal_kind, str)
            or principal_kind not in allowed_kinds
        ):
            findings.append(
                Finding(
                    "principal_kind",
                    f"{path}.kind",
                    "principal kind is not managed identity only",
                )
            )
            expected_keys = required | {"client_id"}
        elif principal_kind == "user_assigned_managed_identity":
            expected_keys = required | {"client_id"}
        else:
            expected_keys = required
        if set(value) != expected_keys:
            findings.append(
                Finding(
                    "principal_keys",
                    path,
                    f"principal keys must be {sorted(expected_keys)!r}",
                )
            )
            continue
        principal_id = value["id"]
        if not isinstance(principal_id, str) or not principal_id:
            findings.append(
                Finding(
                    "principal_id",
                    f"{path}.id",
                    "principal ID must be a non-empty string",
                )
            )
            continue
        if principal_id != principal_id.strip():
            findings.append(
                Finding(
                    "principal_id",
                    f"{path}.id",
                    "principal ID cannot have surrounding whitespace",
                )
            )
        principal_id_valid = valid_resource_name(principal_id)
        if principal_id.startswith("/"):
            principal_name = principal_id.rstrip("/").rsplit("/", 1)[-1]
            principal_id_valid = (
                principal_kind == "user_assigned_managed_identity"
                and arm_id_matches_resource(
                    principal_id,
                    "microsoft.managedidentity/userassignedidentities",
                    principal_name,
                )
            )
        elif "/" in principal_id:
            principal_id_valid = False
        if has_forbidden_product_marker(
            principal_id, product_rule, products
        ):
            findings.append(
                Finding(
                    "legacy_or_wrong_prefix",
                    f"{path}.id",
                    "principal ID uses a forbidden product or legacy prefix",
                )
            )
        if contains_inline_credential(principal_id, policy):
            findings.append(
                Finding(
                    "stored_secret",
                    f"{path}.id",
                    "principal ID contains an inline credential value",
                )
            )
        if not principal_id_valid:
            findings.append(
                Finding(
                    "principal_id",
                    f"{path}.id",
                    "principal ID must be a valid identity symbol or "
                    "user-assigned-identity ARM ID",
                )
            )
        canonical_id = canonical_identity_id(principal_id)
        if canonical_id in principals:
            findings.append(
                Finding(
                    "duplicate_principal",
                    f"{path}.id",
                    f"duplicate principal ID {principal_id!r}",
                )
            )
        principals[canonical_id] = value
        if value.get("kind") == "user_assigned_managed_identity":
            client_id = value["client_id"]
            if (
                not isinstance(client_id, str)
                or UUID_PATTERN.fullmatch(client_id) is None
            ):
                findings.append(
                    Finding(
                        "principal_client_id",
                        f"{path}.client_id",
                        "user-assigned client_id must be a UUID",
                    )
                )
            if (
                isinstance(client_id, str)
                and UUID_PATTERN.fullmatch(client_id)
                and isinstance(value.get("package"), str)
            ):
                canonical_client_id = client_id.casefold()
                if canonical_client_id in client_id_packages:
                    findings.append(
                        Finding(
                            "duplicate_principal",
                            f"{path}.client_id",
                            "client UUID is reused by another principal",
                        )
                    )
                packages_for_client = client_id_packages.setdefault(
                    canonical_client_id, set()
                )
                packages_for_client.add(value["package"])
                if len(packages_for_client) > 1:
                    findings.append(
                        Finding(
                            "shared_identity",
                            f"{path}.client_id",
                            f"client UUID is used by multiple packages "
                            f"{sorted(packages_for_client)!r}",
                        )
                    )
        if value["approved"] is not True:
            findings.append(
                Finding(
                    "unapproved_principal",
                    f"{path}.approved",
                    "new or changed principals must be explicitly approved",
                )
            )
        if (
            not isinstance(value["package"], str)
            or value["package"] not in packages
        ):
            findings.append(
                Finding(
                    "principal_package",
                    f"{path}.package",
                    "principal belongs to a package outside the selected product",
                )
            )
        if (
            not isinstance(value["scope_class"], str)
            or value["scope_class"] not in allowed_scopes
        ):
            findings.append(
                Finding(
                    "principal_scope",
                    f"{path}.scope_class",
                    "principal scope is broader than the allowed set",
                )
            )
        scope = value["scope_reference"]
        if contains_inline_credential(scope, policy):
            findings.append(
                Finding(
                    "stored_secret",
                    f"{path}.scope_reference",
                    "principal scope contains an inline credential value",
                )
            )
        if has_forbidden_product_marker(
            scope, product_rule, products
        ):
            findings.append(
                Finding(
                    "legacy_or_wrong_prefix",
                    f"{path}.scope_reference",
                    "principal scope uses a forbidden product or legacy prefix",
                )
            )
        if (
            not isinstance(scope, str)
            or not scope
            or "*" in scope
            or (
                isinstance(value["scope_class"], str)
                and value["scope_class"] in {
                    "tenant",
                    "management_group",
                }
            )
            or (
                isinstance(value["scope_class"], str)
                and not scope_reference_matches_class(
                    scope, value["scope_class"]
                )
            )
        ):
            findings.append(
                Finding(
                    "principal_scope_reference",
                    f"{path}.scope_reference",
                    "scope reference must be bounded and non-wildcard",
                )
            )
    return findings, principals


def check_connections(
    inventory: dict[str, Any],
    policy: dict[str, Any],
    packages: set[str],
    principals: dict[str, dict[str, Any]],
) -> list[Finding]:
    findings: list[Finding] = []
    rows = inventory.get("connections")
    if not isinstance(rows, list):
        return [
            Finding(
                "connections_shape",
                "$.connections",
                "connections must be an array",
            )
        ]
    _, product_rule = product_policy(
        policy, str(inventory.get("product", ""))
    )
    products = require_dict(policy["products"], "policy.products")
    for index, value in enumerate(rows):
        path = f"$.connections[{index}]"
        if not isinstance(value, dict):
            findings.append(
                Finding("connection_shape", path, "connection must be an object")
            )
            continue
        required = {
            "id",
            "package",
            "target",
            "auth_mode",
            "identity_ref",
            "stored_secret",
            "tls",
            "public_endpoint",
            "authorized",
        }
        if set(value) != required:
            findings.append(
                Finding(
                    "connection_keys",
                    path,
                    f"connection keys must be {sorted(required)!r}",
                )
            )
            continue
        connection_id = value["id"]
        if (
            not isinstance(connection_id, str)
            or not connection_id
            or connection_id != connection_id.strip()
        ):
            findings.append(
                Finding(
                    "connection_id",
                    f"{path}.id",
                    "connection id must be a non-empty trimmed string",
                )
            )
        if contains_inline_credential(connection_id, policy):
            findings.append(
                Finding(
                    "stored_secret",
                    f"{path}.id",
                    "connection id contains an inline credential value",
                )
            )
        if has_forbidden_product_marker(
            connection_id, product_rule, products
        ):
            findings.append(
                Finding(
                    "legacy_or_wrong_prefix",
                    f"{path}.id",
                    "connection ID uses a forbidden product or legacy prefix",
                )
            )
        if (
            not isinstance(value["package"], str)
            or value["package"] not in packages
        ):
            findings.append(
                Finding(
                    "connection_package",
                    f"{path}.package",
                    "connection belongs to another package",
                )
            )
        if (
            not isinstance(value["auth_mode"], str)
            or value["auth_mode"] not in policy["connection_auth_modes"]
        ):
            findings.append(
                Finding(
                    "connection_auth",
                    f"{path}.auth_mode",
                    "connection must use managed-identity authentication",
                )
            )
        target = value["target"]
        target_valid = valid_connection_target(target)
        if contains_inline_credential(target, policy):
            findings.append(
                Finding(
                    "stored_secret",
                    f"{path}.target",
                    "connection target contains an inline credential value",
                )
            )
        if has_forbidden_product_marker(
            target, product_rule, products
        ):
            findings.append(
                Finding(
                    "legacy_or_wrong_prefix",
                    f"{path}.target",
                    "connection target uses a forbidden product or "
                    "legacy prefix",
                )
            )
        if not target_valid:
            findings.append(
                Finding(
                    "connection_target",
                    f"{path}.target",
                    "target must be a bounded symbolic name or "
                    "credential-free HTTPS URL",
                )
            )
        resolved_targets = []
        resources = inventory.get("resources")
        if not isinstance(resources, list):
            resources = []
        if isinstance(target, str) and "://" not in target:
            resource_name = (
                target.rstrip("/").rsplit("/", 1)[-1]
                if target.startswith("/")
                else target
            )
            resolved_targets = [
                resource
                for resource in resources
                if isinstance(resource, dict)
                and isinstance(resource.get("name"), str)
                and (
                    (
                        not target.startswith("/")
                        and resource["name"].casefold()
                        == resource_name.casefold()
                    )
                    or (
                        target.startswith("/")
                        and isinstance(resource.get("type"), str)
                        and arm_id_matches_resource(
                            target,
                            resource["type"],
                            resolved_resource_instance_names(resource),
                        )
                    )
                )
            ]
            if len(resolved_targets) != 1:
                findings.append(
                    Finding(
                        "connection_target",
                        f"{path}.target",
                        "symbolic target must resolve to exactly one "
                        "approved resource",
                    )
                )
            elif resolved_targets[0].get("package") != value.get("package"):
                findings.append(
                    Finding(
                        "connection_identity_boundary",
                        f"{path}.target",
                        "resolved target crosses package boundaries",
                    )
                )
        effective_public = (
            bool(isinstance(target, str) and "://" in target)
            if not resolved_targets
            else resource_public_exposure(
                resolved_targets[0], policy, inventory
            )
        )
        if target_valid and effective_public:
            if (
                value.get("public_endpoint") is not True
                or value.get("authorized") is not True
            ):
                findings.append(
                    Finding(
                        "connection_public_exposure",
                        path,
                        "a public target requires public_endpoint=true "
                        "and authorized=true",
                    )
                )
        elif (
            target_valid
            and resolved_targets
            and value.get("public_endpoint") is True
        ):
            findings.append(
                Finding(
                    "connection_public_exposure",
                    path,
                    "connection claims public exposure but the resolved "
                    "resource is not public",
                )
            )
        principal = (
            principals.get(
                canonical_identity_id(value["identity_ref"])
            )
            if isinstance(value["identity_ref"], str)
            else None
        )
        if contains_inline_credential(
            value.get("identity_ref"), policy
        ):
            findings.append(
                Finding(
                    "stored_secret",
                    f"{path}.identity_ref",
                    "connection identity reference contains an inline "
                    "credential value",
                )
            )
        if principal is None:
            findings.append(
                Finding(
                    "connection_identity",
                    f"{path}.identity_ref",
                    "connection identity is not an approved principal",
                )
            )
        elif principal["package"] != value["package"]:
            findings.append(
                Finding(
                    "connection_identity_boundary",
                    f"{path}.identity_ref",
                    "connection identity crosses package boundaries",
                )
            )
        if type(value["stored_secret"]) is not bool:
            findings.append(
                Finding(
                    "stored_secret",
                    f"{path}.stored_secret",
                    "stored_secret must be a boolean",
                )
            )
        elif value["stored_secret"] is not False:
            findings.append(
                Finding(
                    "stored_secret",
                    f"{path}.stored_secret",
                    "stored connection secrets are forbidden",
                )
            )
        if (
            not isinstance(value["tls"], str)
            or value["tls"] not in {"TLS1_2", "TLS1_3", "1.2", "1.3"}
        ):
            findings.append(
                Finding(
                    "tls",
                    f"{path}.tls",
                    "TLS 1.2 or newer is required",
                )
            )
        if type(value["public_endpoint"]) is not bool:
            findings.append(
                Finding(
                    "public_endpoint",
                    f"{path}.public_endpoint",
                    "public_endpoint must be a boolean",
                )
            )
        if type(value["authorized"]) is not bool:
            findings.append(
                Finding(
                    "public_endpoint",
                    f"{path}.authorized",
                    "authorized must be a boolean",
                )
            )
        if (
            value["public_endpoint"] is True
            and value["authorized"] is not True
        ):
            findings.append(
                Finding(
                    "public_endpoint",
                    f"{path}.authorized",
                    "a public endpoint requires explicit authorization",
                )
            )
    return findings


def check_modules(inventory: dict[str, Any], policy: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    modules = inventory.get("modules")
    if not isinstance(modules, list):
        return [
            Finding(
                "modules_shape",
                "$.modules",
                "modules must be an array",
            )
        ]
    approved = {
        (item.get("name"), item.get("version"), item.get("sha256"))
        for item in policy["approved_modules"]
        if isinstance(item, dict)
    }
    for index, module in enumerate(modules):
        path = f"$.modules[{index}]"
        if not isinstance(module, dict):
            findings.append(
                Finding("module_shape", path, "module must be an object")
            )
            continue
        if set(module) != {"name", "version", "sha256", "approved"}:
            findings.append(
                Finding(
                    "module_keys",
                    path,
                    "module must contain name, version, sha256 and approved only",
                )
            )
            continue
        if module["approved"] is not True:
            findings.append(
                Finding(
                    "module_approval",
                    f"{path}.approved",
                    "module needs explicit policy approval",
                )
            )
        name = module["name"]
        version = module["version"]
        digest = module["sha256"]
        if not isinstance(name, str) or not isinstance(version, str):
            findings.append(
                Finding(
                    "module_identity",
                    path,
                    "module name and version must be strings",
                )
            )
            continue
        if (
            not isinstance(digest, str)
            or SHA256.fullmatch(digest) is None
        ):
            findings.append(
                Finding(
                    "module_digest",
                    f"{path}.sha256",
                    "module digest must be lowercase SHA-256",
                )
            )
            continue
        if (name, version, digest) not in approved:
            findings.append(
                Finding(
                    "unknown_module",
                    path,
                    "module name, version or digest is not allowlisted",
                )
            )
    return findings


def check_knowledge_and_steps(
    inventory: dict[str, Any], policy: dict[str, Any]
) -> list[Finding]:
    findings: list[Finding] = []
    _, product_rule = product_policy(
        policy, str(inventory.get("product", ""))
    )
    products = require_dict(policy["products"], "policy.products")
    records = inventory.get("knowledge_records")
    if not isinstance(records, list):
        findings.append(
            Finding(
                "knowledge_shape",
                "$.knowledge_records",
                "knowledge_records must be an array",
            )
        )
    else:
        allowed_kinds = set(policy["allowed_knowledge_kinds"])
        allowed_provenance = set(policy["allowed_knowledge_provenance"])
        forbidden = {
            normalized_identifier(value)
            for value in policy["forbidden_knowledge_properties"]
        }
        for index, record in enumerate(records):
            path = f"$.knowledge_records[{index}]"
            if not isinstance(record, dict):
                findings.append(
                    Finding(
                        "knowledge_record",
                        path,
                        "knowledge record must be an object",
                    )
                )
                continue
            if (
                not isinstance(record.get("kind"), str)
                or record.get("kind") not in allowed_kinds
            ):
                findings.append(
                    Finding(
                        "knowledge_kind",
                        f"{path}.kind",
                        "runtime kind-to-alert or preset recipe data is forbidden",
                    )
                )
            if (
                not isinstance(record.get("provenance"), str)
                or record.get("provenance") not in allowed_provenance
            ):
                findings.append(
                    Finding(
                        "knowledge_provenance",
                        f"{path}.provenance",
                        "knowledge provenance is not an allowed factual source",
                    )
                )
            kind = record.get("kind")
            expected_fields = (
                {
                    "resource_type_signal_catalog": {
                        "id",
                        "kind",
                        "provenance",
                        "resource_type",
                        "signals",
                    },
                    "provider_contract_fact": {
                        "id",
                        "kind",
                        "provenance",
                        "resource_type",
                        "facts",
                    },
                    "generic_operation": {
                        "id",
                        "kind",
                        "provenance",
                        "operation",
                        "mutates",
                    },
                }.get(kind)
                if isinstance(kind, str)
                else None
            )
            if (
                expected_fields is not None
                and set(record) != expected_fields
            ):
                findings.append(
                    Finding(
                        "knowledge_fields",
                        path,
                        f"{kind} fields must be exactly "
                        f"{sorted(expected_fields)!r}",
                    )
                )
            if (
                not isinstance(record.get("id"), str)
                or not record.get("id")
                or record["id"] != record["id"].strip()
            ):
                findings.append(
                    Finding(
                        "knowledge_fields",
                        f"{path}.id",
                        "knowledge id must be a non-empty trimmed string",
                    )
                )
            if has_forbidden_product_marker(
                record.get("id"), product_rule, products
            ):
                findings.append(
                    Finding(
                        "legacy_or_wrong_prefix",
                        f"{path}.id",
                        "knowledge record ID uses a forbidden product "
                        "or legacy prefix",
                    )
                )
            if (
                isinstance(kind, str)
                and kind in {
                    "resource_type_signal_catalog",
                    "provider_contract_fact",
                }
                and (
                    not isinstance(record.get("resource_type"), str)
                    or not record.get("resource_type")
                    or record["resource_type"]
                    != record["resource_type"].strip()
                )
            ):
                findings.append(
                    Finding(
                        "knowledge_fields",
                        f"{path}.resource_type",
                        "resource_type must be a non-empty trimmed string",
                    )
                )
            if (
                kind == "resource_type_signal_catalog"
                and (
                    not isinstance(record.get("signals"), list)
                    or not all(
                        isinstance(signal, str)
                        for signal in record.get("signals", [])
                    )
                )
            ):
                findings.append(
                    Finding(
                        "knowledge_fields",
                        f"{path}.signals",
                        "signals must be a string array",
                    )
                )
            if (
                kind == "provider_contract_fact"
                and not isinstance(record.get("facts"), dict)
            ):
                findings.append(
                    Finding(
                        "knowledge_fields",
                        f"{path}.facts",
                        "facts must be an object",
                    )
                )
            if kind == "generic_operation":
                if (
                    not isinstance(record.get("operation"), str)
                    or not record["operation"]
                    or record["operation"]
                    != record["operation"].strip()
                ):
                    findings.append(
                        Finding(
                            "knowledge_fields",
                            f"{path}.operation",
                            "operation must be a non-empty trimmed string",
                        )
                    )
                if type(record.get("mutates")) is not bool:
                    findings.append(
                        Finding(
                            "knowledge_fields",
                            f"{path}.mutates",
                            "mutates must be a boolean",
                        )
                    )
            for child_path, key, value, is_list_item in walk(
                record, path
            ):
                normalized_keys = [
                    normalized_identifier(form)
                    for form in decoded_text_forms(str(key))
                ]
                if (
                    not is_list_item
                    and any(
                        marker in normalized
                        for normalized in normalized_keys
                        for marker in forbidden
                    )
                ):
                    findings.append(
                        Finding(
                            "forbidden_knowledge",
                            child_path,
                            f"{key} is forbidden in runtime development input",
                        )
                    )
                if (
                    not is_list_item
                    and contains_inline_credential(key, policy)
                ):
                    findings.append(
                        Finding(
                            "stored_secret",
                            child_path,
                            "knowledge field name contains an inline "
                            "credential",
                        )
                    )
                if (
                    (
                        not is_list_item
                        and has_forbidden_product_marker(
                            key, product_rule, products
                        )
                    )
                    or has_forbidden_product_marker(
                        value, product_rule, products
                    )
                ):
                    findings.append(
                        Finding(
                            "legacy_or_wrong_prefix",
                            child_path,
                            "knowledge data uses a forbidden product "
                            "or legacy prefix",
                        )
                    )
                if isinstance(value, str) and contains_inline_credential(
                    value, policy
                ):
                    findings.append(
                        Finding(
                            "stored_secret",
                            child_path,
                            "knowledge value contains an inline credential",
                        )
                    )
                if isinstance(value, str) and any(
                    marker in normalized_identifier(form)
                    for form in decoded_text_forms(value)
                    for marker in forbidden
                ):
                    findings.append(
                        Finding(
                            "embedded_eval_data",
                            child_path,
                            "holdout or synthetic evaluation material is embedded",
                        )
                    )
    steps = inventory.get("deployment_steps")
    if not isinstance(steps, list):
        findings.append(
            Finding(
                "steps_shape",
                "$.deployment_steps",
                "deployment_steps must be an array",
            )
        )
    else:
        allowed = set(policy["allowed_deployment_steps"])
        for index, step in enumerate(steps):
            path = f"$.deployment_steps[{index}]"
            if not isinstance(step, dict):
                findings.append(
                    Finding(
                        "step_shape",
                        path,
                        "deployment step must be an object",
                    )
                )
                continue
            if set(step) != {"id", "kind", "trusted", "source"}:
                findings.append(
                    Finding(
                        "step_fields",
                        path,
                        "deployment step fields must be id, kind, trusted "
                        "and source",
                    )
                )
            if (
                not isinstance(step.get("id"), str)
                or not step.get("id")
                or step["id"] != step["id"].strip()
            ):
                findings.append(
                    Finding(
                        "step_fields",
                        f"{path}.id",
                        "step id must be a non-empty trimmed string",
                    )
                )
            if has_forbidden_product_marker(
                step.get("id"), product_rule, products
            ):
                findings.append(
                    Finding(
                        "legacy_or_wrong_prefix",
                        f"{path}.id",
                        "deployment step ID uses a forbidden product "
                        "or legacy prefix",
                    )
                )
            if contains_inline_credential(step.get("id"), policy):
                findings.append(
                    Finding(
                        "stored_secret",
                        f"{path}.id",
                        "deployment step id contains an inline credential",
                    )
                )
            if (
                not isinstance(step.get("kind"), str)
                or step.get("kind") not in allowed
            ):
                findings.append(
                    Finding(
                        "step_kind",
                        f"{path}.kind",
                        "deployment step is not generic or independently trusted",
                    )
                )
            if step.get("trusted") is not True:
                findings.append(
                    Finding(
                        "untrusted_step",
                        f"{path}.trusted",
                        "untrusted deployment steps are forbidden",
                    )
                )
            if step.get("source") not in policy[
                "allowed_deployment_sources"
            ]:
                findings.append(
                    Finding(
                        "untrusted_step",
                        f"{path}.source",
                        "deployment step source is not independently trusted",
                    )
                )
    return findings


def evaluate(
    inventory_value: Any, policy_value: Any
) -> list[Finding]:
    policy = validate_policy(policy_value)
    inventory = require_dict(inventory_value, "inventory")
    findings = invalid_json_text_findings(inventory)
    findings.extend(check_root(inventory, policy))
    product = inventory.get("product")
    if not isinstance(product, str):
        findings.append(
            Finding("product", "$.product", "product must be a string")
        )
        return findings
    try:
        _, product_rule = product_policy(policy, product)
    except ConformanceError as error:
        findings.append(Finding("product", "$.product", str(error)))
        return findings
    packages = {
        str(item).casefold()
        for item in require_list(
            product_rule["packages"], f"policy.products.{product}.packages"
        )
    }
    principal_findings, principals = check_principals(
        inventory, policy, packages
    )
    findings.extend(principal_findings)
    findings.extend(
        check_resources(
            inventory,
            policy,
            product_rule,
            packages,
            principals,
        )
    )
    findings.extend(check_connections(inventory, policy, packages, principals))
    findings.extend(check_modules(inventory, policy))
    findings.extend(check_knowledge_and_steps(inventory, policy))
    return sorted(
        findings,
        key=lambda finding: (finding.path, finding.code, finding.message),
    )


def command_check(args: argparse.Namespace) -> int:
    policy_path = Path(args.policy)
    inventory_path = Path(args.inventory)
    inventory_raw = read_bytes(inventory_path)
    policy_raw = read_bytes(policy_path)
    findings = evaluate(
        load_json_bytes(inventory_raw, inventory_path),
        load_json_bytes(policy_raw, policy_path),
    )
    output = {
        "ok": not findings,
        "inventory_sha256": sha256_bytes(inventory_raw),
        "policy_sha256": sha256_bytes(policy_raw),
        "finding_count": len(findings),
        "findings": [finding.as_dict() for finding in findings],
    }
    print(json.dumps(output, indent=2, sort_keys=True))
    return 0 if not findings else 1


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(
        description="Check a resolved development deployment inventory."
    )
    result.add_argument(
        "--inventory",
        required=True,
        help="Path to the resolved deployment and merged configuration JSON.",
    )
    result.add_argument(
        "--policy",
        default=str(DEFAULT_POLICY),
        help="Path to the copied development conformance policy JSON.",
    )
    return result


def main() -> int:
    args = parser().parse_args()
    try:
        return command_check(args)
    except (ConformanceError, OSError) as error:
        print(f"conformance error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
