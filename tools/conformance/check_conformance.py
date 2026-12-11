#!/usr/bin/env python3
"""Fail closed on development profile, deployment and trust-policy drift."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import urlsplit


ROOT = Path(__file__).resolve().parents[2]
DEFAULT_POLICY = ROOT / "config" / "development" / "conformance-policy.json"
SHA256 = re.compile(r"^[0-9a-f]{64}$")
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


def canonical_scalar(value: Any) -> str:
    return value.casefold() if isinstance(value, str) else str(value).casefold()


def normalized_identifier(value: object) -> str:
    return re.sub(r"[^a-z0-9]", "", str(value).casefold())


def walk(value: Any, path: str = "$") -> Iterable[tuple[str, str, Any]]:
    if isinstance(value, dict):
        for key, child in value.items():
            key_text = str(key)
            child_path = f"{path}.{key_text}"
            yield child_path, key_text, child
            yield from walk(child, child_path)
    elif isinstance(value, list):
        for index, child in enumerate(value):
            child_path = f"{path}[{index}]"
            if isinstance(child, (dict, list)):
                yield from walk(child, child_path)
            else:
                yield child_path, f"[{index}]", child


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
            and bool(parts[2])
        )
    raw_parts = reference[1:].split("/")
    if any(not part for part in raw_parts):
        return False
    parts = [part.casefold() for part in raw_parts]
    if len(parts) < 2 or parts[0] != "subscriptions":
        return False
    try:
        uuid.UUID(parts[1])
    except ValueError:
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
            and (len(parts) - 6) % 2 == 0
        )
    if scope_class == "resource":
        return (
            len(parts) >= 6
            and parts[2] == "providers"
            and (len(parts) - 4) % 2 == 0
        )
    return False


def canonical_identity_id(value: str) -> str:
    uuid_pattern = re.compile(
        r"^[0-9a-fA-F]{8}-"
        r"[0-9a-fA-F]{4}-"
        r"[0-9a-fA-F]{4}-"
        r"[0-9a-fA-F]{4}-"
        r"[0-9a-fA-F]{12}$"
    )
    if value.startswith("/") or uuid_pattern.fullmatch(value):
        return value.casefold()
    return value


def url_has_forbidden_credential(value: str) -> bool:
    lowered = value.casefold()
    if any(
        marker in lowered
        for marker in (
            "accountkey=",
            "sharedaccesssignature=",
            "client" + "secret=",
            "password=",
            "access_token=",
            "bearer ",
        )
    ):
        return True
    try:
        parsed = urlsplit(value)
    except ValueError:
        return True
    if parsed.username is not None or parsed.password is not None:
        return True
    query_parts = [
        item.partition("=")[0].casefold()
        for item in parsed.query.split("&")
        if item
    ]
    return any(
        key in {"sig", "se", "sp", "sv", "sastoken", "token"}
        for key in query_parts
    )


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
        "minimum_tls_version",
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
        if (
            ("required_parent_type" in rule)
            != ("required_names" in rule)
        ):
            raise ConformanceError(
                f"policy.resources.{resource_type}: "
                "required parent type and names must be paired"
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
            "minimum_tls_version" in rule
            and "tls_versions" not in rule
        ):
            raise ConformanceError(
                f"policy.resources.{resource_type}: minimum_tls_version "
                "needs provider-specific tls_versions"
            )
        for key in (
            "requires_identity",
            "requires_https",
            "shared_key_access",
            "allow_blob_public_access",
            "disable_local_auth",
            "publishing_credentials_allowed",
        ):
            if key in rule and type(rule[key]) is not bool:
                raise ConformanceError(
                    f"policy.resources.{resource_type}.{key}: "
                    "expected a boolean"
                )
        for key in (
            "minimum_tls_version",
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
            tag_segments = normalized_tag.split("/")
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
        marker_segments = name.casefold().split("/")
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


def resource_rule(
    policy: dict[str, Any], resource_type: str
) -> dict[str, Any] | None:
    resources = require_dict(policy["resources"], "policy.resources")
    for allowed_type, value in resources.items():
        if allowed_type.casefold() == resource_type.casefold():
            return require_dict(value, f"policy.resources.{allowed_type}")
    return None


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
        item.casefold().replace("_", "").replace("-", "")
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
        if "parent_ref" in raw and (
            not isinstance(raw["parent_ref"], str)
            or not raw["parent_ref"]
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
            if (
                not isinstance(name, str)
                or name.casefold()
                not in {
                    str(item).casefold()
                    for item in rule["required_names"]
                }
            ):
                findings.append(
                    Finding(
                        "resource_name",
                        f"{path}.name",
                        f"name must be one of {rule['required_names']!r}",
                    )
                )
            if (
                not isinstance(raw.get("parent_ref"), str)
                or not raw.get("parent_ref")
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
        for child_path, key, value in walk(properties, f"{path}.properties"):
            normalized = str(key).casefold().replace("_", "").replace("-", "")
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
            if "secret" in normalized or "connectionstring" in normalized:
                findings.append(
                    Finding(
                        "stored_secret",
                        child_path,
                        f"{key} can contain an inline authentication secret",
                    )
                )
        required = {
            "minimumTlsVersion": "minimum_tls_version",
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
            if property_name == "minimumTlsVersion":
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
            if property_name == "minimumTlsVersion":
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
        for app_index, settings in enumerate(
            recursive_matching_values(properties, "appSettings")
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
                setting_fields["name"]
                .casefold()
                .replace("_", "")
                .replace("-", "")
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
                setting_fields["name"]
                .casefold()
                .replace("_", "")
                .replace("-", ""): setting_fields["value"]
                for _, setting_fields in parsed_settings
            }
            telemetry_auth = normalized_settings.get(
                "applicationinsightsauthenticationstring", ""
            )
            telemetry_auth_valid = (
                isinstance(telemetry_auth, str)
                and "authorization=aad"
                in telemetry_auth.casefold()
                and "clientid="
                in telemetry_auth.casefold()
            )
            telemetry_ref = raw.get("application_insights_ref")
            telemetry_component_valid = False
            if (
                isinstance(telemetry_ref, str)
                and isinstance(
                    inventory.get("resources"), list
                )
            ):
                for candidate in inventory["resources"]:
                    if (
                        not isinstance(candidate, dict)
                        or str(
                            candidate.get("type", "")
                        ).casefold()
                        != "microsoft.insights/components"
                        or str(
                            candidate.get("name", "")
                        ).casefold()
                        != telemetry_ref.casefold()
                        or candidate.get("package") != package
                    ):
                        continue
                    component_properties = candidate.get(
                        "properties"
                    )
                    if isinstance(component_properties, dict):
                        present, local_auth_disabled = property_at_path(
                            component_properties,
                            ("DisableLocalAuth",),
                        )
                        telemetry_component_valid = (
                            present
                            and local_auth_disabled is True
                        )
                    if telemetry_component_valid:
                        break
            telemetry_connection_valid = (
                telemetry_component_valid
                and isinstance(inventory.get("connections"), list)
                and any(
                    isinstance(connection, dict)
                    and str(
                        connection.get("target", "")
                    ).casefold()
                    == str(telemetry_ref).casefold()
                    and connection.get("package") == package
                    and connection.get("auth_mode")
                    == "managed_identity"
                    and connection.get("stored_secret") is False
                    for connection in inventory["connections"]
                )
            )
            for setting_path, setting_fields in parsed_settings:
                normalized_name = (
                    setting_fields["name"]
                    .casefold()
                    .replace("_", "")
                    .replace("-", "")
                )
                aad_connection_locator = (
                    normalized_name
                    == "applicationinsightsconnectionstring"
                    and telemetry_auth_valid
                    and telemetry_connection_valid
                )
                if not aad_connection_locator and (
                    any(
                        marker in normalized_name
                        for marker in policy[
                            "forbidden_credential_markers"
                        ]
                    )
                    or normalized_name
                    in policy[
                        "forbidden_exact_app_setting_names"
                    ]
                ):
                    findings.append(
                        Finding(
                            "stored_secret",
                            f"{setting_path}.name",
                            f"app setting {setting_fields['name']!r} can contain credentials",
                        )
                    )
                value_folded = setting_fields["value"].casefold()
                if (
                    any(
                        marker in value_folded
                        for marker in policy[
                            "forbidden_credential_value_markers"
                        ]
                    )
                    or url_has_forbidden_credential(
                        setting_fields["value"]
                    )
                ):
                    findings.append(
                        Finding(
                            "stored_secret",
                            f"{setting_path}.value",
                            "app setting contains an inline credential value",
                        )
                    )
            if (
                "applicationinsightsconnectionstring"
                in normalized_names
                and not (
                    telemetry_auth_valid
                    and telemetry_connection_valid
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
                and item.get("parent_ref") == parent["name"]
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
        if set(value) != required:
            findings.append(
                Finding(
                    "principal_keys",
                    path,
                    f"principal keys must be {sorted(required)!r}",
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
        if value["approved"] is not True:
            findings.append(
                Finding(
                    "unapproved_principal",
                    f"{path}.approved",
                    "new or changed principals must be explicitly approved",
                )
            )
        if (
            not isinstance(value["kind"], str)
            or value["kind"] not in allowed_kinds
        ):
            findings.append(
                Finding(
                    "principal_kind",
                    f"{path}.kind",
                    "principal kind is not managed identity only",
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
        if (
            not isinstance(target, str)
            or not target
            or target != target.strip()
            or (
                target.casefold().startswith(("http:", "https:"))
                and not target.casefold().startswith("https://")
            )
            or (
                "://" in target
                and (
                    not target.casefold().startswith("https://")
                    or url_has_forbidden_credential(target)
                )
            )
            or (
                "://" not in target
                and url_has_forbidden_credential(target)
            )
            or (
                "://" not in target
                and re.fullmatch(
                    r"[A-Za-z0-9][A-Za-z0-9._:/-]*",
                    target,
                )
                is None
            )
        ):
            findings.append(
                Finding(
                    "connection_target",
                    f"{path}.target",
                    "target must be a bounded symbolic name or "
                    "credential-free HTTPS URL",
                )
            )
        principal = (
            principals.get(
                canonical_identity_id(value["identity_ref"])
            )
            if isinstance(value["identity_ref"], str)
            else None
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
                if not isinstance(record.get("operation"), str):
                    findings.append(
                        Finding(
                            "knowledge_fields",
                            f"{path}.operation",
                            "operation must be a string",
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
            for child_path, key, value in walk(record, path):
                normalized = normalized_identifier(key)
                if normalized in forbidden:
                    findings.append(
                        Finding(
                            "forbidden_knowledge",
                            child_path,
                            f"{key} is forbidden in runtime development input",
                        )
                    )
                if isinstance(value, str) and any(
                    marker in value.casefold()
                    .replace("_", " ")
                    .replace("-", " ")
                    for marker in (
                        "holdout",
                        "synthetic card",
                        "canned card",
                    )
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
    findings = check_root(inventory, policy)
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
