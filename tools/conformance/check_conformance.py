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


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_json(path: Path) -> Any:
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as error:
        raise ConformanceError(f"Cannot read {path}: {error}") from error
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
            raw,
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


def lookup_ci(mapping: dict[str, Any], name: str) -> Any:
    normalized = name.casefold()
    for key, value in mapping.items():
        if str(key).casefold() == normalized:
            return value
    return None


def walk(value: Any, path: str = "$") -> Iterable[tuple[str, str, Any]]:
    if isinstance(value, dict):
        for key, child in value.items():
            key_text = str(key)
            child_path = f"{path}.{key_text}"
            yield child_path, key_text, child
            yield from walk(child, child_path)
    elif isinstance(value, list):
        for index, child in enumerate(value):
            yield from walk(child, f"{path}[{index}]")


def is_active(value: Any) -> bool:
    if value is None or value is False or value == 0:
        return False
    if isinstance(value, str):
        folded = value.strip().casefold()
        return folded not in {"", "0", "false", "none", "disabled"}
    if isinstance(value, (list, dict, tuple, set)):
        return bool(value)
    return True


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
        "allowed_knowledge_kinds",
        "allowed_knowledge_provenance",
        "forbidden_knowledge_properties",
        "allowed_deployment_steps",
    }
    if set(policy) != required:
        missing = sorted(required - set(policy))
        extra = sorted(set(policy) - required)
        raise ConformanceError(
            f"policy: keys differ (missing={missing!r}, extra={extra!r})"
        )
    if policy["schema_version"] != 1:
        raise ConformanceError("policy: schema_version must be 1")
    require_string(policy["plan_version"], "policy.plan_version")
    for key in (
        "zero_network_metrics",
        "forbidden_resource_type_prefixes",
        "forbidden_capacity_properties",
        "principal_kinds",
        "principal_scope_classes",
        "connection_auth_modes",
        "allowed_knowledge_kinds",
        "allowed_knowledge_provenance",
        "forbidden_knowledge_properties",
        "allowed_deployment_steps",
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
        "requires_https",
        "shared_key_access",
        "disable_local_auth",
        "public_network_access",
    }
    for resource_type, item in resources.items():
        rule = require_dict(item, f"policy.resources.{resource_type}")
        if set(rule) - allowed_rule_keys:
            raise ConformanceError(
                f"policy.resources.{resource_type}: "
                f"unapproved controls {sorted(set(rule) - allowed_rule_keys)!r}"
            )
        for key in ("kinds", "skus"):
            allowed_string_list(rule[key], f"policy.resources.{resource_type}.{key}")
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
    del product
    findings: list[Finding] = []
    expected = product_rule["prefix"].casefold()
    other_prefixes = {
        require_string(rule["prefix"], f"policy.products.{name}.prefix").casefold()
        for name, rule in all_products.items()
        if rule is not product_rule
    }
    explicit = []
    for key in ("ownership_marker", "resource_prefix"):
        if key in resource:
            explicit.append((f"{path}.{key}", str(resource[key]).casefold()))
    tags = resource.get("tags")
    if isinstance(tags, dict):
        for key, value in tags.items():
            if (
                "prefix" in str(key).casefold()
                or "marker" in str(key).casefold()
                or "ownership" in str(key).casefold()
            ):
                explicit.append((f"{path}.tags.{key}", str(value).casefold()))
    name = resource.get("name")
    if isinstance(name, str):
        marker = name.casefold()
        if marker.startswith("ap-") or any(
            marker.startswith(prefix) for prefix in other_prefixes
        ):
            findings.append(
                Finding(
                    "legacy_or_wrong_prefix",
                    f"{path}.name",
                    f"resource name uses a forbidden product prefix: {name!r}",
                )
            )
    for field_path, value in explicit:
        if value.startswith("ap-"):
            findings.append(
                Finding(
                    "legacy_prefix",
                    field_path,
                    "legacy ap- prefix is forbidden",
                )
            )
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
    if inventory.get("schema_version") != 1:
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
            if network.get(key) != 0:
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
        item.casefold() for item in policy["forbidden_capacity_properties"]
    }
    seen_identity_packages: dict[str, set[str]] = {}
    products = require_dict(policy["products"], "policy.products")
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
        }
        if set(raw) - allowed_keys:
            findings.append(
                Finding(
                    "resource_keys",
                    path,
                    f"unapproved resource fields: {sorted(set(raw) - allowed_keys)!r}",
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
        if rule["kinds"] and canonical_scalar(kind) not in {
            canonical_scalar(item) for item in rule["kinds"]
        }:
            findings.append(
                Finding(
                    "resource_kind",
                    f"{path}.kind",
                    f"kind {kind!r} is not allowlisted for {resource_type}",
                )
            )
        sku_value = raw.get("sku")
        if isinstance(sku_value, dict):
            sku_value = sku_value.get("name")
        if rule["skus"]:
            if canonical_scalar(sku_value) not in {
                canonical_scalar(item) for item in rule["skus"]
            }:
                findings.append(
                    Finding(
                        "resource_sku",
                        f"{path}.sku",
                        f"SKU {sku_value!r} is not allowlisted for {resource_type}",
                    )
                )
        elif sku_value is not None:
            findings.append(
                Finding(
                    "resource_sku",
                    f"{path}.sku",
                    f"SKU must be omitted for {resource_type}",
                )
            )
        if raw.get("lifecycle", "new") not in {"new", "existing"}:
            findings.append(
                Finding(
                    "resource_lifecycle",
                    f"{path}.lifecycle",
                    "lifecycle must be new or existing",
                )
            )
        if raw.get("lifecycle") == "existing":
            if raw.get("approved_existing_dependency") is not True:
                findings.append(
                    Finding(
                        "existing_dependency",
                        f"{path}.approved_existing_dependency",
                        "an existing dependency requires explicit approval",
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
        for child_path, key, value in walk(properties, f"{path}.properties"):
            normalized = str(key).casefold().replace("_", "").replace("-", "")
            if (
                normalized in {
                    item.casefold().replace("_", "").replace("-", "")
                    for item in forbidden_properties
                }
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
            "disableLocalAuth": "disable_local_auth",
            "publicNetworkAccess": "public_network_access",
        }
        for property_name, rule_name in required.items():
            expected = rule.get(rule_name)
            if expected is None:
                continue
            actual = lookup_ci(properties, property_name)
            if actual is None or actual != expected:
                findings.append(
                    Finding(
                        "endpoint_policy",
                        f"{path}.properties.{property_name}",
                        f"must equal {expected!r}",
                    )
                )
        if rule.get("requires_identity"):
            identity_ref = raw.get("identity_ref")
            principal = (
                principals.get(identity_ref)
                if isinstance(identity_ref, str)
                else None
            )
            if principal is None:
                findings.append(
                    Finding(
                        "identity_reference",
                        f"{path}.identity_ref",
                        "resource requires an approved package identity",
                    )
                )
            elif principal["package"] != package:
                findings.append(
                    Finding(
                        "identity_boundary",
                        f"{path}.identity_ref",
                        "resource identity belongs to a different package",
                    )
                )
            if isinstance(identity_ref, str) and principal is not None:
                seen_identity_packages.setdefault(identity_ref, set()).add(package)
        findings.extend(
            prefix_findings(
                inventory["product"],
                product_rule,
                products,
                raw,
                path,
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
        if principal_id in principals:
            findings.append(
                Finding(
                    "duplicate_principal",
                    f"{path}.id",
                    f"duplicate principal ID {principal_id!r}",
                )
            )
        principals[principal_id] = value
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
            or value["scope_class"] in {"tenant", "management_group"}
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
        principal = (
            principals.get(value["identity_ref"])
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
        if value["stored_secret"] is not False:
            findings.append(
                Finding(
                    "stored_secret",
                    f"{path}.stored_secret",
                    "stored connection secrets are forbidden",
                )
            )
        if value["tls"] not in {"TLS1_2", "TLS1_3", "1.2", "1.3"}:
            findings.append(
                Finding(
                    "tls",
                    f"{path}.tls",
                    "TLS 1.2 or newer is required",
                )
            )
        if value["public_endpoint"] is True and value["authorized"] is not True:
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
            value.casefold().replace("_", "").replace("-", "")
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
            for child_path, key, value in walk(record, path):
                normalized = str(key).casefold().replace("_", "").replace("-", "")
                if normalized in forbidden and is_active(value):
                    findings.append(
                        Finding(
                            "forbidden_knowledge",
                            child_path,
                            f"{key} is forbidden in runtime development input",
                        )
                    )
                if isinstance(value, str) and any(
                    marker in value.casefold()
                    for marker in ("holdout", "synthetic", "canned card")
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
    findings = evaluate(
        load_json(inventory_path),
        load_json(policy_path),
    )
    output = {
        "ok": not findings,
        "inventory_sha256": sha256_file(inventory_path),
        "policy_sha256": sha256_file(policy_path),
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
