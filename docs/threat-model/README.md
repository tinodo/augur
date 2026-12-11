# WP-002 development trust and data-flow model

This document and the policy checker cover offline development conformance. They do not authorize an Azure action, prove a live target, or approve a gate.

## Boundaries

| Flow | Producer | Data and trust boundary | Consumer | Primary failure |
|---|---|---|---|---|
| Contract facts | Herald public contract bundle | Versioned, hash-pinned, bounded public facts | Augur core and worker boundaries | Modified or unversioned contract |
| Resource facts | Bounded provider metadata and admitted inventory | Factual type, signal, location and effective-policy data | Brain and generic primitives | Static kind-to-alert mapping or preset threshold |
| Draft cards | Brain | Reviewable candidate data; not executable authorization | Registrar | Held-out or synthetic data becomes runtime knowledge |
| Admission | Owner ticket and independently verified evidence | Exact package, scope, commit, digest, expiry and operation | Hands or repository action | Stale approval, broad scope or mismatched artifact |
| Deployment | Approved GitHub workflow and local resolved inventory | Exact commit, template digest and parameter digest | Azure identity and target | Untrusted step, unpinned module or unexpected SKU |
| Telemetry | Managed identity on app or host | Authenticated public HTTPS without local auth fallback | Log Analytics | Secret, key, SAS or TLS downgrade |

## Threat register

| ID | Threat | Owner | Preventive control | WP-002 falsifying evidence |
|---|---|---|---|---|
| TM-01 | Private endpoint, virtual network, AMPLS, NAT, firewall or DNS resources enter the development-public inventory. | Deployment owner | Exact resource-type deny/allow list and zero network metrics. | Every prohibited network family fails. |
| TM-02 | Provisioned AI, dedicated agents or always-ready capacity creates standing cost. | Platform owner | Provider-specific SKU paths and exact SKU shape allowlists, plus forbidden active capacity fields. | Provisioned/dedicated/always-ready inputs fail; the documented Flex Consumption `FC1`/`FlexConsumption`/`reserved: true` shape passes. |
| TM-03 | A broad, unapproved or cross-package principal gains runtime authority. | Identity owner | Managed identity only, explicit approval, package match and bounded scope class. | New principal, subscription mutation scope, wildcard and identity reuse fail. |
| TM-04 | A key, connection string, SAS, anonymous blob path, lookalike field name or local-auth fallback bypasses Entra identity. | Service owner | Provider-effective settings, printable-ASCII field matching, recursive credential-name denial, exact managed host-storage selectors, credential-free connection/app-setting records, TLS token allowlists and anonymous blob denial. | Stored or embedded credentials, Unicode field aliases, unapproved host-storage service selectors, shared key, public blob access and TLS downgrade fail. |
| TM-05 | A static resource-kind-to-alert mapping or preset threshold becomes model policy. | Brain owner | Factual catalog allowlist and explicit forbidden knowledge properties. | Mapping, threshold, canned card and holdout/synthetic evidence fail. |
| TM-06 | An untrusted or unevaluated deployment step/module executes. | Release owner | Exact allowed step names, approved module name/version/digest triples. | Unknown module and untrusted step fail. |
| TM-07 | The legacy `ap-` or the other product's prefix imports ownership into the wrong boundary. | Product owner | Product-specific marker validation and explicit package identity checks. | `ap-` and cross-product markers fail; `augur-` or `herald-` passes in its own product. |
| TM-08 | The environment or network profile is absent or silently changes to production. | Environment owner | Exact required environment/profile match and complete zero-metric object. | Missing and production inputs fail. |
| TM-09 | A worktree attributes or policy mismatch changes the bytes being approved. | Verification owner | WP-001 exact Git materialization and WP-002 resolved-inventory digest binding. | Policy drift and unresolved/unknown inventory fields fail. |

## Policy operation

Run the checker only on a fully resolved deployment inventory and merged configuration:

```text
python tools\conformance\check_conformance.py \
  --policy config\development\conformance-policy.json \
  --inventory <approved-resolved-inventory.json>
```

The command emits a JSON report. Exit code `0` means every evaluated invariant passed; `1` means one or more structured denials; `2` means malformed or unreadable input. Later workflows must copy this checker and its policy independently into Herald. They must not infer trust from another repository's result.

## Required inventory shape

The input must include exactly one schema and plan version, selected product, `development` environment, `development_public` profile, the exact zero network metrics, and arrays for resources, modules, principals, connections, factual knowledge records and deployment steps. Unknown root, resource and principal fields fail instead of being silently ignored.

Resource `lifecycle` may be `new` or `existing`. An `existing` item also requires `approved_existing_dependency: true` but must still use an allowlisted type and SKU. A module cannot self-approve: its name, version and SHA-256 must occur in the policy.

Machine-readable keys and values must use printable ASCII so Unicode case aliases cannot impersonate provider controls. Provider controls are evaluated at their effective property paths, not at any recursively matching key, and credential markers are decoded and applied across properties, tags, metadata, identifiers, knowledge and deployment records. Function app-setting names must be trimmed and unique; `:` and `__` hierarchy separators are normalized before host storage is restricted to the exact approved account, credential, identity and Blob endpoint selectors. ARM references use resource-group-scoped provider paths with validated ancestor instances. HTTPS connection targets reject percent encoding, credentials, user information, explicit ports, controls, whitespace, traversal and IP-literal or invalid DNS hosts. Deployment storage and Event Grid delivery/dead-letter objects use exact provider field sets, Storage children inherit their approved account's exposure, and child resources must resolve to an approved same-package parent. The policy fixes Storage's `TLS1_2` minimum, Log Analytics and Application Insights separate ingestion/query access controls, Function `siteConfig.minTlsVersion`, `httpsOnly` and managed-identity host settings, Flex plan `FC1`/`FlexConsumption`/`reserved: true`, and private blob container access. Summary and effective SKUs must be identical and appear at the policy path.

## Limits

The policy proves only offline conformance of the supplied resolved inventory. It does not inspect a live subscription, prove effective Azure Policy, grant or revoke RBAC, compile Bicep, authorize a deployment, or confirm actual runtime behavior. It also treats JSON policy and inventory bytes as one immutable input generation: its hashes identify the exact bytes parsed. Those live checks remain separately gated evidence packages.
