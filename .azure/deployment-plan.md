# Azure Deployment Plan

> **Status:** Deployed

Generated: 2026-12-18
Revalidated: 2026-12-19

## 1. Project Overview

**Goal:** Deploy a real, identity-only Herald and Augur Azure Functions
runtime that accepts resource-change events, sanitizes and archives them,
creates Augur review drafts, and exposes scope-controlled Hands execution.

**Path:** Add components to the existing Herald and Augur repositories.

## 2. Requirements

| Attribute | Value |
|-----------|-------|
| Classification | Development |
| Scale | Small |
| Budget | Cost-optimized |
| Subscription | `case35-corp-dev` (the established target) |
| Location | `eastus2` (the established target) |
| Resource group | `rg-monitoring-autopilot-runtime` |

The operator explicitly approved autonomous preparation and deployment in
the current task. No production data, tenant identity, DNS, or public-release
cutover is part of this deployment.

## 3. Components

| Component | Type | Technology | Path |
|-----------|------|------------|------|
| Herald FeedController | Function worker | .NET 10 isolated | `src/FeedController` in `tinodo/herald` |
| Herald Sanitizer | Function worker | .NET 10 isolated | `src/Sanitizer` in `tinodo/herald` |
| Herald Archive | Function worker | .NET 10 isolated | `src/Archive` in `tinodo/herald` |
| Augur Brain | Function worker | .NET 10 isolated | `src/Brain` |
| Augur Hands | Function worker | .NET 10 isolated | `src/Hands` |
| Augur ScopeController | Function worker | .NET 10 isolated | `src/ScopeController` |
| Augur Librarian | Function worker | .NET 10 isolated | `src/Librarian` |
| Augur Registrar | Function worker | .NET 10 isolated | `src/Registrar` |

## 4. Recipe Selection

**Selected:** Bicep plus Azure CLI package deployment.

**Rationale:** The runtime consists of eight .NET isolated Function apps with
one coordinated storage, identity, Event Grid, and observability boundary.
Flex Consumption provides scale-to-zero development economics, while Bicep
keeps the cross-product infrastructure reproducible.

## 5. Architecture

**Stack:** Azure Functions Flex Consumption and Azure Storage queues/blobs.

| Component | Azure Service | SKU |
|-----------|---------------|-----|
| Function hosts | Eight Linux Function Apps on eight plans | Flex Consumption FC1 |
| Host and application state | Two StorageV2 accounts | Standard LRS |
| Private runtime network | One VNet, delegated Flex subnet, private endpoint subnet, and NSG | 10.220.0.0/16 |
| Storage private connectivity | Six private endpoints and three private DNS zones | Blob, queue, and table for Herald and Augur |
| Resource-change intake | Event Grid system topic to native Function trigger | Standard |
| Runtime identities | Two user-assigned managed identities | Standard |
| Telemetry | Application Insights and Log Analytics | Workspace-based; 0.5 GB/day cap |

Application and host storage use Microsoft Entra ID. Shared storage keys,
public Blob access, storage public network access, and publishing credentials
are disabled. Storage endpoints are reachable only from the delegated Function
subnet through blob, queue, and table private endpoints and private DNS. Herald
may send only queue messages to Augur. Hands execution defaults to disabled.

## 6. Provisioning Limit Checklist

| Resource Type | Number to Deploy | Total After Deployment | Limit / Capacity | Evidence |
|---------------|------------------|------------------------|------------------|----------|
| Microsoft.Storage/storageAccounts | 2 | 2 | 250 per region | `azure-quotas` reported 250 limit, 0 usage in `eastus2` |
| Microsoft.Network/privateEndpoints | 6 | 6 | Regional deployment capacity | Bicep template validate and resource-ID what-if pass |
| Microsoft.Network/virtualNetworks | 1 | 1 | Regional deployment capacity | Bicep template validate and resource-ID what-if pass |
| Microsoft.Web/serverfarms (`FC1`) | 8 | 8 | Region available; one site per plan | Azure CLI Flex Consumption location inventory includes `eastus2`; Bicep what-if passes |
| Microsoft.Web/sites | 8 | 8 | Region available | Azure CLI Flex Consumption location inventory includes `eastus2`; Bicep what-if passes |
| Microsoft.EventGrid/systemTopics | 1 | 1 | 500 event subscriptions per topic | One subscription planned; Azure quota CLI unsupported; Microsoft Learn Event Grid limits used |
| Microsoft.ManagedIdentity/userAssignedIdentities | 2 | 2 | Control-plane resource | ARM/Bicep preflight succeeds |
| Microsoft.OperationalInsights/workspaces | 1 | 1 | Control-plane resource | ARM/Bicep preflight succeeds |
| Microsoft.Insights/components | 2 | 2 | Workspace-backed control-plane resource | ARM/Bicep preflight succeeds |

**Status:** All planned resources are within the available regional capacity.

## 7. Execution Checklist

### Planning

- [x] Analyze both existing repositories
- [x] Establish development classification and cost-optimized budget
- [x] Reuse the explicitly confirmed subscription and region
- [x] Validate resource inventory and regional capacity
- [x] Select the Bicep recipe
- [x] Record the architecture
- [x] User approved autonomous execution

### Execution

- [x] Implement the Herald runtime vertical slice
- [x] Implement the Augur runtime vertical slice
- [x] Create coordinated Bicep infrastructure
- [x] Apply identity-only, least-privilege configuration
- [x] Verify the app packages build and pass focused tests
- [x] Mark this plan Ready for Validation

### Validation

- [x] Re-run the `azure-validate` workflow after Flex and Event Grid corrections
- [x] Record the corrected command-level validation proof
- [x] Set status to Validated
  - [x] Run core validation: Azure CLI, authentication, Bicep build,
        template validation, and what-if
  - [x] Lint both runtime templates
  - [x] Validate applicable Azure Policy assignments and preflight the
        proposed resources

### Deployment

- [x] Deploy the validated Bicep template
- [x] Deploy all eight exact application packages
- [x] Verify host state and generated function metadata
- [x] Verify one live Herald-to-Augur event
- [x] Set status to Deployed

## Role Assignment Verification

- **Status:** Verified
- **Identities checked:** Herald runtime and Augur runtime user-assigned
  identities
- **Roles confirmed:** Each identity has Storage Blob Data Owner, Storage
  Queue Data Contributor, and Storage Table Data Contributor on its host
  storage account; Herald additionally has Storage Queue Data Message Sender
  on Augur storage for fan-out; each identity has Monitoring Metrics Publisher
  on its Application Insights component. Event Grid uses its native Azure
  Function handler integration, so no storage-level Event Grid sender role is
  granted.
- **Least privilege:** All data-plane roles are scoped to the exact storage or
  Application Insights resource. The monitoring-management role is not
  granted while Hands remains disabled.

## Deployment Corrections

- Flex Consumption enforces one Function App per plan. The topology is now
  eight FC1 plans, one for each worker.
- The tenant policy requires private Storage connectivity. Both accounts now
  set public network access to `Disabled`, deny public ACLs, and expose blob,
  queue, and table endpoints through private endpoints and DNS. All eight
  Function apps are integrated with the delegated Flex subnet.
- Event Grid delivery now targets the native `ResourceGroupEventGrid` Function
  trigger in a second Bicep phase. This avoids a public Storage endpoint while
  preserving Event Grid validation and retries. The FeedController app accepts
  inbound Event Grid traffic only from the `AzureEventGrid` service tag.

## 8. Validation Proof

The `azure-validate` workflow must populate this section before the plan can be
marked Validated.

| Check | Command Run | Result | Timestamp |
|-------|-------------|--------|-----------|
| Herald tests | `dotnet test Herald.slnx -c Release --no-restore` | Pass: 14/14 | 2026-12-19T02:17:01+01:00 |
| Augur tests | `dotnet test Augur.slnx -c Release --no-restore` | Pass: 23/23 | 2026-12-19T02:17:01+01:00 |
| Repository build policies | `python tools/ci/check_build.py` in both repositories | Pass in Herald and Augur | 2026-12-19T02:17:01+01:00 |
| Private-network core validation | `validate-deployment.ps1 -Scope group -ResourceGroup rg-monitoring-autopilot-runtime -Template iac/runtime/main.bicep` | Pass: group validate and policy evaluation succeed | 2026-12-19T01:28:22+01:00 |
| Destructive-change gate | `az deployment group what-if --result-format ResourceIdOnly` | Pass: 0 create, 101 deploy, 0 delete | 2026-12-19T01:28:22+01:00 |
| Bicep compile and lint | `az bicep build` and `az bicep lint` on `main.bicep` and `event-grid.bicep` | Pass; no diagnostics | 2026-12-19T01:28:22+01:00 |
| Runtime infrastructure contract | `python -m unittest tests.build.test_runtime_iac` | Pass: 5/5 | 2026-12-19T01:28:22+01:00 |
| Native Event Grid trigger tests | `dotnet test Herald.slnx -c Release --no-restore` | Pass: 14/14; generated metadata contains `eventGridTrigger` | 2026-12-19T01:28:22+01:00 |
| Azure Policy | Inherited assignment/state review plus ARM group validation | Pass for deployment: storage public access is disabled; all observed deny-effect noncompliance assignments are `DoNotEnforce`; public-endpoint checks are exempt or compliant; no network findings exist for new resources | 2026-12-19T01:03:45+01:00 |
| Storage quota | `check-quota.ps1 -ResourceProvider Microsoft.Storage -Region eastus2` | Pass: 0 of 250 storage accounts used | 2026-12-19T00:18:18+01:00 |
| Flex region capacity | `az functionapp list-flexconsumption-locations` | Pass: `eastus2` is available | 2026-12-19T00:18:18+01:00 |

**Validated by:** `azure-validate`

**Validation timestamp:** 2026-12-19T01:28:22+01:00

## 9. Deployment Verification

| Check | Result |
|-------|--------|
| Main infrastructure | Final incremental deployments succeeded with zero resource deletions; VNet, private DNS, six approved private endpoints, and all eight Flex integrations are `Succeeded` |
| Storage isolation | Both accounts report `publicNetworkAccess: Disabled`, `defaultAction: Deny`, `bypass: None`, `allowSharedKeyAccess: false`, and OAuth default enabled |
| Function packages | 8/8 exact Release packages deployed; 12/12 generated functions loaded with `dotnet-isolated`; no `AccountKey` or SAS-style connection values exist in any app setting |
| Event Grid subscription | `runtime-resource-changes` is `Succeeded`; destination is `func-herald-feed-ci2ccwza/functions/ResourceGroupEventGrid`; FeedController permits inbound Event Grid traffic from the `AzureEventGrid` service tag and denies other main-site traffic |
| Live delivery | 10 published and 10 matched events; 10 eventual successes, 0 publish failures, 0 unmatched, 0 dropped, 0 dead-lettered. Eight initial delivery attempts failed on a UTC timestamp serialization defect, were fixed, and redelivered successfully |
| Herald path | FeedController, Sanitizer, and Archive executions all succeeded; Storage `PutBlob` metrics recorded 19 successful writes in the verification window; Archive enqueued `herald-events` successfully |
| Augur path | Brain and Registrar executions succeeded; live trace logged persisted drafts; authenticated draft read returned `draft:d711aeeee48c89de9be37bce26ef6b62982c9c2f` version 1 with status `awaiting_approval` |
| Safety gate | Hands returned HTTP 403 with `execution is disabled`; no Monitoring Contributor role is granted |
| Live RBAC | Exact expected scopes verified for 9 data/telemetry role assignments; obsolete Event Grid queue-sender role removed; Event Grid topic identity is `None` |

| Package | SHA-256 |
|---------|---------|
| FeedController | `712717578ACC5C7E7C99580AB15762301BB6B238D53598DF3F5E9C53B18E8216` |
| Sanitizer | `F52D93E60F132F478CAF37D69DEC0B6433E4316D65A8A2626EA4BC14E932A9D9` |
| Archive | `2E61D91EFF4A23B1A0BBB2A88324C1979569A4B003D87003C778E1740C2E4604` |
| Brain | `A3E937CFEE371CA3E48105E2B71009ED08A1F78CE36CB4D0F8A1283457E042BF` |
| Hands | `31129C4CFD46CCA4CEED4DF99D3273CFB6B6026821C40B6D0E2411503C2E17D2` |
| ScopeController | `6481869459961998ACAC8A2FFB8085A94A9429129E1C4A7680B663B27949AD92` |
| Librarian | `0870FDB567FD4401D0652970B62555E4CF5D2ABC8E0061DD1F799AE5527B408C` |
| Registrar | `0096C91BD7E3D56D22FCE7FA0CFA568999A346B62CECDDFB1C448A70D2C1D18F` |

**Deployed by:** `azure-deploy`

**Deployment verification timestamp:** 2026-12-19T02:17:01+01:00

## 10. Files

| File | Purpose | Status |
|------|---------|--------|
| `.azure/deployment-plan.md` | Deployment source of truth | Deployed |
| `iac/runtime/main.bicep` | Coordinated runtime infrastructure | Deployed |
| `iac/runtime/event-grid.bicep` | Event Grid to native Function target | Deployed |
| `tests/build/test_runtime_iac.py` | Cross-product infrastructure contract | Complete |

## 11. Outcome

The eight-worker Herald-to-Augur development runtime is deployed, running, and
live-verified through an authenticated draft read. The GitHub Pages
documentation remains documentation only.
