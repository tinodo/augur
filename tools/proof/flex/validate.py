#!/usr/bin/env python3
"""Validate the Augur WP-010 Flex invocation proof."""

from __future__ import annotations

import argparse
import json
import re
import os
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[3]
PROOF = ROOT / "tools/proof/flex"
PROJECT = PROOF / "Augur.FlexProof.csproj"
TEST_PROJECT = (
    ROOT
    / "tests/proof/flex/Augur.FlexProof.Tests"
    / "Augur.FlexProof.Tests.csproj"
)
IAC = ROOT / "iac/proof/flex"
QUEUE_NAME = "flex-proof-invocations"
PROBE_IMAGE = (
    "mcr.microsoft.com/azure-cli@sha256:"
    "fc2ba105c07d67414ed306c4c13acddddcd3af2b73d1fd7af42fe48681e6278e"
)
PROOF_PACKAGES = {
    "Microsoft.ApplicationInsights.WorkerService": "2.23.0",
    "Microsoft.Azure.Functions.Worker": "2.52.0",
    "Microsoft.Azure.Functions.Worker.ApplicationInsights": "2.50.0",
    "Microsoft.Azure.Functions.Worker.Extensions.Storage.Queues": "5.5.6",
    "Microsoft.Azure.Functions.Worker.Sdk": "2.1.0",
    "Microsoft.Extensions.Hosting": "11.0.1",
}
TEST_PACKAGES = {
    "Microsoft.NET.Test.Sdk",
    "coverlet.collector",
    "xunit",
    "xunit.runner.visualstudio",
}
EXPECTED_MODULES = {
    "br/public:avm/res/insights/component:0.6.0",
    "br/public:avm/res/storage/storage-account:0.8.3",
    "br/public:avm/res/web/site:0.15.1",
}
EXPECTED_PARAMETERS = {
    "location": "eastus2",
    "runtimeIdentityName": "uami-tinodo-augur-flex-runtime-010",
    "storageAccountName": "stinodoaugurp0101044bc",
    "functionAppName": "tinodo-augur-flex-proof-010-1044bc",
    "appServicePlanName": "asp-tinodo-augur-proof-010",
    "applicationInsightsName": "appi-tinodo-augur-proof-010",
    "logAnalyticsName": "log-tinodo-monitoring-proof-010",
    "virtualNetworkName": "vnet-tinodo-monitoring-flex-proof-010",
    "flexSubnetName": "snet-flex-app",
    "privateEndpointSubnetName": "snet-private-endpoints",
    "probeSubnetName": "snet-private-probe",
    "blobPrivateDnsZoneName": "privatelink.blob.core.windows.net",
    "queuePrivateDnsZoneName": "privatelink.queue.core.windows.net",
}
EXPECTED_INVENTORY = {
    "schemaVersion": 2,
    "scope": "resourceGroup",
    "product": "augur",
    "functionName": "tinodo-augur-flex-proof-010-1044bc",
    "queueName": QUEUE_NAME,
    "identityMode": "existingUserAssigned",
    "networkMode": "sharedPrivateNetwork",
    "sharedNetworkOwner": "herald",
    "privateEndpointServices": ["blob", "queue"],
    "probe": {
        "image": PROBE_IMAGE,
        "mode": "oneShotAci",
        "outbound": "natGateway",
    },
    "modules": {module: 1 for module in EXPECTED_MODULES},
    "rawResourceTypes": {
        "Microsoft.Authorization/roleAssignments": 3,
        "Microsoft.Web/serverfarms": 1,
    },
}


def read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def validate_project() -> list[str]:
    problems: list[str] = []
    for path in (PROJECT, TEST_PROJECT):
        if not path.is_file():
            problems.append(f"{path}: project is missing")
            return problems
    try:
        project = ET.parse(PROJECT).getroot()
        test_project = ET.parse(TEST_PROJECT).getroot()
        package_root = ET.parse(
            PROOF / "Directory.Packages.props"
        ).getroot()
    except ET.ParseError as error:
        return [f"proof project XML is invalid: {error}"]
    values = {
        element.tag: (element.text or "").strip()
        for element in project.iter()
    }
    shared = ET.parse(ROOT / "Directory.Build.props").getroot()
    target_framework = values.get("TargetFramework") or shared.findtext(
        "./PropertyGroup/TargetFramework"
    )
    if target_framework != "net10.0":
        problems.append("proof project does not inherit net10.0")
    if values.get("AzureFunctionsVersion") != "v4":
        problems.append("proof project is not Azure Functions v4")
    if values.get("FunctionsWorkerRuntime") != "dotnet-isolated":
        problems.append("proof project is not dotnet-isolated")
    proof_references = {
        item.attrib.get("Include")
        for item in project.iter("PackageReference")
    }
    if proof_references != set(PROOF_PACKAGES):
        problems.append("proof package references differ from the review")
    if any(
        "Version" in item.attrib or "VersionOverride" in item.attrib
        for item in project.iter("PackageReference")
    ):
        problems.append("proof package reference overrides a central pin")
    if project.findall(".//ProjectReference"):
        problems.append("proof project has a project reference")
    if any(
        project.findall(f".//{tag}")
        for tag in ("Target", "UsingTask", "Import", "ImportGroup", "Sdk")
    ):
        problems.append("proof project contains executable MSBuild authoring")
    versions = {
        item.attrib["Include"]: item.attrib["Version"]
        for item in package_root.iter("PackageVersion")
        if "Include" in item.attrib and "Version" in item.attrib
    }
    if versions != PROOF_PACKAGES:
        problems.append("proof central package pins differ")
    if package_root.findtext(
        "./PropertyGroup/CentralPackageVersionOverrideEnabled"
    ) != "false":
        problems.append("proof package overrides are enabled")
    test_references = {
        item.attrib.get("Include")
        for item in test_project.iter("PackageReference")
    }
    if test_references != TEST_PACKAGES:
        problems.append("proof test package references differ")
    project_references = test_project.findall(".//ProjectReference")
    if len(project_references) != 1:
        problems.append("proof test project reference is not exact")
    elif (
        project_references[0].attrib.get("Include")
        != "../../../../tools/proof/flex/Augur.FlexProof.csproj"
    ):
        problems.append("proof test references the wrong project")
    if (PROOF / "local.settings.json").exists():
        problems.append("proof local settings are committed")
    return problems


def validate_locks() -> list[str]:
    problems: list[str] = []
    for path in (
        PROOF / "packages.lock.json",
        TEST_PROJECT.parent / "packages.lock.json",
    ):
        try:
            document = read_json(path)
        except (
            OSError,
            UnicodeDecodeError,
            json.JSONDecodeError,
        ) as error:
            problems.append(f"{path}: invalid package lock: {error}")
            continue
        for framework in document.get("dependencies", {}).values():
            for package, details in framework.items():
                if not isinstance(details, dict):
                    problems.append(f"{path}: {package} is not an object")
                elif (
                    details.get("type") != "Project"
                    and not details.get("contentHash")
                ):
                    problems.append(f"{path}: {package} lacks a content hash")
    return problems


def validate_source() -> list[str]:
    problems: list[str] = []
    function_text = (
        PROOF / "SyntheticInvocationFunction.cs"
    ).read_text(encoding="utf-8")
    parser_text = (PROOF / "ProofInvocation.cs").read_text(
        encoding="utf-8"
    )
    program_text = (PROOF / "Program.cs").read_text(
        encoding="utf-8"
    )
    required_function_fragments = (
        '[Function("AugurFlexProof")]',
        f'"{QUEUE_NAME}"',
        'Connection = "AzureWebJobsStorage"',
        'Environment.GetEnvironmentVariable("PROOF_COMMIT")',
        'Environment.GetEnvironmentVariable("PROOF_PACKAGE_SHA256")',
        "FlexProofInvoked",
    )
    if not all(
        fragment in function_text for fragment in required_function_fragments
    ):
        problems.append("queue function shape differs from the proof")
    if "HttpTrigger" in function_text or "http" in function_text.casefold():
        problems.append("proof includes an HTTP trigger")
    if (
        'ExpectedProduct = "augur"' not in parser_text
        or "value.Length > 128" not in parser_text
        or "char.IsAsciiLetterOrDigit" not in parser_text
    ):
        problems.append("synthetic invocation parser is not bounded")
    if (
        "AddApplicationInsightsTelemetryWorkerService" not in program_text
        or "ConfigureFunctionsApplicationInsights" not in program_text
        or "LoggerFilterOptions" not in program_text
        or "ApplicationInsightsLoggerProvider" not in program_text
        or "options.Rules.Remove(toRemove)" not in program_text
    ):
        problems.append("proof does not publish worker telemetry")
    combined = "\n".join(
        path.read_text(encoding="utf-8")
        for path in PROOF.rglob("*")
        if path.is_file() and path.suffix in {".cs", ".json", ".csproj"}
        and "bin" not in path.parts
        and "obj" not in path.parts
    )
    if re.search(
        r"(?i)(accountkey|sharedaccesssignature|clientsecret|"
        r"clientcertificate|connectionstring)",
        combined,
    ):
        problems.append("proof source contains a secret-like setting")
    try:
        host = read_json(PROOF / "host.json")
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        return [*problems, f"proof host.json is invalid: {error}"]
    queues = host.get("extensions", {}).get("queues", {})
    sampling = (
        host.get("logging", {})
        .get("applicationInsights", {})
        .get("samplingSettings", {})
    )
    log_levels = host.get("logging", {}).get("logLevel", {})
    if host.get("version") != "2.0" or queues != {
        "batchSize": 1,
        "maxDequeueCount": 1,
        "newBatchThreshold": 0,
        "messageEncoding": "none",
    }:
        problems.append("proof host queue bounds differ")
    if sampling.get("isEnabled") is not False:
        problems.append("proof telemetry sampling is enabled")
    if log_levels != {
        "default": "Warning",
        "Function": "Information",
        "Host.Results": "Information",
    }:
        problems.append("proof host log levels differ")
    return problems


def validate_tooling() -> list[str]:
    problems: list[str] = []
    scripts = ("package.py", "live_probe.py", "cleanup.py")
    contents: dict[str, str] = {}
    for name in scripts:
        path = PROOF / name
        try:
            text = path.read_text(encoding="utf-8")
            compile(text, str(path), "exec")
        except (OSError, UnicodeDecodeError, SyntaxError) as error:
            problems.append(f"{path}: invalid proof tool: {error}")
            continue
        contents[name] = text
    package_text = contents.get("package.py", "")
    probe_text = contents.get("live_probe.py", "")
    cleanup_text = contents.get("cleanup.py", "")
    if (
        "FIXED_TIMESTAMP" not in package_text
        or "archive.namelist() == sorted(archive.namelist())"
        not in package_text
    ):
        problems.append("proof package helper is not deterministic")
    if (
        "unauthorized_status" not in probe_text
        or "rejected_status not in {401, 403}" not in probe_text
        or "workerTraceCount" not in probe_text
        or "requestCount" not in probe_text
        or '"container",\n                    "create"' not in probe_text
        or PROBE_IMAGE.rsplit(":", 1)[1] not in probe_text
        or '"--file"' not in probe_text
        or '"apiVersion": PROBE_API_VERSION' not in probe_text
        or '"type": "Microsoft.ContainerInstance/containerGroups"' not in probe_text
        or '"userAssignedIdentities"' not in probe_text
        or '"--client-id"' not in probe_text
        or '"subnetIds": [{"id": subnet_id}]' not in probe_text
        or '"--assign-identity"' in probe_text
        or '"--command-line"' in probe_text
        or '"--tags"' in probe_text
        or '"--include-inherited"' in probe_text
        or '"--fill-principal-name"' in probe_text
        or "NETWORK_SECURITY_GROUP_NAME" not in probe_text
        or "networkSecurityGroup" not in probe_text
        or "delete_probe_resource" not in probe_text
        or "ProbeAcceptedError" not in probe_text
        or "probeContainerDeleted" not in probe_text
        or "refresh_github_oidc_login" not in probe_text
        or "ACTIONS_ID_TOKEN_REQUEST_URL" not in probe_text
        or "OIDC_REFRESH_ATTEMPT_INTERVAL" not in probe_text
        or "isinstance(document, list)" not in probe_text
        or "join kind=inner worker on OperationId" not in probe_text
        or "parse_operation_ids" not in probe_text
        or '"operationIds": operation_ids' not in probe_text
        or '"probeStartedAt": probe_started_at.isoformat()' not in probe_text
        or "--assignee-object-id" not in probe_text
        or 'identity.get("clientId") == deployment_client_id' not in probe_text
    ):
        problems.append("live probe lacks rejection and telemetry assertions")
    if (
        '["resource", "delete", "--ids"' not in cleanup_text
        or "refusing to delete unowned resource" not in cleanup_text
        or "identityRetained" not in cleanup_text
        or "deletedRoleAssignments" not in cleanup_text
        or "alreadyAbsent" not in cleanup_text
        or "PROBE_CONTAINER_GROUP_NAME" not in cleanup_text
        or "BLOB_PRIVATE_ENDPOINT_NAME" not in cleanup_text
        or "QUEUE_PRIVATE_ENDPOINT_NAME" not in cleanup_text
        or "sharedNetworkRetained" not in cleanup_text
        or 'identity.get("clientId") == deployment_client_id' not in cleanup_text
        or "outside proof scopes" not in cleanup_text
    ):
        problems.append("cleanup is not bound to exact owned resources")
    for name in ("owner_setup.ps1", "owner_teardown.ps1"):
        path = PROOF / name
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as error:
            problems.append(f"{path}: invalid owner tool: {error}")
            continue
        if (
            "rg-monitoring-autopilot-proof" not in text
            or "environment:deploy" not in text
            and name == "owner_setup.ps1"
        ):
            problems.append(f"{path}: owner tool is not bound to the proof")
        if name == "owner_setup.ps1" and (
            "required_reviewers" not in text
            or "deployment-branch-policies" not in text
            or "Storage Queue Data Message Sender" not in text
            or "does not contain exactly the OIDC secrets" not in text
            or "ExpectedRuntimeRoles" not in text
        ):
            problems.append(f"{path}: owner setup does not gate the environment")
        if name == "owner_teardown.ps1" and (
            "preflight" not in text
            or "unexpected direct role assignments" not in text
            or "unexpected secrets" not in text
            or "Storage Queue Data Message Sender" not in text
            or "aci-tinodo-augur-flex-probe-010" not in text
            or "pep-tinodo-augur-flex-blob-010" not in text
            or "pep-tinodo-augur-flex-queue-010" not in text
        ):
            problems.append(f"{path}: owner teardown lacks exact preflight")
        if name == "owner_teardown.ps1":
            secret_delete = re.search(
                r"(?s)gh secret delete.*?(?=\n\s*if \(\$LASTEXITCODE)",
                text,
            )
            if secret_delete and "--yes" in secret_delete.group(0):
                problems.append(
                    f"{path}: unsupported gh secret delete confirmation flag"
                )
    combined = "\n".join(contents.values())
    for forbidden in (
        "az group delete",
        "az rest",
        "shell=True",
        "terraform destroy",
        "client-secret",
        "publish-profile",
    ):
        if forbidden in combined:
            problems.append(f"proof tooling contains forbidden input {forbidden}")
    owner_combined = "\n".join(
        (PROOF / name).read_text(encoding="utf-8")
        for name in ("owner_setup.ps1", "owner_teardown.ps1")
        if (PROOF / name).is_file()
    )
    if re.search(
        r"/subscriptions/[0-9a-f]{8}|"
        r"[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-"
        r"[89ab][0-9a-f]{3}-[0-9a-f]{12}",
        owner_combined,
        flags=re.IGNORECASE,
    ):
        problems.append("owner tooling embeds an Azure identifier")
    return problems


def validate_parameters() -> list[str]:
    path = IAC / "parameters.proof.json"
    try:
        document = read_json(path)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        return [f"{path}: invalid parameters: {error}"]
    actual = {
        name: value.get("value")
        for name, value in document.get("parameters", {}).items()
        if isinstance(value, dict)
    }
    return [] if actual == EXPECTED_PARAMETERS else [
        f"{path}: parameters differ from the proof"
    ]


def validate_inventory_and_iac() -> list[str]:
    problems: list[str] = []
    inventory_path = IAC / "expected-inventory.json"
    try:
        inventory = read_json(inventory_path)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        return [f"{inventory_path}: invalid inventory: {error}"]
    if inventory != EXPECTED_INVENTORY:
        problems.append("Flex proof inventory differs from the review")
    path = IAC / "main.bicep"
    text = path.read_text(encoding="utf-8")
    modules = re.findall(
        r"(?m)^\s*module\s+\w+\s+'(br/public:[^']+)'",
        text,
    )
    if set(modules) != EXPECTED_MODULES or len(modules) != len(
        EXPECTED_MODULES
    ):
        problems.append("Flex proof AVM module set differs")
    required = (
        "targetScope = 'resourceGroup'",
        "param runtimeIdentityName string",
        "param storageBlobDataOwnerRoleId string",
        "param storageQueueDataContributorRoleId string",
        "param monitoringMetricsPublisherRoleId string",
        "existing = {",
        "instanceMemoryMB: 512",
        "maximumInstanceCount: 1",
        "runtime: {",
        "version: '10.0'",
        "allowSharedKeyAccess: false",
        "defaultToOAuthAuthentication: true",
        "disableLocalAuth: true",
        "publicNetworkAccess: 'Disabled'",
        "defaultAction: 'Deny'",
        "bypass: 'None'",
        "privateEndpoints: [",
        "service: 'blob'",
        "service: 'queue'",
        "virtualNetworkSubnetId:",
        "var blobPrivateEndpointName = "
        "'pep-tinodo-augur-flex-blob-010'",
        "var queuePrivateEndpointName = "
        "'pep-tinodo-augur-flex-queue-010'",
        "virtualNetwork 'Microsoft.Network/virtualNetworks@2024-05-01' existing",
        "AzureWebJobsStorage__credential: 'managedidentity'",
        "storage.outputs.primaryBlobEndpoint",
        "environment().suffixes.storage",
        "applicationInsights.outputs.connectionString",
        f"var queueName = '{QUEUE_NAME}'",
        "name: queueName",
        "resource appServicePlan 'Microsoft.Web/serverfarms@2025-03-01'",
        "kind: 'functionapp,linux'",
        "name: 'FC1'",
        "APPLICATIONINSIGHTS_AUTHENTICATION_STRING:",
        "APPLICATIONINSIGHTS_CONNECTION_STRING:",
        "logAnalytics 'Microsoft.OperationalInsights/workspaces@2023-09-01' existing",
    )
    missing = [fragment for fragment in required if fragment not in text]
    if missing:
        problems.append(
            "Flex proof Bicep is missing required controls: "
            + ", ".join(missing)
        )
    for forbidden in (
        "Microsoft.Insights/metricAlerts",
        "Microsoft.Insights/scheduledQueryRules",
        "Microsoft.AlertsManagement/",
        "WEBSITE_CONTENTSHARE",
        "WEBSITE_CONTENTAZUREFILECONNECTIONSTRING",
        "storageAccount.properties.",
        "applicationInsightsComponent.properties.",
    ):
        if forbidden in text:
            problems.append(f"Flex proof contains forbidden input {forbidden}")
    raw_types = set(
        re.findall(
            r"(?m)^\s*resource\s+\w+\s+'([^'@]+)@",
            re.sub(
                r"(?s)resource\s+\w+\s+'[^']+'\s+existing\s*=\s*\{.*?\}",
                "",
                text,
            ),
        )
    )
    if raw_types != set(EXPECTED_INVENTORY["rawResourceTypes"]):
        problems.append("Flex proof raw resource set differs")
    discovered_ids = set(
        re.findall(
            r"(?i)[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-"
            r"[89ab][0-9a-f]{3}-[0-9a-f]{12}",
            text,
        )
    )
    if discovered_ids:
        problems.append("Flex proof embeds Azure role definition identifiers")
    if "/subscriptions/" in text.casefold():
        problems.append("Flex proof embeds a subscription identifier")
    return problems


def run(command: list[str]) -> list[str]:
    executable = shutil.which(command[0])
    if executable is None:
        return [f"command is unavailable: {command[0]}"]
    resolved = [executable, *command[1:]]
    try:
        completed = subprocess.run(
            resolved,
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
            shell=os.name == "nt"
            and Path(executable).suffix.casefold() in {".bat", ".cmd"},
        )
    except OSError as error:
        return [f"command could not start: {command[0]}: {error}"]
    if completed.returncode == 0:
        return []
    return [
        "command failed: "
        + " ".join(command)
        + "\n"
        + (completed.stderr or completed.stdout).strip()
    ]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--build",
        action="store_true",
        help="Restore, build, and test the standalone proof project.",
    )
    parser.add_argument(
        "--compile",
        action="store_true",
        help="Compile the standalone proof Bicep.",
    )
    arguments = parser.parse_args()
    problems = [
        *validate_project(),
        *validate_locks(),
        *validate_source(),
        *validate_tooling(),
        *validate_parameters(),
        *validate_inventory_and_iac(),
    ]
    if arguments.build and not problems:
        problems.extend(
            run(
                [
                    "dotnet",
                    "restore",
                    str(TEST_PROJECT),
                    "--locked-mode",
                ]
            )
        )
        if not problems:
            problems.extend(
                run(
                    [
                        "dotnet",
                        "build",
                        str(PROJECT),
                        "-c",
                        "Release",
                        "--no-restore",
                    ]
                )
            )
        if not problems:
            problems.extend(
                run(
                    [
                        "dotnet",
                        "test",
                        str(TEST_PROJECT),
                        "-c",
                        "Release",
                        "--no-restore",
                    ]
                )
            )
    if arguments.compile and not problems:
        problems.extend(
            run(
                [
                    "az",
                    "bicep",
                    "build",
                    "--file",
                    str(IAC / "main.bicep"),
                    "--stdout",
                ]
            )
        )
    if problems:
        for problem in problems:
            print(f"FAIL: {problem}", file=sys.stderr)
        return 1
    print("Augur Flex proof: pass")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
