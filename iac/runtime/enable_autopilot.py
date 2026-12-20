"""Turn on monitoring changes for the Augur runtime: Augur proposes alert rules,
you approve them in the Augur console, and Augur creates them in Azure.

What this sets up, in order, in your own subscription:

  1. The runtime template, which adds the executor's own identity, the model
     account, the queues and the settings for Brain and Hands.
  2. One resource group for the alert rules Augur creates, and a role that lets
     the executor read, write and delete metric alert rules there and nothing
     else.
  3. The console's approval feature (it records what you approve in the
     console's own storage, where only the console can write).
  4. The narrow access the executor and Brain need to that storage, the queues
     and the model.

Run it with your own Azure CLI sign-in. You need Owner on the runtime resource
group and on the subscription (it creates a resource group and a role). It is
safe to run again and stores nothing in the repository. The runtime pipeline
publishes the code, so run the runtime workflow once after this script.

    python iac/runtime/enable_autopilot.py --resource-group <group>
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Sequence

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import enable_console as console  # noqa: E402

LOCATION = "eastus2"
RUNTIME_ROLES = {
    "storageBlobDataOwnerRoleId": "Storage Blob Data Owner",
    "storageQueueDataContributorRoleId": "Storage Queue Data Contributor",
    "storageQueueDataMessageSenderRoleId": "Storage Queue Data Message Sender",
    "storageTableDataContributorRoleId": "Storage Table Data Contributor",
    "monitoringMetricsPublisherRoleId": "Monitoring Metrics Publisher",
}
ACCESS_ROLES = {
    "cognitiveServicesOpenAiUserRoleId": "Cognitive Services OpenAI User",
    "readerRoleId": "Reader",
    "storageQueueDataContributorRoleId": "Storage Queue Data Contributor",
    "storageBlobDataReaderRoleId": "Storage Blob Data Reader",
    "storageBlobDataContributorRoleId": "Storage Blob Data Contributor",
}
ALLOWED_CHANGES = {"Create", "Modify", "Ignore", "NoChange", "Deploy"}


def resolve_roles(roles: dict[str, str]) -> dict[str, str]:
    resolved: dict[str, str] = {}
    for parameter, name in roles.items():
        value = console.az(
            "role",
            "definition",
            "list",
            "--name",
            name,
            "--query",
            "[0].name",
            "--output",
            "tsv",
        )
        if not console.GUID.fullmatch(value):
            raise console.EnableError(f"The role '{name}' was not found.")
        resolved[parameter] = value
    return resolved


def preview(resource_group: str, template: str, parameters: dict[str, str]) -> dict[str, int]:
    # The runtime template is shared with the pipeline, which only ever allows
    # additions and modifications. Show the same summary before applying it.
    changes = console.az_json(
        "deployment",
        "group",
        "what-if",
        "--resource-group",
        resource_group,
        "--template-file",
        str(HERE / template),
        "--parameters",
        *(f"{key}={value}" for key, value in parameters.items()),
        "--no-pretty-print",
    )
    counts: dict[str, int] = {}
    for change in (changes or {}).get("changes", []):
        kind = str(change.get("changeType"))
        if kind not in ALLOWED_CHANGES:
            raise console.EnableError(f"The runtime template would make a change of type '{kind}'. Nothing was applied.")
        counts[kind] = counts.get(kind, 0) + 1
    return counts


def deploy_subscription(template: str, name: str, parameters: dict[str, str]) -> dict[str, Any]:
    outputs = (
        console.az_json(
            "deployment",
            "sub",
            "create",
            "--location",
            LOCATION,
            "--name",
            name,
            "--template-file",
            str(HERE / template),
            "--parameters",
            *(f"{key}={value}" for key, value in parameters.items()),
            "--query",
            "properties.outputs",
        )
        or {}
    )
    return {key: value.get("value") for key, value in outputs.items()}


def enable(arguments: argparse.Namespace) -> str:
    resource_group = arguments.resource_group
    suffix = console.runtime_suffix(resource_group)

    print("Checking what the runtime template will change...")
    runtime_parameters = resolve_roles(RUNTIME_ROLES)
    counts = preview(resource_group, "main.bicep", runtime_parameters)
    print("Planned: " + ", ".join(f"{value} {key.lower()}" for key, value in sorted(counts.items())) + ".")

    print("Applying the runtime template (a few minutes)...")
    console.deploy(resource_group, "main.bicep", "runtime-autopilot", runtime_parameters)

    print("Creating the rules resource group and the executor's role in it...")
    outputs = deploy_subscription(
        "rules-group.bicep",
        "augur-rules-group",
        {"runtimeResourceGroupName": resource_group, "suffix": suffix, "location": LOCATION},
    )
    rules_group = outputs.get("rulesResourceGroupName")
    if not isinstance(rules_group, str) or not console.RESOURCE_GROUP.fullmatch(rules_group):
        raise console.EnableError("The deployment did not report the rules resource group.")

    print("Turning on approvals in the Augur console...")
    host = console.enable(
        argparse.Namespace(
            product="augur",
            resource_group=resource_group,
            allow=arguments.allow,
            allow_group=arguments.allow_group,
            mail_domain=arguments.mail_domain,
            teams_host=arguments.teams_host,
            notifier_principal_id=arguments.notifier_principal_id,
            app_name=None,
            enable_simulation=arguments.enable_simulation,
            enable_autopilot=True,
            approver=arguments.approver,
            rule_allowance_usd=arguments.rule_allowance_usd,
        )
    )

    print("Granting the executor and Brain their narrow access...")
    console.deploy(resource_group, "autopilot-access.bicep", "autopilot-access", resolve_roles(ACCESS_ROLES))
    print(json.dumps({"rulesResourceGroup": rules_group, "console": host}))
    return host


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--resource-group",
        required=True,
        type=console.argument(console.RESOURCE_GROUP, "The resource group name"),
    )
    parser.add_argument(
        "--allow",
        action="append",
        default=[],
        metavar="USER",
        type=console.argument(console.PERSON, "The user"),
        help="User principal name or object ID allowed to sign in to the console in addition to you; repeat for "
        "more people. The list is complete: anyone else who had access loses it.",
    )
    parser.add_argument(
        "--approver",
        action="append",
        default=[],
        metavar="USER",
        type=console.argument(console.PERSON, "The user"),
        help="User principal name or object ID allowed to approve monitoring changes, in addition to you; repeat "
        "for more people. Everyone else on the --allow list can look but not approve.",
    )
    parser.add_argument(
        "--allow-group",
        action="append",
        default=[],
        metavar="GROUP",
        type=console.argument(console.GUID_ARGUMENT, "The group object ID"),
        help="Object ID of a group whose direct members may sign in to the console, so a team's own people can "
        "approve what a route in the console names them for. Repeat for more groups. The list is complete.",
    )
    parser.add_argument(
        "--mail-domain",
        action="append",
        default=[],
        metavar="DOMAIN",
        type=console.argument(console.HOST, "The mail domain"),
        help="A mail domain an operator may route messages to. Without one, email destinations are off.",
    )
    parser.add_argument(
        "--teams-host",
        action="append",
        default=[],
        metavar="HOST",
        type=console.argument(console.HOST, "The host"),
        help="The exact host of a Workflows webhook an operator may register as a Teams destination. "
        "Without one, Teams destinations are off.",
    )
    parser.add_argument(
        "--notifier-principal-id",
        default=None,
        metavar="OBJECT_ID",
        type=console.argument(console.GUID_ARGUMENT, "The object ID"),
        help="The object ID of the Notifier's service principal, shown in the console so that a Workflows flow "
        "can be set to let only it start the flow.",
    )
    parser.add_argument(
        "--rule-allowance-usd",
        type=int,
        default=5,
        choices=range(1, 1001),
        metavar="USD",
        help="Monthly allowance, in US dollars, for the alert rules you approve (default 5). Each rule costs about "
        "ten US cents a month.",
    )
    parser.add_argument(
        "--enable-simulation",
        action="store_true",
        help="Keep the console's development-only simulated delivery on. Leaving it off turns it off again.",
    )
    arguments = parser.parse_args(argv)
    try:
        host = enable(arguments)
    except console.EnableError as error:
        print(f"Stopped: {error}", file=sys.stderr)
        return 1
    print(
        f"Done. Open https://{host}/ once the runtime pipeline has published the new code, "
        "then choose 'Check resources now'."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
