"""Turn on one product's hosted operator console for an existing runtime.

Each product (Augur, Herald) has its own console, workbook, managed identity
and Microsoft Entra app registration; this script sets up exactly one of them
and touches nothing that belongs to the other.

Run it with your own Azure CLI sign-in. You need Owner on the runtime resource
group and the right to create app registrations in your tenant. It is safe to
run again, prints no secrets and stores nothing in the repository: the console
signs in to Microsoft Entra ID through its own managed identity, so no client
secret exists. You are always allowed to sign in; the people given with --allow
are added to you, and on every run anyone else who had access loses it. Every
run also removes any role the console's identity holds in the resource group
that the template does not declare, because a deployment only ever adds roles.

    python iac/runtime/enable_console.py --product herald --resource-group <group>
    python iac/runtime/enable_console.py --product augur --resource-group <group>

The runtime pipeline publishes the console code, so run the runtime workflow
once after this script has created the app.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Sequence


HERE = Path(__file__).resolve().parent
PRODUCTS = {
    "augur": {"app_name": "augur-operations-console"},
    "herald": {"app_name": "herald-operations-console"},
}
NETWORK_PREFIX = "vnet-monitoring-runtime-"
# The template reports the roles it declares in these outputs; together they
# are everything the console's identity may hold.
ROLE_OUTPUTS = (
    "singleRoleIds",
    "containerReaderRoleIds",
    "queueReaderRoleIds",
    "poisonQueueReaderRoleIds",
    "queueSenderRoleIds",
)
CREDENTIAL_NAME = "console-managed-identity"
TOKEN_EXCHANGE_AUDIENCE = "api://AzureADTokenExchange"
DEFAULT_ACCESS_ROLE = "-".join(("0" * 8, "0" * 4, "0" * 4, "0" * 4, "0" * 12))
# The application Azure Resource Manager's delegated permission belongs to
# (Azure Service Management), and the one permission an approval asks for.
ARM_APPLICATION = "-".join(("797f4846", "ba00", "4fd7", "ba43", "dac1f8f63013"))
ARM_PERMISSION = "user_impersonation"
RETURN_PATH = "/arm/return"
LOGIN_PATH = "/.auth/login/aad/callback"
ROLE_PARAMETERS = {
    "storageBlobDataOwnerRoleId": "Storage Blob Data Owner",
    "storageBlobDataReaderRoleId": "Storage Blob Data Reader",
    "storageQueueDataMessageSenderRoleId": "Storage Queue Data Message Sender",
    "monitoringMetricsPublisherRoleId": "Monitoring Metrics Publisher",
}
GUID = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")
ASSIGNMENT_ID = re.compile(r"[A-Za-z0-9_-]{16,128}")
HOST = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+")
SUFFIX = re.compile(r"[a-z0-9]{8}")
# Operator input is checked against these before it reaches a command line:
# when the Azure CLI is a batch file, cmd.exe re-parses every argument, so
# anything outside these alphabets (& | < > ^ % " ! ( ) and the like) is refused.
RESOURCE_GROUP = re.compile(r"[A-Za-z0-9._-]{1,90}")
APP_NAME = re.compile(r"[A-Za-z0-9._-]{1,120}")
GUID_ARGUMENT = GUID
PERSON = re.compile(rf"{GUID.pattern}|[A-Za-z0-9._+#-]{{1,128}}@[A-Za-z0-9.-]{{1,253}}")
ROLE_ASSIGNMENT_ID = re.compile(
    rf"/subscriptions/{GUID.pattern}/resourceGroups/[A-Za-z0-9._-]{{1,90}}"
    rf"(?:/providers/[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)+)?"
    rf"/providers/Microsoft\.Authorization/roleAssignments/{GUID.pattern}",
    re.IGNORECASE,
)


class EnableError(RuntimeError):
    def __init__(self, message: str, detail: str = "") -> None:
        super().__init__(message)
        self.detail = detail


def checked_guid(value: Any, label: str) -> str:
    # Values read back from Azure or Entra end up on a command line, which
    # cmd.exe interprets when the Azure CLI is a batch file, so only
    # identifiers of the exact expected shape are ever passed on.
    if not isinstance(value, str) or not GUID.fullmatch(value):
        raise EnableError(f"{label} is not a valid identifier.")
    return value.lower()


def argument(pattern: re.Pattern[str], label: str):
    def check(value: str) -> str:
        if not pattern.fullmatch(value):
            raise argparse.ArgumentTypeError(f"{label} '{value}' contains characters that are not allowed.")
        return value

    return check


def az(*arguments: str) -> str:
    executable = shutil.which("az")
    if executable is None:
        raise EnableError("The Azure CLI is not installed or not on the PATH.")
    completed = subprocess.run(
        [executable, *arguments],
        check=False,
        capture_output=True,
        text=True,
    )
    if completed.returncode != 0:
        lines = completed.stderr.strip().splitlines()
        reason = lines[-1] if lines else "no details were returned"
        raise EnableError(f"az {' '.join(arguments[:2])} failed: {reason}", completed.stderr)
    return completed.stdout.strip()


def az_json(*arguments: str) -> Any:
    output = az(*arguments, "--output", "json")
    return json.loads(output) if output else None


def graph(method: str, path: str, body: dict[str, Any] | None = None) -> Any:
    endpoint = az(
        "cloud",
        "show",
        "--query",
        "endpoints.microsoftGraphResourceId",
        "--output",
        "tsv",
    ).rstrip("/")
    arguments = ["rest", "--method", method, "--url", f"{endpoint}/v1.0{path}"]
    if body is None:
        return az_json(*arguments)
    with tempfile.TemporaryDirectory() as directory:
        document = Path(directory) / "body.json"
        document.write_text(json.dumps(body), encoding="utf-8")
        return az_json(
            *arguments,
            "--headers",
            "Content-Type=application/json",
            "--body",
            f"@{document}",
        )


def resolve_role_parameters() -> dict[str, str]:
    roles: dict[str, str] = {}
    for parameter, name in ROLE_PARAMETERS.items():
        value = az(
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
        if not GUID.fullmatch(value):
            raise EnableError(f"The role '{name}' was not found.")
        roles[parameter] = value
    return roles


def signed_in_user() -> str:
    return checked_guid(
        az("ad", "signed-in-user", "show", "--query", "id", "--output", "tsv"),
        "The signed-in user",
    )


def resolve_groups(groups: Sequence[str]) -> list[str]:
    # A group is named by its object id and must exist in this tenant.
    resolved: list[str] = []
    for group in groups:
        identifier = az("ad", "group", "show", "--group", checked_guid(group, "The group"), "--query", "id", "--output", "tsv")
        if not GUID.fullmatch(identifier):
            raise EnableError(f"'{group}' is not a group in this tenant.")
        if identifier.lower() not in resolved:
            resolved.append(identifier.lower())
    return resolved


def resolve_people(people: Sequence[str]) -> list[str]:
    # Every entry must resolve to a user in this tenant: a group or an app
    # would otherwise be handed sign-in by an identifier that merely looks right.
    resolved: list[str] = []
    for person in people:
        if not PERSON.fullmatch(person):
            raise EnableError(f"'{person}' is not a user name or user object ID.")
        identifier = az("ad", "user", "show", "--id", person, "--query", "id", "--output", "tsv")
        if not GUID.fullmatch(identifier):
            raise EnableError(f"'{person}' is not a user in this tenant.")
        if identifier.lower() not in resolved:
            resolved.append(identifier.lower())
    return resolved


def deploy(
    resource_group: str,
    template: str,
    name: str,
    parameters: dict[str, str],
) -> dict[str, Any]:
    arguments = [
        "deployment",
        "group",
        "create",
        "--resource-group",
        resource_group,
        "--name",
        name,
        "--template-file",
        str(HERE / template),
    ]
    if parameters:
        arguments += ["--parameters", *(f"{key}={value}" for key, value in parameters.items())]
    for attempt in range(3):
        try:
            outputs = az_json(*arguments, "--query", "properties.outputs") or {}
            return {key: value.get("value") for key, value in outputs.items()}
        except EnableError as error:
            # A role definition created moments ago can take a short while to
            # reach every Azure region; the second attempt finds it.
            if "RoleDefinitionDoesNotExist" not in error.detail or attempt == 2:
                raise
            print("Azure is still replicating a new role definition; trying again in 30 seconds...")
            time.sleep(30)
    raise AssertionError("unreachable")


def runtime_suffix(resource_group: str) -> str:
    # Every runtime resource carries the same suffix, so the console's exact
    # names follow from the runtime's own network instead of being guessed.
    names = az_json(
        "network",
        "vnet",
        "list",
        "--resource-group",
        resource_group,
        "--query",
        f"[?starts_with(name, '{NETWORK_PREFIX}')].name",
    ) or []
    if len(names) != 1:
        raise EnableError("The runtime network was not found exactly once in this resource group.")
    suffix = names[0][len(NETWORK_PREFIX):]
    if not SUFFIX.fullmatch(suffix):
        raise EnableError("The runtime network has an unexpected name.")
    return suffix


def find_console(resource_group: str, product: str, suffix: str) -> dict[str, str] | None:
    app_name = f"func-{product}-console-{suffix}"
    identity_name = f"id-{product}-console-{suffix}"
    sites = az_json(
        "resource",
        "list",
        "--resource-group",
        resource_group,
        "--resource-type",
        "Microsoft.Web/sites",
    )
    found = [site for site in sites or [] if site["name"] == app_name]
    if not found:
        return None
    tags = found[0].get("tags") or {}
    if tags.get("product") != product or tags.get("worker") != "Console":
        raise EnableError(f"The app '{app_name}' is not tagged as the {product} console.")
    site = az_json("functionapp", "show", "--resource-group", resource_group, "--name", app_name)
    identities = (site.get("identity") or {}).get("userAssignedIdentities") or {}
    if len(identities) != 1:
        raise EnableError("The console app must have exactly one managed identity.")
    (identity_id, identity), = identities.items()
    if identity_id.rsplit("/", 1)[-1] != identity_name:
        raise EnableError("The console app uses an identity that is not its own.")
    host = (site.get("properties") or site)["defaultHostName"]
    if not HOST.fullmatch(host) or not host.startswith(app_name):
        raise EnableError("The console app has an unexpected address.")
    return {
        "consoleHostName": host,
        "consoleIdentityPrincipalId": checked_guid(identity["principalId"], "The console identity"),
    }


def reconcile_role_assignments(resource_group: str, principal_id: str, declared: Sequence[str]) -> None:
    # A deployment only ever adds roles, so a role that was granted earlier and
    # is no longer declared (an older template, a switched-off feature) would
    # stay for good. The console's identity holds exactly what the template
    # declares; anything else inside this resource group is removed, anything
    # outside it is only reported.
    group_id = az("group", "show", "--name", resource_group, "--query", "id", "--output", "tsv").lower()
    wanted = {item.lower() for item in declared}
    held = az_json("role", "assignment", "list", "--assignee", checked_guid(principal_id, "The console identity"), "--all")
    for assignment in held or []:
        identifier = str(assignment.get("id", ""))
        if identifier.lower() in wanted:
            continue
        scope = str(assignment.get("scope", "")).lower()
        if scope != group_id and not scope.startswith(group_id + "/"):
            print("The console's managed identity holds a role outside the resource group; review it in the Azure portal.")
            continue
        if not ROLE_ASSIGNMENT_ID.fullmatch(identifier):
            raise EnableError("A role assignment has an unexpected identifier.")
        az("role", "assignment", "delete", "--ids", identifier)
        print(f"Removed a role the console no longer needs: {assignment.get('roleDefinitionName', 'unknown role')}.")


def verify_registration(
    app: dict[str, Any],
    redirect_uris: Sequence[str],
    trusted_owners: set[str],
    arm_sign_in: bool,
) -> None:
    # An existing registration is only adopted when it is what this script
    # would have created; anything else could hand sign-in to someone else.
    problems = []
    if app.get("passwordCredentials") or app.get("keyCredentials"):
        problems.append("it has credentials")
    if app.get("identifierUris"):
        problems.append("it exposes an API address")
    if any(uri not in redirect_uris for uri in (app.get("web") or {}).get("redirectUris") or []):
        problems.append("it has other redirect addresses")
    if (app.get("spa") or {}).get("redirectUris") or (app.get("publicClient") or {}).get("redirectUris"):
        problems.append("it has redirect addresses for other kinds of client")
    asked = app.get("requiredResourceAccess") or []
    if any(str(item.get("resourceAppId", "")).lower() != ARM_APPLICATION for item in asked) or (asked and not arm_sign_in):
        problems.append("it asks for permissions this script did not ask for")
    owners = az_json("ad", "app", "owner", "list", "--id", checked_guid(app["id"], "The app registration")) or []
    if any(str(owner.get("id", "")).lower() not in trusted_owners for owner in owners):
        problems.append("it has other owners")
    # A group claim that carries names instead of object ids would never match
    # a route, and a name is not an identity.
    optional = app.get("optionalClaims") or {}
    for kind in ("idToken", "accessToken", "saml2Token"):
        if any(
            claim.get("name") == "groups" and claim.get("additionalProperties")
            for claim in optional.get(kind) or []
        ):
            problems.append("it asks for group names instead of group object ids")
            break
    if problems:
        raise EnableError(
            f"The existing app registration '{app['displayName']}' is not one this script created ("
            + "; ".join(problems)
            + "). Review it in Microsoft Entra ID, or pass --app-name for a new one."
        )


def arm_permission() -> tuple[str, str]:
    # The enterprise application of Azure Service Management and the id of its
    # delegated permission, read from this tenant instead of being assumed.
    principals = az_json("ad", "sp", "list", "--filter", f"appId eq '{ARM_APPLICATION}'") or []
    if not principals:
        raise EnableError("Azure Service Management is not present in this tenant.")
    principal = principals[0]
    for scope in principal.get("oauth2PermissionScopes") or []:
        if scope.get("value") == ARM_PERMISSION:
            return checked_guid(principal["id"], "Azure Service Management"), checked_guid(scope["id"], "The permission")
    raise EnableError("Azure Service Management does not offer the permission an approval needs.")


def ensure_application(
    name: str,
    redirect_uris: Sequence[str],
    trusted_owners: set[str],
    arm_sign_in: bool,
    permission_id: str | None,
) -> dict[str, str]:
    matches = [
        app
        for app in az_json("ad", "app", "list", "--display-name", name) or []
        if app.get("displayName") == name
    ]
    if len(matches) > 1:
        raise EnableError(f"More than one app registration is named '{name}'.")
    if not matches:
        app = az_json(
            "ad",
            "app",
            "create",
            "--display-name",
            name,
            "--sign-in-audience",
            "AzureADMyOrg",
            "--web-redirect-uris",
            *redirect_uris,
            "--enable-id-token-issuance",
            "true",
        )
        print(f"Created the app registration '{name}'.")
    else:
        app = matches[0]
        verify_registration(app, redirect_uris, trusted_owners, arm_sign_in)
    desired: dict[str, Any] = {
        "web": {
            "redirectUris": list(redirect_uris),
            "implicitGrantSettings": {"enableIdTokenIssuance": True},
        },
        # Only the groups that are assigned to the console's enterprise
        # application appear in the token, which keeps the claim small.
        "groupMembershipClaims": "ApplicationGroup" if arm_sign_in else None,
        "requiredResourceAccess": (
            [{"resourceAppId": ARM_APPLICATION, "resourceAccess": [{"id": permission_id, "type": "Scope"}]}]
            if arm_sign_in
            else []
        ),
    }
    web = app.get("web") or {}
    current = {
        "uris": sorted(web.get("redirectUris") or []),
        "token": bool((web.get("implicitGrantSettings") or {}).get("enableIdTokenIssuance")),
        "groups": app.get("groupMembershipClaims"),
        "access": app.get("requiredResourceAccess") or [],
    }
    wanted = {
        "uris": sorted(redirect_uris),
        "token": True,
        "groups": desired["groupMembershipClaims"],
        "access": desired["requiredResourceAccess"],
    }
    if current != wanted:
        graph("PATCH", f"/applications/{checked_guid(app['id'], 'The app registration')}", desired)
        print(f"Updated the sign-in settings of '{name}'.")
    return {
        "clientId": checked_guid(app["appId"], "The app registration"),
        "objectId": checked_guid(app["id"], "The app registration"),
    }


def ensure_arm_consent(client_principal: str, arm_principal: str) -> None:
    # An administrator allows the console to ask Azure Resource Manager for
    # each signed-in person's own access. It gives the console no right of
    # its own: Azure still checks every person.
    page = graph("GET", f"/oauth2PermissionGrants?$filter=clientId eq '{client_principal}'") or {}
    mine = [
        grant
        for grant in page.get("value", [])
        if str(grant.get("resourceId", "")).lower() == arm_principal and grant.get("consentType") == "AllPrincipals"
    ]
    if mine:
        scopes = set(str(mine[0].get("scope") or "").split())
        if ARM_PERMISSION in scopes:
            return
        identifier = str(mine[0].get("id", ""))
        # Microsoft Graph names a consent with an opaque string, not a GUID.
        if not ASSIGNMENT_ID.fullmatch(identifier):
            raise EnableError("The consent has an unexpected identifier.")
        graph("PATCH", f"/oauth2PermissionGrants/{identifier}", {"scope": " ".join(sorted(scopes | {ARM_PERMISSION}))})
    else:
        graph(
            "POST",
            "/oauth2PermissionGrants",
            {
                "clientId": client_principal,
                "consentType": "AllPrincipals",
                "resourceId": arm_principal,
                "scope": ARM_PERMISSION,
            },
        )
    print("An administrator consent now lets the console ask Azure Resource Manager for each person's own access.")


def ensure_service_principal(client_id: str) -> str:
    principals = az_json("ad", "sp", "list", "--filter", f"appId eq '{client_id}'") or []
    if principals:
        principal = checked_guid(principals[0]["id"], "The enterprise application")
    else:
        principal = checked_guid(
            az_json("ad", "sp", "create", "--id", client_id)["id"],
            "The enterprise application",
        )
        print("Created the enterprise application.")
    az("ad", "sp", "update", "--id", principal, "--set", "appRoleAssignmentRequired=true")
    return principal


def ensure_federated_credential(
    application_object_id: str,
    tenant_id: str,
    managed_identity_principal_id: str,
) -> None:
    issuer = az("cloud", "show", "--query", "endpoints.activeDirectory", "--output", "tsv")
    wanted = {
        "name": CREDENTIAL_NAME,
        "issuer": f"{issuer.rstrip('/')}/{tenant_id}/v2.0",
        "subject": managed_identity_principal_id,
        "audiences": [TOKEN_EXCHANGE_AUDIENCE],
    }
    existing = az_json("ad", "app", "federated-credential", "list", "--id", application_object_id) or []
    if any(item.get("name") != CREDENTIAL_NAME for item in existing):
        raise EnableError("The app registration has a federated credential this script did not create.")
    current = existing[0] if existing else None
    if current is not None and all(current.get(key) == wanted[key] for key in wanted):
        return
    with tempfile.TemporaryDirectory() as directory:
        document = Path(directory) / "credential.json"
        document.write_text(json.dumps(wanted), encoding="utf-8")
        if current is None:
            az("ad", "app", "federated-credential", "create", "--id", application_object_id, "--parameters", str(document))
        else:
            az(
                "ad",
                "app",
                "federated-credential",
                "update",
                "--id",
                application_object_id,
                "--federated-credential-id",
                CREDENTIAL_NAME,
                "--parameters",
                str(document),
            )
    print("Linked the console's managed identity as its only credential.")


def ensure_assignments(principal: str, people: Sequence[str], groups: Sequence[str] = ()) -> None:
    page = graph("GET", f"/servicePrincipals/{principal}/appRoleAssignedTo?$top=999") or {}
    if page.get("@odata.nextLink"):
        raise EnableError(
            "The enterprise application has more access assignments than this script manages. "
            "Review it in Microsoft Entra ID."
        )
    existing = page.get("value", [])
    wanted = [*people, *groups]
    # Only the default-access assignments are this script's to manage.
    managed = [item for item in existing if str(item.get("appRoleId", "")).lower() == DEFAULT_ACCESS_ROLE]
    assigned = {str(item.get("principalId", "")).lower() for item in managed}
    for person in wanted:
        if person not in assigned:
            graph(
                "POST",
                f"/servicePrincipals/{principal}/appRoleAssignedTo",
                {
                    "principalId": person,
                    "resourceId": principal,
                    "appRoleId": DEFAULT_ACCESS_ROLE,
                },
            )
            print("Allowed one more person or group to sign in.")
    # The list is complete: a person or group that is no longer on it loses
    # access, so a group that was taken off cannot go on handing out its
    # claim. Assignments of a different kind are reported, never touched.
    for item in existing:
        if item not in managed:
            print("Left an assignment for a different app role in place; review it in Microsoft Entra ID.")
            continue
        if str(item.get("principalId", "")).lower() in wanted:
            continue
        if item.get("principalType") not in ("User", "Group"):
            print("Left an assignment to something other than a user or group in place; review it in Microsoft Entra ID.")
            continue
        identifier = str(item.get("id", ""))
        if not ASSIGNMENT_ID.fullmatch(identifier):
            raise EnableError("An access assignment has an unexpected identifier.")
        graph("DELETE", f"/servicePrincipals/{principal}/appRoleAssignedTo/{identifier}")
        print("Removed one person or group that is no longer on the list.")


def enable(arguments: argparse.Namespace) -> str:
    product = arguments.product
    profile = PRODUCTS[product]
    app_name = arguments.app_name or profile["app_name"]
    tenant_id = checked_guid(az("account", "show", "--query", "tenantId", "--output", "tsv"), "The tenant")
    signed_in = signed_in_user()
    # The person running the script is always allowed, so a run can never lock
    # its own operator out; --allow adds others.
    people = resolve_people([signed_in, *arguments.allow])
    # Being allowed to open the console is not being allowed to approve in it:
    # only the people named here (always including you) can approve monitoring
    # changes, and every approver must also be allowed to sign in.
    approvers = resolve_people([signed_in, *arguments.approver]) if arguments.approver else [signed_in]
    people = [*people, *(person for person in approvers if person not in people)]
    # Groups whose members may sign in, and so may be named as approvers of a
    # team in the console. The groups must exist, and only direct members count.
    groups = resolve_groups(getattr(arguments, "allow_group", None) or [])
    roles = {
        **resolve_role_parameters(),
        "product": product,
        "simulationEnabled": "true" if arguments.enable_simulation else "false",
        "autopilotEnabled": "true" if arguments.enable_autopilot else "false",
        "approverObjectIds": ",".join(approvers),
        "ruleAllowanceMicrosUsd": str(arguments.rule_allowance_usd * 1_000_000),
        "allowedMailDomains": ",".join(getattr(arguments, "mail_domain", None) or []),
        "teamsHosts": ",".join(getattr(arguments, "teams_host", None) or []),
        "notifierPrincipalId": getattr(arguments, "notifier_principal_id", None) or "",
    }

    suffix = runtime_suffix(arguments.resource_group)
    console = find_console(arguments.resource_group, product, suffix)
    if console is None:
        print(f"Creating the {product} console app and its identity (a few minutes)...")
        deploy(arguments.resource_group, "console.bicep", f"console-{product}", roles)
        console = find_console(arguments.resource_group, product, suffix)
        if console is None:
            raise EnableError("The console app was not created.")

    host = console["consoleHostName"]
    # Approving sends a person to Microsoft Entra for their own Azure sign-in,
    # so the registration gets one more address and the one delegated
    # permission, and an administrator consents to it once.
    arm_sign_in = product == "augur" and arguments.enable_autopilot
    arm_principal, permission_id = arm_permission() if arm_sign_in else ("", None)
    redirect_uris = [f"https://{host}{LOGIN_PATH}"]
    if arm_sign_in:
        redirect_uris.append(f"https://{host}{RETURN_PATH}")
    # Only the person running the script may already own an adopted
    # registration: an owner can add credentials to it, and a listed viewer
    # must never be able to sign in as the console.
    application = ensure_application(
        app_name,
        redirect_uris,
        {signed_in},
        arm_sign_in,
        permission_id,
    )
    principal = ensure_service_principal(application["clientId"])
    ensure_federated_credential(application["objectId"], tenant_id, console["consoleIdentityPrincipalId"])
    ensure_assignments(principal, people, groups)
    if arm_sign_in:
        try:
            ensure_arm_consent(principal, arm_principal)
        except EnableError as error:
            print(
                "Could not record the administrator consent: "
                f"{error} A Global Administrator or Privileged Role Administrator must run this setup once, "
                "or approvals will say that consent is missing."
            )

    print("Turning on sign-in for the console...")
    outputs = deploy(
        arguments.resource_group,
        "console.bicep",
        f"console-{product}",
        {
            **roles,
            "allowedObjectIds": ",".join(people),
            "allowedGroupObjectIds": ",".join(groups),
            "entraTenantId": tenant_id,
            "entraClientId": application["clientId"],
        },
    )
    # Never trim against a partial list: an output that is missing would make
    # a valid role look stale.
    reported = [outputs.get(name) for name in ROLE_OUTPUTS]
    if not all(isinstance(item, list) for item in reported) or not reported[0]:
        raise EnableError("The deployment did not report the roles the console is meant to hold.")
    declared = [identifier for item in reported for identifier in item]
    reconcile_role_assignments(arguments.resource_group, console["consoleIdentityPrincipalId"], declared)
    print("Publishing the Azure Monitor workbook...")
    deploy(arguments.resource_group, "workbook.bicep", f"workbook-{product}", {"product": product})
    return host


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--product", required=True, choices=sorted(PRODUCTS))
    parser.add_argument(
        "--resource-group",
        required=True,
        type=argument(RESOURCE_GROUP, "The resource group name"),
    )
    parser.add_argument(
        "--allow",
        action="append",
        default=[],
        metavar="USER",
        type=argument(PERSON, "The user"),
        help="User principal name or object ID allowed to sign in in addition to you; repeat for "
        "more people. The list is complete: anyone else who had access loses it.",
    )
    parser.add_argument(
        "--allow-group",
        action="append",
        default=[],
        metavar="GROUP",
        type=argument(GUID_ARGUMENT, "The group object ID"),
        help="Augur only: object ID of a group whose direct members may sign in, so that a team's own people can "
        "approve what a route in the console names them for. Repeat for more groups. The list is complete.",
    )
    parser.add_argument(
        "--mail-domain",
        action="append",
        default=[],
        metavar="DOMAIN",
        type=argument(HOST, "The mail domain"),
        help="Augur only: a mail domain an operator may route messages to. Without one, email destinations are off.",
    )
    parser.add_argument(
        "--teams-host",
        action="append",
        default=[],
        metavar="HOST",
        type=argument(HOST, "The host"),
        help="Augur only: the exact host of a Workflows webhook an operator may register as a Teams destination. "
        "Without one, Teams destinations are off.",
    )
    parser.add_argument(
        "--notifier-principal-id",
        default=None,
        metavar="OBJECT_ID",
        type=argument(GUID_ARGUMENT, "The object ID"),
        help="Augur only: the object ID of the Notifier's service principal, which the console shows so that a "
        "Workflows flow can be set to let only it start the flow.",
    )
    parser.add_argument(
        "--app-name",
        default=None,
        type=argument(APP_NAME, "The app name"),
        help="Display name of the Entra app registration (default: the product's own).",
    )
    parser.add_argument(
        "--enable-simulation",
        action="store_true",
        help="Augur only: let the console place one simulated delivery in its inbound queue. "
        "Leave it off outside development; turning it off again removes the grant.",
    )
    parser.add_argument(
        "--approver",
        action="append",
        default=[],
        metavar="USER",
        type=argument(PERSON, "The user"),
        help="Augur only: user principal name or object ID allowed to approve monitoring changes, in addition to "
        "you; repeat for more people. They are also allowed to sign in. Everyone else on the --allow list can look "
        "but not approve.",
    )
    parser.add_argument(
        "--enable-autopilot",
        action="store_true",
        help="Augur only: let the console record your approvals of monitoring changes and hand them to the "
        "executor. Run enable_autopilot.py, which calls this, so the rest of the setup exists; leaving this off "
        "keeps the console read-only.",
    )
    parser.add_argument(
        "--rule-allowance-usd",
        type=int,
        default=5,
        choices=range(1, 1001),
        metavar="USD",
        help="Augur only: monthly allowance, in US dollars, for the alert rules you approve (default 5). "
        "The console refuses an approval that would go over it.",
    )
    arguments = parser.parse_args(argv)
    if arguments.enable_simulation and arguments.product != "augur":
        parser.error("--enable-simulation only applies to the Augur console; Herald's console is read-only.")
    if arguments.enable_autopilot and arguments.product != "augur":
        parser.error("--enable-autopilot only applies to the Augur console; Herald's console is read-only.")
    if arguments.product != "augur" and (
        arguments.allow_group or arguments.mail_domain or arguments.teams_host or arguments.notifier_principal_id
    ):
        parser.error("Groups, mail domains and Teams hosts only apply to the Augur console.")
    try:
        host = enable(arguments)
    except EnableError as error:
        print(f"Stopped: {error}", file=sys.stderr)
        return 1
    print(f"Done. The console is at https://{host}/ once the runtime pipeline has published it.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
