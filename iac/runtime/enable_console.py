"""Turn on the hosted operator console for an existing runtime.

Run it with your own Azure CLI sign-in. You need Owner on the runtime resource
group and the right to create app registrations in your tenant. It is safe to
run again, prints no secrets and stores nothing in the repository: the console
signs in to Microsoft Entra ID through its own managed identity, so no client
secret exists.

    python iac/runtime/enable_console.py --resource-group <group>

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
from pathlib import Path
from typing import Any, Sequence


HERE = Path(__file__).resolve().parent
DEFAULT_APP_NAME = "augur-operations-console"
CREDENTIAL_NAME = "console-managed-identity"
TOKEN_EXCHANGE_AUDIENCE = "api://AzureADTokenExchange"
DEFAULT_ACCESS_ROLE = "-".join(("0" * 8, "0" * 4, "0" * 4, "0" * 4, "0" * 12))
ROLE_PARAMETERS = {
    "storageBlobDataOwnerRoleId": "Storage Blob Data Owner",
    "storageBlobDataReaderRoleId": "Storage Blob Data Reader",
    "storageQueueDataReaderRoleId": "Storage Queue Data Reader",
    "storageQueueDataMessageSenderRoleId": "Storage Queue Data Message Sender",
    "monitoringMetricsPublisherRoleId": "Monitoring Metrics Publisher",
}
GUID = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")
HOST = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+")
CONSOLE_APP_PREFIX = "func-augur-console-"
CONSOLE_IDENTITY_PREFIX = "id-augur-console-"


class EnableError(RuntimeError):
    pass


def checked_guid(value: Any, label: str) -> str:
    # Values read back from Azure or Entra end up on a command line, which
    # cmd.exe interprets when the Azure CLI is a batch file, so only
    # identifiers of the exact expected shape are ever passed on.
    if not isinstance(value, str) or not GUID.fullmatch(value):
        raise EnableError(f"{label} is not a valid identifier.")
    return value.lower()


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
        raise EnableError(f"az {' '.join(arguments[:2])} failed: {reason}")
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


def resolve_people(people: Sequence[str]) -> list[str]:
    if not people:
        people = [signed_in_user()]
    resolved: list[str] = []
    for person in people:
        identifier = (
            person
            if GUID.fullmatch(person)
            else az("ad", "user", "show", "--id", person, "--query", "id", "--output", "tsv")
        )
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
    outputs = az_json(*arguments, "--query", "properties.outputs") or {}
    return {key: value.get("value") for key, value in outputs.items()}


def find_console(resource_group: str) -> dict[str, str] | None:
    sites = az_json(
        "resource",
        "list",
        "--resource-group",
        resource_group,
        "--resource-type",
        "Microsoft.Web/sites",
    )
    names = [
        site["name"]
        for site in sites or []
        if site["name"].startswith(CONSOLE_APP_PREFIX)
        and (site.get("tags") or {}).get("product") == "augur"
        and (site.get("tags") or {}).get("worker") == "Console"
    ]
    if not names:
        return None
    if len(names) > 1:
        raise EnableError("More than one console app exists in the resource group.")
    site = az_json("functionapp", "show", "--resource-group", resource_group, "--name", names[0])
    identities = (site.get("identity") or {}).get("userAssignedIdentities") or {}
    if len(identities) != 1:
        raise EnableError("The console app must have exactly one managed identity.")
    (identity_id, identity), = identities.items()
    if not identity_id.rsplit("/", 1)[-1].startswith(CONSOLE_IDENTITY_PREFIX):
        raise EnableError("The console app uses an identity that is not its own.")
    host = (site.get("properties") or site)["defaultHostName"]
    if not HOST.fullmatch(host) or not host.startswith(names[0].lower()):
        raise EnableError("The console app has an unexpected address.")
    return {
        "consoleHostName": host,
        "consoleIdentityPrincipalId": checked_guid(identity["principalId"], "The console identity"),
    }


def verify_registration(app: dict[str, Any], redirect_uri: str, trusted_owners: set[str]) -> None:
    # An existing registration is only adopted when it is what this script
    # would have created; anything else could hand sign-in to someone else.
    problems = []
    if app.get("passwordCredentials") or app.get("keyCredentials"):
        problems.append("it has credentials")
    if any(uri != redirect_uri for uri in (app.get("web") or {}).get("redirectUris") or []):
        problems.append("it has other redirect addresses")
    owners = az_json("ad", "app", "owner", "list", "--id", checked_guid(app["id"], "The app registration")) or []
    if any(str(owner.get("id", "")).lower() not in trusted_owners for owner in owners):
        problems.append("it has other owners")
    if problems:
        raise EnableError(
            f"The existing app registration '{app['displayName']}' is not one this script created ("
            + "; ".join(problems)
            + "). Review it in Microsoft Entra ID, or pass --app-name for a new one."
        )


def ensure_application(name: str, redirect_uri: str, trusted_owners: set[str]) -> dict[str, str]:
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
            redirect_uri,
            "--enable-id-token-issuance",
            "true",
        )
        print(f"Created the app registration '{name}'.")
    else:
        app = matches[0]
        verify_registration(app, redirect_uri, trusted_owners)
        web = app.get("web") or {}
        if redirect_uri not in (web.get("redirectUris") or []) or not (
            (web.get("implicitGrantSettings") or {}).get("enableIdTokenIssuance")
        ):
            graph(
                "PATCH",
                f"/applications/{checked_guid(app['id'], 'The app registration')}",
                {
                    "web": {
                        "redirectUris": [redirect_uri],
                        "implicitGrantSettings": {"enableIdTokenIssuance": True},
                    }
                },
            )
            print(f"Updated the sign-in settings of '{name}'.")
    return {
        "clientId": checked_guid(app["appId"], "The app registration"),
        "objectId": checked_guid(app["id"], "The app registration"),
    }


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


def ensure_assignments(principal: str, people: Sequence[str]) -> None:
    assigned = {
        item.get("principalId", "").lower()
        for item in (graph("GET", f"/servicePrincipals/{principal}/appRoleAssignedTo") or {}).get("value", [])
    }
    for person in people:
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
            print("Allowed one more person to sign in.")


def enable(arguments: argparse.Namespace) -> str:
    tenant_id = checked_guid(az("account", "show", "--query", "tenantId", "--output", "tsv"), "The tenant")
    signed_in = signed_in_user()
    people = resolve_people(arguments.allow or [signed_in])
    roles = resolve_role_parameters()

    console = find_console(arguments.resource_group)
    if console is None:
        print("Creating the console app and its identity (a few minutes)...")
        deploy(arguments.resource_group, "console.bicep", "console-runtime", roles)
        console = find_console(arguments.resource_group)
        if console is None:
            raise EnableError("The console app was not created.")

    host = console["consoleHostName"]
    application = ensure_application(
        arguments.app_name,
        f"https://{host}/.auth/login/aad/callback",
        {signed_in, *people},
    )
    principal = ensure_service_principal(application["clientId"])
    ensure_federated_credential(application["objectId"], tenant_id, console["consoleIdentityPrincipalId"])
    ensure_assignments(principal, people)

    print("Turning on sign-in for the console...")
    deploy(
        arguments.resource_group,
        "console.bicep",
        "console-runtime",
        {
            **roles,
            "allowedObjectIds": ",".join(people),
            "entraTenantId": tenant_id,
            "entraClientId": application["clientId"],
        },
    )
    print("Publishing the Azure Monitor workbook...")
    deploy(arguments.resource_group, "workbook.bicep", "workbook-runtime", {})
    return host


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--resource-group", required=True)
    parser.add_argument(
        "--allow",
        action="append",
        default=[],
        metavar="USER",
        help="User principal name or object ID allowed to sign in; repeat for more people. "
        "The list is complete: without it only the signed-in user is allowed.",
    )
    parser.add_argument("--app-name", default=DEFAULT_APP_NAME)
    arguments = parser.parse_args(argv)
    try:
        host = enable(arguments)
    except EnableError as error:
        print(f"Stopped: {error}", file=sys.stderr)
        return 1
    print(f"Done. The console is at https://{host}/ once the runtime pipeline has published it.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
