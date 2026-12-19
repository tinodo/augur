#!/usr/bin/env python3
"""Create, configure and verify this public repository against its checked-in baseline.

The private execution manifest pins raw bytes from the execution checkout. Windows CRLF
and LF-only Git blobs therefore need separately recorded hashes; a checkout that does
not match its pinned byte format fails closed before any API write.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any


SCRIPT = Path(__file__).resolve()
ROOT = SCRIPT.parents[2]
BASELINE = SCRIPT.with_name("baseline.json")
API_HOST = "github.com"
API_VERSION = "2026-03-10"
ACCEPT = "Accept: application/vnd.github+json"
SEED_PATHS = {
    ".gitignore",
    "CONTRIBUTING.md",
    "LICENSE",
    "README.md",
    "SECURITY.md",
}
REPOSITORY_UPDATE_FIELDS = {
    "has_issues",
    "has_discussions",
    "has_projects",
    "has_wiki",
    "allow_squash_merge",
    "allow_merge_commit",
    "allow_rebase_merge",
    "allow_auto_merge",
    "delete_branch_on_merge",
}


def selected_action_patterns(actions: dict[str, Any]) -> list[str]:
    selected = actions.get("selected")
    pins = actions.get("selected_action_pins")
    if (
        not isinstance(selected, dict)
        or selected.get("patterns_allowed") != []
        or not isinstance(pins, list)
        or not pins
    ):
        raise BootstrapError("The selected-action baseline is incomplete.")
    patterns: list[str] = []
    for pin in pins:
        if (
            not isinstance(pin, dict)
            or set(pin) != {"owner", "name", "commit"}
            or not isinstance(pin["owner"], str)
            or not isinstance(pin["name"], str)
            or not isinstance(pin["commit"], str)
            or re.fullmatch(
                r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?",
                pin["owner"],
            )
            is None
            or re.fullmatch(
                r"[A-Za-z0-9_.-]+",
                pin["name"],
            )
            is None
            or re.fullmatch(r"[0-9a-f]{40}", pin["commit"]) is None
        ):
            raise BootstrapError("The selected-action pin is invalid.")
        patterns.append(
            pin["owner"] + "/" + pin["name"] + "@" + pin["commit"]
        )
    if len(patterns) != len(set(patterns)):
        raise BootstrapError("The selected-action baseline is duplicated.")
    return sorted(patterns)


class BootstrapError(RuntimeError):
    pass


def run(command: list[str], *, input_text: str | None = None) -> str:
    environment = os.environ.copy()
    if command and command[0] == "git":
        environment["GIT_NO_REPLACE_OBJECTS"] = "1"
    result = subprocess.run(
        command,
        cwd=ROOT,
        input=input_text,
        env=environment,
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode:
        detail = result.stderr.strip() or result.stdout.strip() or "command failed"
        raise BootstrapError(f"{' '.join(command[:3])}: {detail}")
    return result.stdout


def api(
    endpoint: str,
    *,
    method: str = "GET",
    payload: object | None = None,
    allow_missing: bool = False,
) -> Any:
    command = [
        "gh",
        "api",
        "--hostname",
        API_HOST,
        endpoint,
        "--method",
        method,
        "-H",
        ACCEPT,
        "-H",
        f"X-GitHub-Api-Version: {API_VERSION}",
    ]
    encoded = None if payload is None else json.dumps(payload, separators=(",", ":"))
    if encoded is not None:
        command.extend(["--input", "-"])
    result = subprocess.run(
        command,
        cwd=ROOT,
        input=encoded,
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode:
        detail = (result.stderr or result.stdout).strip()
        if allow_missing and ("HTTP 404" in detail or "Not Found" in detail):
            return None
        raise BootstrapError(f"GitHub API {method} {endpoint}: {detail}")
    if not result.stdout.strip():
        return {}
    return json.loads(result.stdout)


def api_status(endpoint: str) -> int | None:
    result = subprocess.run(
        [
            "gh",
            "api",
            "--hostname",
            API_HOST,
            "--include",
            endpoint,
            "--method",
            "GET",
            "-H",
            ACCEPT,
            "-H",
            f"X-GitHub-Api-Version: {API_VERSION}",
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode:
        detail = (result.stderr or result.stdout).strip()
        if "HTTP 404" in detail or "Not Found" in detail:
            return None
        raise BootstrapError(f"GitHub API status GET {endpoint}: {detail}")
    match = re.search(r"^HTTP/[\d.]+\s+(\d{3})", result.stdout, re.MULTILINE)
    if not match:
        raise BootstrapError(f"GitHub API status GET {endpoint}: no HTTP status line")
    return int(match.group(1))


def load_json(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as error:
        raise BootstrapError(f"Missing required file: {path}") from error
    except json.JSONDecodeError as error:
        raise BootstrapError(f"Invalid JSON in {path}: {error}") from error
    if not isinstance(value, dict):
        raise BootstrapError(f"Expected a JSON object: {path}")
    return value


def load_baseline() -> dict[str, Any]:
    value = load_json(BASELINE)
    return validate_baseline(value)


def load_baseline_bytes(raw: bytes) -> dict[str, Any]:
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise BootstrapError("The pinned baseline is not valid UTF-8 JSON.") from error
    return validate_baseline(value)


def validate_baseline(value: dict[str, Any]) -> dict[str, Any]:
    if value.get("schema_version") != 1:
        raise BootstrapError("Unsupported baseline schema.")
    actions = value.get("actions")
    if not isinstance(actions, dict):
        raise BootstrapError("The settings baseline has no Actions policy.")
    actions["selected"]["patterns_allowed"] = selected_action_patterns(actions)
    return value


def load_manifest(path_text: str) -> tuple[Path, dict[str, Any]]:
    path = Path(path_text).resolve()
    try:
        path.relative_to(ROOT.resolve())
    except ValueError:
        pass
    else:
        raise BootstrapError("The execution manifest must stay outside the public checkout.")
    value = load_json(path)
    if value.get("schema_version") != 1:
        raise BootstrapError("Unsupported execution manifest schema.")
    if value.get("api_host") != API_HOST or value.get("api_version") != API_VERSION:
        raise BootstrapError("The execution manifest pins a different GitHub API.")
    owner = value.get("owner")
    if (
        not isinstance(owner, dict)
        or not isinstance(owner.get("login"), str)
        or not isinstance(owner.get("id"), int)
    ):
        raise BootstrapError("The execution manifest has no exact owner.")
    repositories = value.get("repositories")
    if not isinstance(repositories, dict) or len(repositories) != 2:
        raise BootstrapError("The execution manifest must name exactly two repositories.")
    if ROOT.name not in repositories:
        raise BootstrapError("The current checkout is not named in the execution manifest.")
    for name, entry in repositories.items():
        if not re.fullmatch(r"[a-z0-9][a-z0-9.-]*", name):
            raise BootstrapError("The execution manifest contains an invalid repository name.")
        if not isinstance(entry, dict) or entry.get("local_folder") != name:
            raise BootstrapError(f"Manifest entry {name} has the wrong local folder.")
        seed = entry.get("seed_commit")
        if not isinstance(seed, str) or not re.fullmatch(r"[0-9a-f]{40}", seed):
            raise BootstrapError(f"Manifest entry {name} has no pinned seed commit.")
        repository_id = entry.get("repository_id")
        if repository_id is not None and not isinstance(repository_id, int):
            raise BootstrapError(f"Manifest entry {name} has an invalid repository ID.")
        if not isinstance(entry.get("tool_sha256"), dict):
            raise BootstrapError(f"Manifest entry {name} has no tool hashes.")
    return path, value


def save_manifest(path: Path, manifest: dict[str, Any]) -> None:
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=path.name + ".",
        suffix=".tmp",
        dir=path.parent,
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(manifest, indent=2, ensure_ascii=True) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        if temporary.exists():
            temporary.unlink()


@contextmanager
def manifest_lock(path_text: str):
    path = Path(path_text).resolve()
    lock = path.with_name(path.name + ".lock")
    try:
        descriptor = os.open(
            lock,
            os.O_CREAT | os.O_EXCL | os.O_WRONLY,
            0o600,
        )
    except FileExistsError as error:
        raise BootstrapError(
            f"Another WP-012 invocation holds the manifest lock: {lock}"
        ) from error
    try:
        os.write(descriptor, f"{os.getpid()}\n".encode("ascii"))
        os.close(descriptor)
        yield path
    finally:
        if lock.exists():
            lock.unlink()


def current_entry(manifest: dict[str, Any]) -> dict[str, Any]:
    return manifest["repositories"][ROOT.name]


def read_verified_tools(entry: dict[str, Any]) -> dict[str, bytes]:
    expected = {
        "configure.py": SCRIPT,
        "scan.py": SCRIPT.with_name("scan.py"),
        "baseline.json": BASELINE,
    }
    raw = {name: path.read_bytes() for name, path in expected.items()}
    actual = {
        name: hashlib.sha256(content).hexdigest()
        for name, content in raw.items()
    }
    if entry.get("tool_sha256") != actual:
        raise BootstrapError(
            "The tool hashes differ from the private execution manifest; review is stale."
        )
    return raw


def github_user() -> dict[str, Any]:
    user = api("user")
    if not isinstance(user, dict) or not user.get("login") or not user.get("id"):
        raise BootstrapError("The signed-in GitHub user is not available.")
    return user


def assert_owner(manifest: dict[str, Any], user: dict[str, Any]) -> None:
    expected = manifest["owner"]
    if user.get("login") != expected["login"] or user.get("id") != expected["id"]:
        raise BootstrapError("The signed-in GitHub account is not the manifest owner.")


def repository_slug(manifest: dict[str, Any]) -> str:
    return f"{manifest['owner']['login']}/{ROOT.name}"


def require_public_repository(
    manifest: dict[str, Any], user: dict[str, Any]
) -> dict[str, Any]:
    slug = repository_slug(manifest)
    repository = api(f"repos/{slug}")
    entry = current_entry(manifest)
    expected_id = entry.get("repository_id")
    if repository.get("id") != expected_id:
        raise BootstrapError("The live repository ID does not match the private manifest.")
    if repository.get("full_name") != slug:
        raise BootstrapError("GitHub resolved a different repository name.")
    if repository.get("visibility") != "public" or repository.get("private"):
        raise BootstrapError("The repository is not public; this tool never changes visibility.")
    if repository.get("owner", {}).get("id") != user["id"]:
        raise BootstrapError("The repository is not owned by the signed-in account.")
    return repository


def verify_all_target_names(manifest: dict[str, Any], creating: bool) -> None:
    owner = manifest["owner"]["login"]
    for name, entry in manifest["repositories"].items():
        live = api(f"repos/{owner}/{name}", allow_missing=True)
        recorded = entry.get("repository_id")
        if recorded is None:
            if live is not None:
                raise BootstrapError(
                    f"{owner}/{name} exists but is not recorded in the private manifest."
                )
        elif (
            live is None
            or live.get("id") != recorded
            or live.get("full_name") != f"{owner}/{name}"
        ):
            raise BootstrapError(f"{owner}/{name} does not match its recorded repository ID.")
    if not creating:
        return
    if current_entry(manifest).get("repository_id") is not None:
        raise BootstrapError("This repository is already recorded; use resume or apply.")


def parse_remote(remote: str) -> tuple[str, str]:
    https_prefix = "https://github.com/"
    ssh_prefix = "git" + chr(64) + "github.com:"
    if remote.startswith(https_prefix):
        path = remote[len(https_prefix) :]
    elif remote.startswith(ssh_prefix):
        path = remote[len(ssh_prefix) :]
    else:
        raise BootstrapError("origin is not a normal GitHub repository URL.")
    if path.endswith(".git"):
        path = path[:-4]
    parts = path.split("/")
    if len(parts) != 2 or not all(parts):
        raise BootstrapError("origin is not a normal GitHub repository URL.")
    return parts[0], parts[1]


def remote_url() -> str | None:
    result = subprocess.run(
        ["git", "config", "--get", "remote.origin.url"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode:
        return None
    return result.stdout.strip() or None


def remote_urls(*, push: bool) -> list[str]:
    command = ["git", "remote", "get-url"]
    if push:
        command.append("--push")
    command.extend(["--all", "origin"])
    result = run(command)
    return [line.strip() for line in result.splitlines() if line.strip()]


def verify_origin(manifest: dict[str, Any]) -> None:
    remote = remote_url()
    if remote is None:
        raise BootstrapError("origin is missing.")
    owner, name = parse_remote(remote)
    if f"{owner}/{name}" != repository_slug(manifest):
        raise BootstrapError("origin points to a different repository.")
    expected = f"https://github.com/{repository_slug(manifest)}.git"
    if remote_urls(push=False) != [expected]:
        raise BootstrapError("origin does not have exactly the canonical fetch URL.")
    if remote_urls(push=True) != [expected]:
        raise BootstrapError("origin does not have exactly the canonical push URL.")


def run_verified_scanner(tool_bytes: dict[str, bytes], seed: str) -> None:
    scanner_path = SCRIPT.with_name("scan.py")
    namespace = {
        "__name__": "wp012_verified_scan",
        "__file__": str(scanner_path),
        "__package__": None,
    }
    executable = compile(tool_bytes["scan.py"], str(scanner_path), "exec")
    exec(executable, namespace)
    previous_argv = sys.argv
    try:
        sys.argv = [str(scanner_path), "--commit", seed]
        result = namespace["main"]()
    finally:
        sys.argv = previous_argv
    if result != 0:
        raise BootstrapError("The pinned seed commit did not pass the hygiene scan.")


def ensure_local_seed(
    manifest: dict[str, Any],
    tool_bytes: dict[str, bytes],
    *,
    require_no_origin: bool,
) -> str:
    entry = current_entry(manifest)
    seed = entry["seed_commit"]
    actual_root = Path(run(["git", "rev-parse", "--show-toplevel"]).strip()).resolve()
    if actual_root != ROOT.resolve():
        raise BootstrapError("The script is not running in its own checkout root.")
    if run(["git", "branch", "--show-current"]).strip() != "main":
        raise BootstrapError("The seed checkout must be on main.")
    if run(["git", "rev-parse", "HEAD"]).strip() != seed:
        raise BootstrapError("HEAD is not the seed commit pinned by the private manifest.")
    if run(["git", "rev-list", "--count", "HEAD"]).strip() != "1":
        raise BootstrapError("The seed checkout must contain exactly one commit.")
    ancestry = run(["git", "rev-list", "--parents", "-n", "1", seed]).split()
    if ancestry != [seed]:
        raise BootstrapError("The pinned seed commit is not a raw root commit.")
    tree = set(run(["git", "ls-tree", "-r", "--name-only", "HEAD"]).splitlines())
    if tree != SEED_PATHS:
        raise BootstrapError(
            "The seed commit must contain exactly: "
            + ", ".join(sorted(SEED_PATHS))
        )
    if run(["git", "diff", "--name-only"]).strip():
        raise BootstrapError("Tracked seed files differ from the pinned commit.")
    if run(["git", "diff", "--cached", "--name-only"]).strip():
        raise BootstrapError("The index contains a staged change.")
    if require_no_origin and remote_url() is not None:
        raise BootstrapError("origin already exists; use resume, apply or verify.")
    run_verified_scanner(tool_bytes, seed)
    return seed


def first_paragraph_from_commit(seed: str) -> str:
    readme = run(["git", "show", f"{seed}:README.md"])
    prose = [
        line.strip()
        for line in readme.splitlines()
        if line.strip() and not line.startswith("#") and not line.startswith("**")
    ]
    if not prose:
        raise BootstrapError("The seed README has no product description.")
    return prose[0]


def security_analysis_payload() -> dict[str, Any]:
    return {
        "security_and_analysis": {
            "secret_scanning": {"status": "enabled"},
            "secret_scanning_push_protection": {"status": "enabled"},
        }
    }


def verify_prepush_security(
    manifest: dict[str, Any], problems: list[str]
) -> None:
    repository = api(f"repos/{repository_slug(manifest)}")
    if repository.get("has_issues") is not False:
        problems.append("Issues are not off before the seed push.")
    analysis = repository.get("security_and_analysis", {})
    for key in ("secret_scanning", "secret_scanning_push_protection"):
        if analysis.get(key, {}).get("status") != "enabled":
            problems.append(f"{key} is not enabled before the seed push.")
    reporting = api(
        f"repos/{repository_slug(manifest)}/private-vulnerability-reporting"
    )
    if not reporting.get("enabled"):
        problems.append("Private vulnerability reporting is not enabled.")
    if api_status(
        f"repos/{repository_slug(manifest)}/vulnerability-alerts"
    ) != 204:
        problems.append("Dependabot vulnerability alerts are not enabled (GET is not 204).")
    fixes = api(
        f"repos/{repository_slug(manifest)}/automated-security-fixes",
        allow_missing=True,
    )
    if (
        not isinstance(fixes, dict)
        or fixes.get("enabled") is not True
        or fixes.get("paused") is not False
    ):
        problems.append("Dependabot automated security fixes are not active.")


def apply_prepush_security(manifest: dict[str, Any]) -> None:
    slug = repository_slug(manifest)
    repository = api(f"repos/{slug}")
    reporting = api(
        f"repos/{slug}/private-vulnerability-reporting", allow_missing=True
    )
    if repository.get("has_issues") and (not reporting or not reporting.get("enabled")):
        raise BootstrapError("Issues are enabled before private vulnerability reporting.")
    if not repository.get("has_issues"):
        api(
            f"repos/{slug}",
            method="PATCH",
            payload={
                **security_analysis_payload(),
                "has_issues": False,
                "has_discussions": False,
                "has_projects": False,
                "has_wiki": False,
            },
        )
    else:
        api(
            f"repos/{slug}",
            method="PATCH",
            payload=security_analysis_payload(),
        )
    api(f"repos/{slug}/vulnerability-alerts", method="PUT")
    api(f"repos/{slug}/automated-security-fixes", method="PUT")
    api(f"repos/{slug}/private-vulnerability-reporting", method="PUT")
    problems: list[str] = []
    verify_prepush_security(manifest, problems)
    if problems:
        raise BootstrapError(
            "Pre-push security is not proven:\n- " + "\n- ".join(problems)
        )


def main_ref(manifest: dict[str, Any]) -> dict[str, Any] | None:
    return api(
        f"repos/{repository_slug(manifest)}/git/ref/heads/main",
        allow_missing=True,
    )


def remote_main_sha(manifest: dict[str, Any]) -> str | None:
    add_origin(manifest)
    output = run(
        [
            "git",
            "-c",
            "http.followRedirects=false",
            "ls-remote",
            "--refs",
            "origin",
            "refs/heads/main",
        ]
    ).strip()
    if not output:
        return None
    lines = output.splitlines()
    if len(lines) != 1:
        raise BootstrapError("origin returned multiple main references.")
    fields = lines[0].split()
    if len(fields) != 2 or fields[1] != "refs/heads/main":
        raise BootstrapError("origin returned an unexpected main reference.")
    return fields[0]


def require_seed_on_main(manifest: dict[str, Any]) -> None:
    ref = main_ref(manifest)
    if ref is None:
        raise BootstrapError("The live main branch does not exist.")
    if ref.get("object", {}).get("sha") != current_entry(manifest)["seed_commit"]:
        raise BootstrapError("The live main branch does not point to the pinned seed commit.")


def add_origin(manifest: dict[str, Any]) -> None:
    remote = remote_url()
    expected = f"https://github.com/{repository_slug(manifest)}.git"
    if remote is None:
        run(["git", "remote", "add", "origin", expected])
    else:
        if parse_remote(remote) != (
            manifest["owner"]["login"],
            ROOT.name,
        ):
            raise BootstrapError("origin points to a different repository.")
    if remote_urls(push=False) != [expected]:
        raise BootstrapError("origin has an unexpected fetch URL.")
    if remote_urls(push=True) != [expected]:
        raise BootstrapError("origin has an unexpected push URL.")
    verify_origin(manifest)


def prepare_push_intent(
    path: Path,
    manifest: dict[str, Any],
    seed: str,
) -> None:
    add_origin(manifest)
    if remote_main_sha(manifest) is not None:
        raise BootstrapError(
            "main already exists before a push intent was recorded; refusing to adopt it."
        )
    current_entry(manifest)["phase"] = "push-ready"
    save_manifest(path, manifest)


def push_seed(manifest: dict[str, Any], seed: str) -> None:
    add_origin(manifest)
    existing = remote_main_sha(manifest)
    if existing is not None:
        if existing == seed:
            require_seed_on_main(manifest)
            return
        raise BootstrapError("A different main branch already exists; refusing to push.")
    run(
        [
            "git",
            "-c",
            "http.followRedirects=false",
            "push",
            "--no-follow-tags",
            "--no-recurse-submodules",
            "--set-upstream",
            "origin",
            f"{seed}^{{commit}}:refs/heads/main",
        ]
    )
    require_seed_on_main(manifest)


def apply_repository_settings(
    manifest: dict[str, Any], baseline: dict[str, Any]
) -> None:
    slug = repository_slug(manifest)
    reporting = api(f"repos/{slug}/private-vulnerability-reporting")
    if not reporting.get("enabled"):
        raise BootstrapError("Refusing to enable Issues before private vulnerability reporting.")
    payload = {
        key: value
        for key, value in baseline["repository"].items()
        if key != "has_issues"
    }
    if set(payload) - REPOSITORY_UPDATE_FIELDS:
        raise BootstrapError("The repository baseline contains a field that is not allowlisted.")
    api(f"repos/{slug}", method="PATCH", payload=payload)


def ruleset_body(value: dict[str, Any]) -> dict[str, Any]:
    return {
        key: value[key]
        for key in (
            "name",
            "target",
            "enforcement",
            "conditions",
            "rules",
            "bypass_actors",
        )
    }


def apply_rulesets(
    path: Path,
    manifest: dict[str, Any],
    baseline: dict[str, Any],
) -> None:
    slug = repository_slug(manifest)
    entry = current_entry(manifest)
    recorded = entry.setdefault("ruleset_ids", {})
    existing = api(f"repos/{slug}/rulesets?includes_parents=false")
    by_id = {item["id"]: item for item in existing}
    expected_names = {item["name"] for item in baseline["rulesets"]}
    unexpected = [
        item
        for item in existing
        if item["id"] not in recorded.values() or item["name"] not in expected_names
    ]
    if unexpected:
        raise BootstrapError(
            "Unexpected or unrecorded repository rulesets exist: "
            + ", ".join(item["name"] for item in unexpected)
        )
    for wanted in baseline["rulesets"]:
        recorded_id = recorded.get(wanted["name"])
        if recorded_id is None:
            created = api(
                f"repos/{slug}/rulesets",
                method="POST",
                payload=ruleset_body(wanted),
            )
            recorded[wanted["name"]] = created["id"]
            save_manifest(path, manifest)
        else:
            current = by_id.get(recorded_id)
            if (
                current is None
                or current.get("source_type") != "Repository"
                or current.get("source") != slug
                or current.get("name") != wanted["name"]
            ):
                raise BootstrapError(
                    f"Ruleset {wanted['name']} is not the recorded repository ruleset."
                )
            api(
                f"repos/{slug}/rulesets/{recorded_id}",
                method="PUT",
                payload=ruleset_body(wanted),
            )


def apply_actions(manifest: dict[str, Any], baseline: dict[str, Any]) -> None:
    base = f"repos/{repository_slug(manifest)}/actions/permissions"
    api(base, method="PUT", payload=baseline["actions"]["permissions"])
    api(
        f"{base}/selected-actions",
        method="PUT",
        payload=baseline["actions"]["selected"],
    )
    api(
        f"{base}/workflow",
        method="PUT",
        payload=baseline["actions"]["workflow"],
    )
    api(
        f"{base}/fork-pr-contributor-approval",
        method="PUT",
        payload=baseline["actions"]["fork_approval"],
    )


def apply_pages(manifest: dict[str, Any], baseline: dict[str, Any]) -> None:
    slug = repository_slug(manifest)
    current = api(f"repos/{slug}/pages", allow_missing=True)
    if current is None:
        api(
            f"repos/{slug}/pages",
            method="POST",
            payload={"build_type": baseline["pages"]["build_type"]},
        )
        return
    if (
        current.get("build_type") != baseline["pages"]["build_type"]
        or current.get("public") is not baseline["pages"]["public"]
    ):
        raise BootstrapError(
            "An existing Pages site differs from the reviewed workflow baseline."
        )
    https_state = current.get("https_enforced")
    if https_state is True:
        return
    if https_state is not False:
        raise BootstrapError(
            "An existing Pages HTTPS state is unknown; refusing to overwrite it."
        )
    api(
        f"repos/{slug}/pages",
        method="PUT",
        payload={"https_enforced": True},
    )


def apply_environments(
    manifest: dict[str, Any],
    baseline: dict[str, Any],
    user: dict[str, Any],
) -> None:
    plan = plan_partial_recovery(manifest, baseline, user)
    apply_partial_recovery(manifest, baseline, user, plan)


def rule_problems(
    actual: dict[str, Any],
    wanted: dict[str, Any],
    label: str,
) -> list[str]:
    problems: list[str] = []
    actual_rules = actual.get("rules") or []
    wanted_rules = wanted.get("rules") or []
    actual_by_type = {rule.get("type"): rule for rule in actual_rules}
    wanted_types = {rule.get("type") for rule in wanted_rules}
    if set(actual_by_type) != wanted_types or len(actual_rules) != len(wanted_rules):
        problems.append(f"{label}: rule types differ")
        return problems
    for wanted_rule in wanted_rules:
        actual_rule = actual_by_type[wanted_rule["type"]]
        for key, expected in wanted_rule.get("parameters", {}).items():
            if actual_rule.get("parameters", {}).get(key) != expected:
                problems.append(
                    f"{label} {wanted_rule['type']} parameter {key}: mismatch"
                )
    return problems


def verify_rulesets(
    manifest: dict[str, Any],
    baseline: dict[str, Any],
    problems: list[str],
) -> None:
    slug = repository_slug(manifest)
    rows = api(f"repos/{slug}/rulesets?includes_parents=false")
    recorded = current_entry(manifest).get("ruleset_ids", {})
    expected_names = {item["name"] for item in baseline["rulesets"]}
    by_name = {item["name"]: item for item in rows}
    if set(by_name) != expected_names:
        problems.append(
            f"rulesets: expected {sorted(expected_names)!r}, got {sorted(by_name)!r}"
        )
        return
    for wanted in baseline["rulesets"]:
        summary = by_name[wanted["name"]]
        if summary.get("source_type") != "Repository" or summary.get("source") != slug:
            problems.append(f"ruleset {wanted['name']}: not repository-scoped")
        if recorded.get(wanted["name"]) != summary.get("id"):
            problems.append(f"ruleset {wanted['name']}: unrecorded ID")
        actual = api(f"repos/{slug}/rulesets/{summary['id']}")
        for key in ("target", "enforcement", "conditions"):
            if actual.get(key) != wanted[key]:
                problems.append(f"ruleset {wanted['name']} {key}: mismatch")
        if actual.get("bypass_actors") != []:
            problems.append(f"ruleset {wanted['name']}: bypass actors are present")
        problems.extend(
            rule_problems(actual, wanted, f"ruleset {wanted['name']}")
        )
    effective = api(f"repos/{slug}/rules/branches/main?per_page=100")
    main = next(item for item in baseline["rulesets"] if item["name"] == "main")
    problems.extend(rule_problems({"rules": effective}, main, "effective main"))


def verify_actions(
    manifest: dict[str, Any],
    baseline: dict[str, Any],
    problems: list[str],
) -> None:
    base = f"repos/{repository_slug(manifest)}/actions/permissions"
    actual = api(base)
    for key, expected in baseline["actions"]["permissions"].items():
        if actual.get(key) != expected:
            problems.append(f"Actions permissions {key}: mismatch")
    selected = api(f"{base}/selected-actions")
    for key, expected in baseline["actions"]["selected"].items():
        value = selected.get(key)
        if key == "patterns_allowed":
            value = sorted(value or [])
            expected = sorted(expected)
        if value != expected:
            problems.append(f"Actions selected {key}: mismatch")
    workflow = api(f"{base}/workflow")
    for key, expected in baseline["actions"]["workflow"].items():
        if workflow.get(key) != expected:
            problems.append(f"Actions workflow {key}: mismatch")
    fork = api(f"{base}/fork-pr-contributor-approval")
    if (
        fork.get("approval_policy")
        != baseline["actions"]["fork_approval"]["approval_policy"]
    ):
        problems.append("Actions fork-run approval: mismatch")


def verify_pages(
    manifest: dict[str, Any],
    baseline: dict[str, Any],
    problems: list[str],
    *,
    allow_pending_https: bool = False,
) -> None:
    pages = api(f"repos/{repository_slug(manifest)}/pages", allow_missing=True)
    if pages is None:
        problems.append("Pages: not configured")
        return
    wanted = baseline["pages"]
    for key in ("build_type", "https_enforced", "public"):
        if (
            key == "https_enforced"
            and allow_pending_https
            and pages.get(key) is False
        ):
            continue
        if pages.get(key) != wanted[key]:
            problems.append(f"Pages {key}: mismatch")


def verify_environments(
    manifest: dict[str, Any],
    baseline: dict[str, Any],
    user: dict[str, Any],
    problems: list[str],
) -> None:
    slug = repository_slug(manifest)
    try:
        actual_inventory = environment_inventory(slug)
    except BootstrapError as error:
        problems.append(f"environment inventory: {error}")
        return
    actual_names = set(actual_inventory)
    expected_names = {
        item["name"].casefold() for item in baseline["environments"]
    }
    if actual_names != expected_names:
        problems.append(
            f"environments: expected {sorted(expected_names)!r}, "
            f"got {sorted(actual_names)!r}"
        )
    for wanted in baseline["environments"]:
        if wanted["name"].casefold() not in actual_names:
            continue
        actual = api(f"repos/{slug}/environments/{wanted['name']}")
        if actual.get("deployment_branch_policy") != {
            "protected_branches": False,
            "custom_branch_policies": True,
        }:
            problems.append(
                f"environment {wanted['name']} custom branch policy: mismatch"
            )
        if "can_admins_bypass" in wanted:
            if actual.get("can_admins_bypass") is not wanted["can_admins_bypass"]:
                problems.append(
                    f"environment {wanted['name']} administrator bypass: "
                    f"expected {wanted['can_admins_bypass']!r}, "
                    f"got {actual.get('can_admins_bypass')!r}"
                )
        try:
            policy_pairs = deployment_policy_inventory(slug, wanted["name"])
        except BootstrapError as error:
            problems.append(f"environment {wanted['name']} policy inventory: {error}")
            continue
        actual_policy = sorted(
            [
                {"name": name, "type": policy_type}
                for name, policy_type in policy_pairs
            ],
            key=lambda item: (item["type"], item["name"]),
        )
        if actual_policy != sorted(
            wanted["branches"], key=lambda item: (item["type"], item["name"])
        ):
            problems.append(f"environment {wanted['name']} branch policies: mismatch")
        reviewer_rules = [
            rule
            for rule in actual.get("protection_rules", [])
            if rule.get("type") == "required_reviewers"
        ]
        expected_rule_types = {"branch_policy"}
        if wanted["reviewers"]:
            expected_rule_types.add("required_reviewers")
        actual_rule_types = [
            rule.get("type") for rule in actual.get("protection_rules", [])
        ]
        if len(actual_rule_types) != len(expected_rule_types) or set(
            actual_rule_types
        ) != expected_rule_types:
            problems.append(
                f"environment {wanted['name']} protection rule types: mismatch"
            )
        if wanted["reviewers"]:
            if len(reviewer_rules) != 1:
                problems.append(
                    f"environment {wanted['name']}: expected one reviewer rule"
                )
            else:
                rule = reviewer_rules[0]
                reviewers = rule.get("reviewers", [])
                reviewer_ids = [
                    item.get("reviewer", {}).get("id") for item in reviewers
                ]
                reviewer_types = [item.get("type") for item in reviewers]
                if (
                    reviewer_ids != [user["id"]]
                    or reviewer_types != ["User"]
                    or rule.get("prevent_self_review") is not False
                ):
                    problems.append(
                        f"environment {wanted['name']}: owner review rule mismatch"
                    )
        elif reviewer_rules:
            problems.append(f"environment {wanted['name']}: unexpected reviewer rule")
        for collection, expected_key, label in (
            ("secrets", "secret_names", "secrets"),
            ("variables", "variable_names", "variables"),
        ):
            try:
                actual_names = collection_names(
                    api(
                        f"repos/{slug}/environments/"
                        f"{wanted['name']}/{collection}"
                    ),
                    collection,
                )
            except BootstrapError as error:
                problems.append(
                    f"environment {wanted['name']} {label} inventory: {error}"
                )
                continue
            if actual_names != set(wanted[expected_key]):
                problems.append(
                    f"environment {wanted['name']}: {label} differ"
                )
        try:
            custom_rules = custom_deployment_rules(slug, wanted["name"])
            if custom_rules:
                problems.append(
                    f"environment {wanted['name']}: custom protection rules exist"
                )
        except BootstrapError as error:
            problems.append(
                f"environment {wanted['name']} custom-rule inventory: {error}"
            )


def verify_security(
    manifest: dict[str, Any],
    problems: list[str],
) -> None:
    slug = repository_slug(manifest)
    repository = api(f"repos/{slug}")
    analysis = repository.get("security_and_analysis", {})
    for key in ("secret_scanning", "secret_scanning_push_protection"):
        if analysis.get(key, {}).get("status") != "enabled":
            problems.append(f"security {key}: mismatch")
    reporting = api(f"repos/{slug}/private-vulnerability-reporting")
    if not reporting.get("enabled"):
        problems.append("private vulnerability reporting: disabled")
    if api_status(f"repos/{slug}/vulnerability-alerts") != 204:
        problems.append("Dependabot vulnerability alerts: disabled or ambiguous")
    fixes = api(f"repos/{slug}/automated-security-fixes", allow_missing=True)
    if (
        not isinstance(fixes, dict)
        or fixes.get("enabled") is not True
        or fixes.get("paused") is not False
    ):
        problems.append("Dependabot automated security fixes: not active")


def verify_once(
    manifest: dict[str, Any],
    baseline: dict[str, Any],
    user: dict[str, Any],
    *,
    issues_expected: bool,
) -> list[str]:
    problems: list[str] = []
    repository = require_public_repository(manifest, user)
    if repository.get("default_branch") != "main":
        problems.append("default branch is not main")
    if (repository.get("license") or {}).get("spdx_id") != "MIT":
        problems.append("MIT licence is not detected")
    for key, expected in baseline["repository"].items():
        wanted = issues_expected if key == "has_issues" else expected
        if repository.get(key) is not wanted:
            problems.append(
                f"repository {key}: expected {wanted!r}, got {repository.get(key)!r}"
            )
    verify_security(manifest, problems)
    verify_rulesets(manifest, baseline, problems)
    verify_actions(manifest, baseline, problems)
    verify_pages(manifest, baseline, problems)
    verify_environments(manifest, baseline, user, problems)
    for endpoint, label in (
        (
            f"repos/{repository_slug(manifest)}/actions/secrets",
            "repository secrets",
        ),
        (
            f"repos/{repository_slug(manifest)}/actions/variables",
            "repository variables",
        ),
    ):
        if api(endpoint).get("total_count") != 0:
            problems.append(f"{label}: values exist")
    return problems


def verify_core_controls(
    manifest: dict[str, Any],
    baseline: dict[str, Any],
    user: dict[str, Any],
    *,
    allow_pending_pages_https: bool = False,
) -> list[str]:
    problems: list[str] = []
    repository = require_public_repository(manifest, user)
    if repository.get("default_branch") != "main":
        problems.append("default branch is not main")
    if (repository.get("license") or {}).get("spdx_id") != "MIT":
        problems.append("MIT licence is not detected")
    for key, expected in baseline["repository"].items():
        wanted = False if key == "has_issues" else expected
        if repository.get(key) is not wanted:
            problems.append(
                f"repository {key}: expected {wanted!r}, got {repository.get(key)!r}"
            )
    verify_security(manifest, problems)
    verify_rulesets(manifest, baseline, problems)
    verify_actions(manifest, baseline, problems)
    verify_pages(
        manifest,
        baseline,
        problems,
        allow_pending_https=allow_pending_pages_https,
    )
    for endpoint, label in (
        (
            f"repos/{repository_slug(manifest)}/actions/secrets",
            "repository secrets",
        ),
        (
            f"repos/{repository_slug(manifest)}/actions/variables",
            "repository variables",
        ),
    ):
        if api(endpoint).get("total_count") != 0:
            problems.append(f"{label}: values exist")
    return problems


def environment_payload(
    wanted: dict[str, Any], user: dict[str, Any]
) -> dict[str, Any]:
    payload = {
        "wait_timer": 0,
        "prevent_self_review": wanted["prevent_self_review"],
        "reviewers": (
            [{"type": "User", "id": user["id"]}]
            if wanted["reviewers"]
            else []
        ),
        "deployment_branch_policy": {
            "protected_branches": False,
            "custom_branch_policies": True,
        },
    }
    if "can_admins_bypass" in wanted:
        payload["can_admins_bypass"] = wanted["can_admins_bypass"]
    return payload


def environment_inventory(slug: str) -> dict[str, str]:
    value = api(f"repos/{slug}/environments")
    if (
        not isinstance(value, dict)
        or type(value.get("total_count")) is not int
        or not isinstance(value.get("environments"), list)
    ):
        raise BootstrapError(
            "GitHub did not return a complete environment inventory."
        )
    names: list[str] = []
    for item in value["environments"]:
        if not isinstance(item, dict) or not isinstance(item.get("name"), str):
            raise BootstrapError("GitHub returned an invalid environment inventory item.")
        names.append(item["name"])
    if value["total_count"] != len(names) or len({name.casefold() for name in names}) != len(names):
        raise BootstrapError("The GitHub environment inventory is incomplete or duplicated.")
    return {name.casefold(): name for name in names}


def custom_deployment_rules(slug: str, environment: str) -> list[dict[str, Any]]:
    value = api(
        f"repos/{slug}/environments/{environment}/deployment_protection_rules"
    )
    if not isinstance(value, dict):
        raise BootstrapError(
            f"GitHub did not return a JSON object for {environment} custom rules."
        )
    rules = value.get("custom_deployment_protection_rules")
    count = value.get("total_count")
    if type(count) is not int or not isinstance(rules, list):
        raise BootstrapError(
            f"GitHub did not return a complete custom-rule inventory for {environment}."
        )
    if count != len(rules) or any(
        not isinstance(rule, dict) or rule.get("enabled") is not True
        for rule in rules
    ):
        raise BootstrapError(
            f"GitHub returned an invalid custom-rule inventory for {environment}."
        )
    return rules


def collection_names(payload: Any, key: str) -> set[str]:
    if not isinstance(payload, dict):
        raise BootstrapError(f"GitHub returned an invalid {key} inventory.")
    rows = payload.get(key)
    count = payload.get("total_count")
    if type(count) is not int or not isinstance(rows, list):
        raise BootstrapError(f"GitHub returned an incomplete {key} inventory.")
    names = [row.get("name") for row in rows if isinstance(row, dict)]
    if (
        len(names) != len(rows)
        or count != len(names)
        or any(not isinstance(name, str) or not name for name in names)
        or len(set(names)) != len(names)
    ):
        raise BootstrapError(f"GitHub returned an invalid {key} inventory.")
    return set(names)


def deployment_policy_inventory(
    slug: str, environment: str
) -> list[tuple[str, str]]:
    value = api(
        f"repos/{slug}/environments/{environment}/deployment-branch-policies"
    )
    if (
        not isinstance(value, dict)
        or type(value.get("total_count")) is not int
        or not isinstance(value.get("branch_policies"), list)
    ):
        raise BootstrapError(
            f"GitHub did not return a complete deployment-policy inventory "
            f"for {environment}."
        )
    policies: list[tuple[str, str]] = []
    for item in value["branch_policies"]:
        if (
            not isinstance(item, dict)
            or not isinstance(item.get("name"), str)
            or item.get("type") not in {"branch", "tag"}
        ):
            raise BootstrapError(
                f"GitHub returned an invalid deployment policy for {environment}."
            )
        policies.append((item["name"], item["type"]))
    if value["total_count"] != len(policies) or len(set(policies)) != len(policies):
        raise BootstrapError(
            f"GitHub returned an incomplete or duplicate deployment-policy "
            f"inventory for {environment}."
        )
    return policies


def plan_partial_recovery(
    manifest: dict[str, Any],
    baseline: dict[str, Any],
    user: dict[str, Any],
) -> dict[str, Any]:
    pages = api(f"repos/{repository_slug(manifest)}/pages", allow_missing=True)
    if pages is None:
        raise BootstrapError("Pages is missing during partial post-push recovery.")
    if (
        pages.get("build_type") != baseline["pages"]["build_type"]
        or pages.get("public") is not baseline["pages"]["public"]
    ):
        raise BootstrapError("Pages changed from the reviewed workflow configuration.")
    https_state = pages.get("https_enforced")
    if https_state is not True and https_state is not False:
        raise BootstrapError(
            "Pages HTTPS state is unknown; no recovery write is allowed."
        )
    problems = verify_core_controls(
        manifest,
        baseline,
        user,
        allow_pending_pages_https=True,
    )
    if problems:
        raise BootstrapError(
            f"{repository_slug(manifest)} core drift:\n- "
            + "\n- ".join(problems)
        )
    slug = repository_slug(manifest)
    expected_names = {
        item["name"].casefold() for item in baseline["environments"]
    }
    inventory = environment_inventory(slug)
    existing_names = set(inventory)
    extras = existing_names - expected_names
    if extras:
        raise BootstrapError(
            "Unexpected environments exist during recovery: "
            + ", ".join(sorted(inventory[name] for name in extras))
        )
    plan: dict[str, Any] = {
        "enable_pages_https": https_state is False,
        "create_environments": [],
        "add_policies": {},
    }
    for wanted in baseline["environments"]:
        current = api(
            f"repos/{slug}/environments/{wanted['name']}",
            allow_missing=True,
        )
        if current is None:
            if wanted["name"].casefold() in existing_names:
                raise BootstrapError(
                    f"Environment {wanted['name']} appeared in inventory but has no "
                    "readable detail; the conflicting read is a blocker."
                )
            plan["create_environments"].append(wanted)
            plan["add_policies"][wanted["name"]] = list(wanted["branches"])
            continue
        if current.get("deployment_branch_policy") != {
            "protected_branches": False,
            "custom_branch_policies": True,
        }:
            raise BootstrapError(
                f"Existing environment {wanted['name']} has a different branch policy."
            )
        reviewer_rules = [
            rule
            for rule in current.get("protection_rules", [])
            if rule.get("type") == "required_reviewers"
        ]
        if wanted["reviewers"]:
            if len(reviewer_rules) != 1:
                raise BootstrapError(
                    f"Existing environment {wanted['name']} has no exact owner reviewer."
                )
            rule = reviewer_rules[0]
            reviewers = rule.get("reviewers", [])
            if (
                [item.get("type") for item in reviewers] != ["User"]
                or [item.get("reviewer", {}).get("id") for item in reviewers]
                != [user["id"]]
                or rule.get("prevent_self_review") is not False
            ):
                raise BootstrapError(
                    f"Existing environment {wanted['name']} has a different reviewer."
                )
        elif reviewer_rules:
            raise BootstrapError(
                f"Existing environment {wanted['name']} unexpectedly has a reviewer."
            )
        expected_rule_types = {"branch_policy"}
        if wanted["reviewers"]:
            expected_rule_types.add("required_reviewers")
        rule_types = [
            rule.get("type") for rule in current.get("protection_rules", [])
        ]
        actual_rule_types = set(rule_types)
        if len(rule_types) != len(actual_rule_types):
            raise BootstrapError(
                f"Existing environment {wanted['name']} has duplicate protection rules."
            )
        if actual_rule_types != expected_rule_types:
            raise BootstrapError(
                f"Existing environment {wanted['name']} has unexpected protection rules."
            )
        actual = set(deployment_policy_inventory(slug, wanted["name"]))
        expected = {(item["name"], item["type"]) for item in wanted["branches"]}
        if actual - expected:
            raise BootstrapError(
                f"Existing environment {wanted['name']} has unexpected ref policies."
            )
        plan["add_policies"][wanted["name"]] = [
            item
            for item in wanted["branches"]
            if (item["name"], item["type"]) not in actual
        ]
        for collection, expected_key in (
            ("secrets", "secret_names"),
            ("variables", "variable_names"),
        ):
            actual_names = collection_names(
                api(
                    f"repos/{slug}/environments/"
                    f"{wanted['name']}/{collection}"
                ),
                collection,
            )
            if actual_names != set(wanted[expected_key]):
                raise BootstrapError(
                    f"Existing environment {wanted['name']} has unexpected "
                    f"{collection}."
                )
        if custom_deployment_rules(slug, wanted["name"]):
            raise BootstrapError(
                f"Existing environment {wanted['name']} has custom protection rules."
            )
    return plan


def apply_partial_recovery(
    manifest: dict[str, Any],
    baseline: dict[str, Any],
    user: dict[str, Any],
    plan: dict[str, Any],
) -> None:
    slug = repository_slug(manifest)
    if (
        plan["create_environments"]
        and manifest.get("authorization", {}).get(
            "exclusive_environment_provisioning"
        )
        is not True
    ):
        raise BootstrapError(
            "Creating an environment requires the private execution manifest to "
            "authorize an exclusive provisioning window."
        )
    if plan["enable_pages_https"]:
        pages = api(f"repos/{slug}/pages")
        if (
            pages.get("build_type") != baseline["pages"]["build_type"]
            or pages.get("public") is not baseline["pages"]["public"]
            or pages.get("https_enforced") is not False
        ):
            raise BootstrapError(
                "Pages changed after the recovery preflight; refusing to overwrite it."
            )
        api(
            f"repos/{slug}/pages",
            method="PUT",
            payload={"https_enforced": True},
        )
    for wanted in plan["create_environments"]:
        current_names = environment_inventory(slug)
        if wanted["name"].casefold() in current_names:
            raise BootstrapError(
                f"Environment {wanted['name']} appeared after the recovery preflight."
            )
        api(
            f"repos/{slug}/environments/{wanted['name']}",
            method="PUT",
            payload=environment_payload(wanted, user),
        )
    for environment_name, items in plan["add_policies"].items():
        expected_environment = next(
            candidate
            for candidate in baseline["environments"]
            if candidate["name"] == environment_name
        )
        allowed = {
            (candidate["name"], candidate["type"])
            for candidate in expected_environment["branches"]
        }
        for item in items:
            actual = set(deployment_policy_inventory(slug, environment_name))
            unexpected = actual - allowed
            if unexpected:
                raise BootstrapError(
                    f"Unexpected deployment policies appeared for "
                    f"{environment_name}: {sorted(unexpected)!r}"
                )
            if (item["name"], item["type"]) in actual:
                continue
            if (item["name"], item["type"]) not in allowed:
                raise BootstrapError(
                    f"Recovery plan contains an unapproved policy for {environment_name}."
                )
            api(
                f"repos/{slug}/environments/{environment_name}/deployment-branch-policies",
                method="POST",
                payload=item,
            )


def verify(
    manifest: dict[str, Any],
    baseline: dict[str, Any],
    user: dict[str, Any],
    *,
    issues_expected: bool,
) -> None:
    problems: list[str] = []
    for attempt in range(5):
        problems = verify_once(
            manifest,
            baseline,
            user,
            issues_expected=issues_expected,
        )
        if not problems:
            print(
                f"{repository_slug(manifest)}: baseline verification passed "
                f"(Issues={'on' if issues_expected else 'off'})."
            )
            return
        if attempt != 4:
            time.sleep(2)
    raise BootstrapError(
        f"{repository_slug(manifest)}:\n- " + "\n- ".join(problems)
    )


def only_admin_bypass_problems(problems: list[str]) -> bool:
    return bool(problems) and all(
        " administrator bypass: " in problem for problem in problems
    )


def raise_ui_admin_bypass_action(
    path: Path,
    manifest: dict[str, Any],
    problems: list[str],
) -> None:
    entry = current_entry(manifest)
    entry["phase"] = "ui-admin-bypass"
    save_manifest(path, manifest)
    environments = [
        problem.split("administrator bypass", 1)[0].strip()
        for problem in problems
    ]
    raise BootstrapError(
        "WP-012 GitHub UI action required before Issues can be enabled: "
        "in the authenticated repository settings, open "
        + ", ".join(environments)
        + " and uncheck 'Allow administrators to bypass configured protection rules', "
        "save, then run resume with the private manifest. "
        "No Issues or repository write guard was bypassed."
    )


def apply_postpush(
    path: Path,
    manifest: dict[str, Any],
    baseline: dict[str, Any],
    user: dict[str, Any],
) -> None:
    entry = current_entry(manifest)
    if entry.get("phase") != "seed-pushed":
        raise BootstrapError(
            "Post-push settings may be written only from the seed-pushed phase."
        )
    slug = repository_slug(manifest)
    require_public_repository(manifest, user)
    require_seed_on_main(manifest)
    current = api(f"repos/{slug}")
    if current.get("has_issues") is not False:
        raise BootstrapError("Issues are unexpectedly enabled before post-push setup.")
    prepush_problems: list[str] = []
    verify_prepush_security(manifest, prepush_problems)
    if prepush_problems:
        raise BootstrapError(
            "Pre-push controls changed before configuration:\n- "
            + "\n- ".join(prepush_problems)
        )
    entry["phase"] = "postpush-applying"
    save_manifest(path, manifest)
    apply_repository_settings(manifest, baseline)
    apply_actions(manifest, baseline)
    apply_rulesets(path, manifest, baseline)
    apply_pages(manifest, baseline)
    apply_environments(manifest, baseline, user)
    entry["phase"] = "postpush-settings"
    save_manifest(path, manifest)


def finalize_postpush(
    path: Path,
    manifest: dict[str, Any],
    baseline: dict[str, Any],
    user: dict[str, Any],
) -> None:
    entry = current_entry(manifest)
    phase = entry.get("phase")
    if phase not in {"postpush-settings", "enable-issues-intent"}:
        raise BootstrapError(
            "Issues can be enabled only after the post-push settings phase."
        )
    slug = repository_slug(manifest)
    require_public_repository(manifest, user)
    repository = api(f"repos/{slug}")
    issues_enabled = repository.get("has_issues")
    if phase == "postpush-settings" and issues_enabled is True:
        raise BootstrapError(
            "Issues became enabled before the private Issues-enable intent was journaled."
        )
    if issues_enabled is False:
        problems = verify_once(
            manifest,
            baseline,
            user,
            issues_expected=False,
        )
        if only_admin_bypass_problems(problems):
            raise_ui_admin_bypass_action(path, manifest, problems)
        if problems:
            raise BootstrapError(
                f"{repository_slug(manifest)}:\n- " + "\n- ".join(problems)
            )
        require_seed_on_main(manifest)
        entry["phase"] = "enable-issues-intent"
        save_manifest(path, manifest)
        require_seed_on_main(manifest)
        api(f"repos/{slug}", method="PATCH", payload={"has_issues": True})
    verify(manifest, baseline, user, issues_expected=True)
    require_seed_on_main(manifest)
    entry["phase"] = "configured"
    save_manifest(path, manifest)
    entry["phase"] = "verified"
    save_manifest(path, manifest)


def finish_recorded_postpush(
    path: Path,
    manifest: dict[str, Any],
    baseline: dict[str, Any],
    user: dict[str, Any],
) -> None:
    entry = current_entry(manifest)
    if entry.get("phase") != "postpush-applying":
        raise BootstrapError("There is no interrupted post-push apply to reconcile.")
    require_public_repository(manifest, user)
    require_seed_on_main(manifest)
    verify_origin(manifest)
    plan = plan_partial_recovery(manifest, baseline, user)
    apply_partial_recovery(manifest, baseline, user, plan)
    entry["phase"] = "postpush-settings"
    save_manifest(path, manifest)
    finalize_postpush(path, manifest, baseline, user)


def finish_ui_admin_bypass(
    path: Path,
    manifest: dict[str, Any],
    baseline: dict[str, Any],
    user: dict[str, Any],
) -> None:
    entry = current_entry(manifest)
    if entry.get("phase") != "ui-admin-bypass":
        raise BootstrapError("No GitHub UI administrator-bypass step is pending.")
    require_public_repository(manifest, user)
    require_seed_on_main(manifest)
    problems = verify_once(
        manifest, baseline, user, issues_expected=False
    )
    if only_admin_bypass_problems(problems):
        raise_ui_admin_bypass_action(path, manifest, problems)
    if problems:
        raise BootstrapError(
            f"{repository_slug(manifest)}:\n- " + "\n- ".join(problems)
        )
    entry["phase"] = "postpush-settings"
    save_manifest(path, manifest)
    finalize_postpush(path, manifest, baseline, user)


def create(
    path: Path,
    manifest: dict[str, Any],
    baseline: dict[str, Any],
    user: dict[str, Any],
    tool_bytes: dict[str, bytes],
) -> None:
    seed = ensure_local_seed(
        manifest, tool_bytes, require_no_origin=True
    )
    description = first_paragraph_from_commit(seed)
    save_manifest(path, manifest)
    verify_all_target_names(manifest, creating=True)
    slug = repository_slug(manifest)
    try:
        repository = api(
            "user/repos",
            method="POST",
            payload={
                "name": ROOT.name,
                "description": description,
                "private": False,
                "has_issues": False,
                "has_projects": False,
                "has_wiki": False,
                "has_discussions": False,
                "auto_init": False,
                "allow_squash_merge": True,
                "allow_merge_commit": False,
                "allow_rebase_merge": False,
                "allow_auto_merge": False,
                "delete_branch_on_merge": True,
            },
        )
    except BootstrapError:
        uncertain = api(f"repos/{slug}", allow_missing=True)
        if uncertain is not None:
            raise BootstrapError(
                "The create response was ambiguous, but the repository exists. "
                "The unrecorded state must be inspected; do not adopt or delete it automatically."
            )
        raise
    if (
        repository.get("visibility") != "public"
        or repository.get("full_name") != slug
        or not isinstance(repository.get("id"), int)
    ):
        raise BootstrapError("GitHub did not return the exact public repository requested.")
    entry = current_entry(manifest)
    entry["repository_id"] = repository["id"]
    entry["phase"] = "created"
    save_manifest(path, manifest)
    require_public_repository(manifest, user)
    apply_prepush_security(manifest)
    entry["phase"] = "prepush-protected"
    save_manifest(path, manifest)
    prepare_push_intent(path, manifest, seed)
    require_public_repository(manifest, user)
    push_seed(manifest, seed)
    entry["phase"] = "seed-pushed"
    save_manifest(path, manifest)
    apply_postpush(path, manifest, baseline, user)
    finalize_postpush(path, manifest, baseline, user)
    print(f"Created and configured {slug}; the pinned seed is public.")


def resume(
    path: Path,
    manifest: dict[str, Any],
    baseline: dict[str, Any],
    user: dict[str, Any],
    tool_bytes: dict[str, bytes],
) -> None:
    entry = current_entry(manifest)
    if entry.get("repository_id") is None:
        raise BootstrapError(
            "The manifest did not record a repository ID. An ambiguous create is never adopted."
        )
    require_public_repository(manifest, user)
    phase = entry.get("phase")
    seed = ensure_local_seed(
        manifest, tool_bytes, require_no_origin=False
    )
    if phase == "created":
        add_origin(manifest)
        if remote_main_sha(manifest) is not None:
            raise BootstrapError(
                "main already exists before pre-push protection was recorded."
            )
        apply_prepush_security(manifest)
        entry["phase"] = "prepush-protected"
        save_manifest(path, manifest)
        phase = entry["phase"]
    if phase == "prepush-protected":
        prepush_problems: list[str] = []
        verify_prepush_security(manifest, prepush_problems)
        if prepush_problems:
            raise BootstrapError(
                "Pre-push protection is not currently proven:\n- "
                + "\n- ".join(prepush_problems)
            )
        prepare_push_intent(path, manifest, seed)
        phase = entry["phase"]
    if phase == "push-ready":
        prepush_problems = []
        verify_prepush_security(manifest, prepush_problems)
        if prepush_problems:
            raise BootstrapError(
                "Pre-push protection changed before the push:\n- "
                + "\n- ".join(prepush_problems)
            )
        require_public_repository(manifest, user)
        push_seed(manifest, seed)
        entry["phase"] = "seed-pushed"
        save_manifest(path, manifest)
        phase = entry["phase"]
    if phase == "seed-pushed":
        apply_postpush(path, manifest, baseline, user)
        finalize_postpush(path, manifest, baseline, user)
        return
    if phase == "postpush-applying":
        finish_recorded_postpush(path, manifest, baseline, user)
        return
    if phase in {"postpush-settings", "enable-issues-intent"}:
        finalize_postpush(path, manifest, baseline, user)
        return
    if phase == "ui-admin-bypass":
        finish_ui_admin_bypass(path, manifest, baseline, user)
        return
    if phase in {"configured", "verified"}:
        verify_origin(manifest)
        verify(manifest, baseline, user, issues_expected=True)
        return
    raise BootstrapError(f"Unknown execution phase: {phase!r}")


def self_test() -> None:
    baseline = load_baseline()
    if set(baseline["repository"]) - REPOSITORY_UPDATE_FIELDS:
        raise BootstrapError("The repository baseline contains an unapproved patch key.")
    if (
        baseline["repository"]["has_issues"] is not True
        or baseline["repository"]["has_discussions"] is not False
    ):
        raise BootstrapError("Repository contribution settings are wrong.")
    rules = {item["name"]: item for item in baseline["rulesets"]}
    if set(rules) != {"main", "tags"}:
        raise BootstrapError("Expected exactly the main and tags rulesets.")
    if rules["main"]["bypass_actors"] or rules["tags"]["bypass_actors"]:
        raise BootstrapError("Rulesets must not contain bypass actors.")
    required_checks = [
        rule
        for rule in rules["main"]["rules"]
        if rule["type"] == "required_status_checks"
    ]
    if (
        len(required_checks) != 1
        or required_checks[0].get("parameters") != {
            "required_status_checks": [
                {
                    "context": "checks",
                    "integration_id": 15368,
                }
            ],
            "strict_required_status_checks_policy": True,
            "do_not_enforce_on_create": False,
        }
    ):
        raise BootstrapError(
            "The main ruleset must require the GitHub Actions checks context."
        )
    pull_request = next(
        rule for rule in rules["main"]["rules"] if rule["type"] == "pull_request"
    )
    if pull_request["parameters"]["allowed_merge_methods"] != ["squash"]:
        raise BootstrapError("Only squash merge is allowed.")
    actions = baseline["actions"]
    if not actions["permissions"]["sha_pinning_required"]:
        raise BootstrapError("Actions must require full-length commit pinning.")
    if actions["workflow"]["default_workflow_permissions"] != "read":
        raise BootstrapError("The workflow token must default to read-only.")
    if actions["fork_approval"]["approval_policy"] != "all_external_contributors":
        raise BootstrapError("All external workflow runs must be approved.")
    environments = {item["name"]: item for item in baseline["environments"]}
    if set(environments) != {"github-pages", "release", "runtime"}:
        raise BootstrapError("Unexpected environment baseline.")
    if (
        not environments["release"]["reviewers"]
        or environments["release"].get("can_admins_bypass") is not False
    ):
        raise BootstrapError(
            "release must require the owner and read back no administrator bypass."
        )
    runtime = environments["runtime"]
    expected_runtime_secrets = {
        "AZURE_" + "CLIENT_ID",
        "AZURE_" + "RESOURCE_GROUP",
        "AZURE_" + "SUBSCRIPTION_ID",
        "AZURE_" + "TENANT_ID",
    }
    if (
        runtime["reviewers"]
        or runtime.get("can_admins_bypass") is not False
        or runtime["branches"] != [{"name": "main", "type": "branch"}]
        or set(runtime["secret_names"]) != expected_runtime_secrets
        or runtime["variable_names"]
    ):
        raise BootstrapError("The runtime environment boundary differs.")
    expected_login = (
        "azure/"
        + "login@"
        + "a641126d1b8aa4d1fa005f4f92df94a3a4c4c906"
    )
    if actions["selected"].get("patterns_allowed") != [expected_login]:
        raise BootstrapError("The selected Actions baseline differs.")
    if baseline["pages"]["build_type"] != "workflow" or "source" in baseline["pages"]:
        raise BootstrapError("Pages must use workflow mode without a branch source.")
    sample_wanted = rules["main"]
    sample_actual = json.loads(json.dumps(sample_wanted))
    sample_actual["rules"] = list(reversed(sample_actual["rules"]))
    next(
        rule
        for rule in sample_actual["rules"]
        if rule["type"] == "pull_request"
    )["parameters"]["ignored_server_default"] = True
    if rule_problems(sample_actual, sample_wanted, "self-test"):
        raise BootstrapError("Semantic ruleset comparison rejected a safe server default.")
    print("Baseline and manifest-guard self-test: pass.")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "command",
        choices=("self-test", "create", "resume", "apply", "verify"),
    )
    parser.add_argument(
        "--manifest",
        help="Private execution manifest outside the public checkout (required except for self-test).",
    )
    args = parser.parse_args()
    try:
        if args.command == "self-test":
            self_test()
            return 0
        if not args.manifest:
            raise BootstrapError("--manifest is required.")
        with manifest_lock(args.manifest) as locked_path:
            path, manifest = load_manifest(str(locked_path))
            tool_bytes = read_verified_tools(current_entry(manifest))
            user = github_user()
            assert_owner(manifest, user)
            baseline = load_baseline_bytes(tool_bytes["baseline.json"])
            if args.command == "create":
                create(path, manifest, baseline, user, tool_bytes)
            elif args.command == "resume":
                verify_all_target_names(manifest, creating=False)
                resume(path, manifest, baseline, user, tool_bytes)
            else:
                verify_all_target_names(manifest, creating=False)
                verify_origin(manifest)
                if args.command == "apply":
                    require_public_repository(manifest, user)
                    phase = current_entry(manifest).get("phase")
                    if phase in {"configured", "verified"}:
                        verify(manifest, baseline, user, issues_expected=True)
                        print(
                            f"{repository_slug(manifest)} baseline is verified; "
                            "no write was made."
                        )
                    elif phase == "seed-pushed":
                        apply_postpush(path, manifest, baseline, user)
                        finalize_postpush(path, manifest, baseline, user)
                    elif phase == "postpush-applying":
                        finish_recorded_postpush(
                            path, manifest, baseline, user
                        )
                    elif phase in {
                        "postpush-settings",
                        "enable-issues-intent",
                    }:
                        finalize_postpush(path, manifest, baseline, user)
                    elif phase == "ui-admin-bypass":
                        finish_ui_admin_bypass(
                            path, manifest, baseline, user
                        )
                    else:
                        raise BootstrapError(
                            f"apply is not allowed from phase {phase!r}; use resume."
                        )
                else:
                    verify(manifest, baseline, user, issues_expected=True)
        return 0
    except (BootstrapError, KeyError, ValueError, json.JSONDecodeError) as error:
        print(f"WP-012 failed: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
