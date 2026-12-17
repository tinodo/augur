#!/usr/bin/env python3
"""Validate open Augur PRs from trusted main policy without executing them."""

from __future__ import annotations

import argparse
import http.client
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

if __package__:
    from .check_preview import preview_status, set_status
else:
    from check_preview import preview_status, set_status


API = "https://api.github.com"
SCRIPT_ROOT = Path(__file__).resolve().parent
POLICY_ROOT = Path(
    os.environ.get("POLICY_ROOT", SCRIPT_ROOT.parents[1])
).resolve()
SHA_PATTERN = re.compile(r"[0-9a-f]{40}")
STALE_BASE_MESSAGE = "PR base is no longer current main"


@dataclass(frozen=True)
class PullIdentity:
    number: int
    base_sha: str
    head_sha: str
    head_repository: str


def api_get(
    token: str,
    url: str,
) -> dict[str, object] | list[object]:
    request = urllib.request.Request(
        url,
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "augur-open-pr-verifier",
        },
    )
    try:
        with urllib.request.urlopen(
            request, timeout=30
        ) as response:
            value = json.loads(response.read())
    except (
        OSError,
        UnicodeDecodeError,
        json.JSONDecodeError,
        http.client.HTTPException,
        urllib.error.URLError,
    ) as error:
        raise RuntimeError(f"GitHub API read failed: {error}") from error
    if not isinstance(value, (dict, list)):
        raise RuntimeError(
            "GitHub API response is not an object or array"
        )
    return value


def open_pulls(
    token: str,
    repository: str,
) -> list[dict[str, object]]:
    result: list[dict[str, object]] = []
    page = 1
    while True:
        response = api_get(
            token,
            (
                f"{API}/repos/{repository}/pulls"
                f"?state=open&base=main&per_page=100&page={page}"
            ),
        )
        if not isinstance(response, list):
            raise RuntimeError("Pull request response is not an array")
        if any(not isinstance(value, dict) for value in response):
            raise RuntimeError(
                "Pull request response contains a malformed row"
            )
        result.extend(response)
        if len(response) < 100:
            return result
        page += 1


def pull_identity(
    pull: dict[str, object],
    repository: str,
) -> PullIdentity:
    number = pull.get("number")
    base = pull.get("base")
    head = pull.get("head")
    if (
        type(number) is not int
        or number < 1
        or pull.get("state") not in (None, "open")
        or not isinstance(base, dict)
        or not isinstance(head, dict)
    ):
        raise RuntimeError("Pull request identity is incomplete")
    base_repository = base.get("repo")
    head_repository = head.get("repo")
    base_sha = base.get("sha")
    head_sha = head.get("sha")
    if (
        base.get("ref") != "main"
        or not isinstance(base_repository, dict)
        or not isinstance(head_repository, dict)
        or not isinstance(base_sha, str)
        or not isinstance(head_sha, str)
        or SHA_PATTERN.fullmatch(base_sha) is None
        or SHA_PATTERN.fullmatch(head_sha) is None
    ):
        raise RuntimeError("Pull request SHAs or refs are invalid")
    base_name = base_repository.get("full_name")
    head_name = head_repository.get("full_name")
    if (
        not isinstance(base_name, str)
        or not isinstance(head_name, str)
        or base_name.casefold() != repository.casefold()
        or "/" not in head_name
    ):
        raise RuntimeError("Pull request repositories are invalid")
    return PullIdentity(
        number=number,
        base_sha=base_sha,
        head_sha=head_sha,
        head_repository=head_name,
    )


def credential_free_environment() -> dict[str, str]:
    environment = dict(os.environ)
    for name in (
        "ACTIONS_RUNTIME_TOKEN",
        "GH_TOKEN",
        "GITHUB_TOKEN",
        "GIT_ASKPASS",
        "GIT_PASSWORD",
        "SSH_ASKPASS",
    ):
        environment.pop(name, None)
    environment.pop("PYTHONHOME", None)
    environment.pop("PYTHONNOUSERSITE", None)
    environment.pop("PYTHONPATH", None)
    environment.update(
        {
            "GIT_ATTR_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_LFS_SKIP_SMUDGE": "1",
            "GIT_TERMINAL_PROMPT": "0",
            "PYTHONDONTWRITEBYTECODE": "1",
        }
    )
    return environment


def process_message(completed: subprocess.CompletedProcess) -> str:
    output = completed.stderr or completed.stdout
    if isinstance(output, bytes):
        return output.decode("utf-8", errors="replace").strip()
    return str(output or "").strip()


def run_git(
    arguments: list[str],
    *,
    cwd: Path | None = None,
    timeout: int = 60,
    binary: bool = False,
) -> tuple[subprocess.CompletedProcess | None, str | None]:
    executable = shutil.which("git")
    if executable is None:
        return None, "git is unavailable"
    try:
        completed = subprocess.run(
            [
                executable,
                "-c",
                "core.hooksPath=" + os.devnull,
                "-c",
                "credential.helper=",
                "-c",
                "protocol.file.allow=never",
                *arguments,
            ],
            cwd=cwd,
            env=credential_free_environment(),
            check=False,
            capture_output=True,
            text=not binary,
            timeout=timeout,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        return None, f"git command failed: {error}"
    if completed.returncode != 0:
        return completed, process_message(completed)
    return completed, None


def safe_raw_paths(
    checkout: Path,
    head_sha: str,
) -> tuple[list[tuple[str, str, str]], list[str]]:
    listing, error = run_git(
        ["ls-tree", "-r", "-z", "--full-tree", head_sha],
        cwd=checkout,
        binary=True,
    )
    if listing is None or error is not None:
        return [], [error or "Cannot enumerate PR tracked paths"]
    entries: list[tuple[str, str, str]] = []
    seen: set[str] = set()
    output = listing.stdout
    if not isinstance(output, bytes):
        return [], ["PR tree listing is not bytes"]
    for record in output.split(b"\0"):
        if not record:
            continue
        try:
            metadata, raw_path = record.split(b"\t", 1)
            mode, object_type, object_id = metadata.split(b" ")
            path = raw_path.decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            return [], ["PR tree contains an invalid entry"]
        if (
            mode not in {b"100644", b"100755"}
            or object_type != b"blob"
        ):
            return [], [
                "PR contains a symbolic link, submodule, or invalid mode"
            ]
        components = path.split("/")
        if (
            not path
            or "\\" in path
            or path.startswith("/")
            or any(part in {"", ".", ".."} for part in components)
            or any(part.casefold() == ".git" for part in components)
            or path in seen
        ):
            return [], [f"PR contains an unsafe path: {path!r}"]
        try:
            decoded_id = object_id.decode("ascii")
        except UnicodeDecodeError:
            return [], ["PR tree contains an invalid object ID"]
        entries.append((path, decoded_id, mode.decode("ascii")))
        seen.add(path)
    return entries, []


def materialize_tree(
    checkout: Path,
    entries: list[tuple[str, str, str]],
) -> list[str]:
    for relative, object_id, mode in entries:
        blob, error = run_git(
            ["cat-file", "blob", object_id],
            cwd=checkout,
            binary=True,
        )
        if blob is None or error is not None:
            return [error or f"Cannot read PR blob {relative}"]
        content = blob.stdout
        if not isinstance(content, bytes):
            return [f"PR blob is not bytes: {relative}"]
        destination = checkout.joinpath(*relative.split("/"))
        try:
            destination.parent.mkdir(parents=True, exist_ok=True)
            with destination.open("xb") as stream:
                stream.write(content)
            if mode == "100755" and os.name != "nt":
                destination.chmod(
                    destination.stat().st_mode | 0o111
                )
        except OSError as write_error:
            return [
                f"Cannot materialize PR file {relative}: "
                f"{write_error}"
            ]
    return []


def clone_pr_data(
    repository: str,
    base_sha: str,
    head_sha: str,
    destination: Path,
) -> list[str]:
    clone, error = run_git(
        [
            "clone",
            "--no-checkout",
            "--no-tags",
            "--quiet",
            f"https://github.com/{repository}.git",
            str(destination),
        ],
        timeout=120,
    )
    if clone is None or error is not None:
        return ["PR data clone failed: " + (error or "unknown error")]
    fetch, error = run_git(
        [
            "fetch",
            "--quiet",
            "--no-tags",
            "origin",
            base_sha,
            head_sha,
        ],
        cwd=destination,
        timeout=120,
    )
    if fetch is None or error is not None:
        return ["PR data fetch failed: " + (error or "unknown error")]
    ancestry, error = run_git(
        [
            "merge-base",
            "--is-ancestor",
            base_sha,
            head_sha,
        ],
        cwd=destination,
    )
    if ancestry is None or error is not None:
        return [
            "PR base commit is not an ancestor of its head commit"
        ]
    entries, problems = safe_raw_paths(destination, head_sha)
    if problems:
        return problems
    return materialize_tree(destination, entries)


def validate_pr(
    repository: str,
    identity: PullIdentity,
) -> list[str]:
    with tempfile.TemporaryDirectory() as temporary:
        checkout = Path(temporary) / "source"
        problems = clone_pr_data(
            repository,
            identity.base_sha,
            identity.head_sha,
            checkout,
        )
        if problems:
            return problems
        environment = credential_free_environment()
        environment["AUGUR_WORKSPACE"] = str(checkout)
        environment["PYTHONPATH"] = str(POLICY_ROOT)
        try:
            completed = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "-P",
                    "-m",
                    "tools.ci.check_build",
                    "--data-only",
                    "--base",
                    identity.base_sha,
                    "--head",
                    identity.head_sha,
                ],
                cwd=POLICY_ROOT,
                env=environment,
                check=False,
                capture_output=True,
                text=True,
                timeout=300,
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            return [f"data-only policy process failed: {error}"]
        if completed.returncode != 0:
            return [
                line
                for line in (
                    completed.stderr or completed.stdout
                ).splitlines()
                if line
            ] or ["data-only policy check failed"]
        return []


def current_main_sha(
    token: str,
    repository: str,
) -> str:
    response = api_get(
        token,
        f"{API}/repos/{repository}/git/ref/heads/main",
    )
    if not isinstance(response, dict):
        raise RuntimeError("Main branch response is not an object")
    target = response.get("object")
    if not isinstance(target, dict):
        raise RuntimeError("Main branch reference has no object")
    sha = target.get("sha")
    if (
        not isinstance(sha, str)
        or SHA_PATTERN.fullmatch(sha) is None
    ):
        raise RuntimeError("Main branch SHA is invalid")
    return sha


def current_pull(
    token: str,
    repository: str,
    number: int,
) -> PullIdentity:
    response = api_get(
        token,
        f"{API}/repos/{repository}/pulls/{number}",
    )
    if not isinstance(response, dict):
        raise RuntimeError("Pull request response is not an object")
    return pull_identity(response, repository)


def current_binding_problems(
    token: str,
    repository: str,
    identity: PullIdentity,
    policy_sha: str,
    *,
    require_current_base: bool = True,
) -> list[str]:
    current = current_pull(token, repository, identity.number)
    main_sha = current_main_sha(token, repository)
    problems: list[str] = []
    if current != identity:
        problems.append("PR identity changed during validation")
    if main_sha != policy_sha:
        problems.append("main advanced during validation")
    if require_current_base and current.base_sha != main_sha:
        problems.append(STALE_BASE_MESSAGE)
    return problems


def publish_if_current(
    token: str,
    repository: str,
    identity: PullIdentity,
    policy_sha: str,
    state: str,
    target_url: str,
    description: str | None = None,
) -> list[str]:
    success_attempted = False
    try:
        problems = current_binding_problems(
            token,
            repository,
            identity,
            policy_sha,
        )
        if problems:
            return problems
        if state == "success":
            current_heads = {
                current.number
                for current in (
                    pull_identity(value, repository)
                    for value in open_pulls(token, repository)
                )
                if current.head_sha == identity.head_sha
            }
            if current_heads != {identity.number}:
                return [
                    "Commit SHA is no longer unique among open PRs"
                ]
            if (
                preview_status(
                    token,
                    repository,
                    identity.number,
                    identity.base_sha,
                    identity.head_sha,
                    identity.head_repository,
                )
                != "success"
            ):
                return ["Preview is no longer successful"]
        success_attempted = state == "success"
        set_status(
            token,
            repository,
            identity.head_sha,
            state,
            target_url,
            description,
        )
        if state == "success":
            post = current_binding_problems(
                token,
                repository,
                identity,
                policy_sha,
            )
            if not post:
                current_heads = {
                    current.number
                    for current in (
                        pull_identity(value, repository)
                        for value in open_pulls(token, repository)
                    )
                    if current.head_sha == identity.head_sha
                }
                if current_heads != {identity.number}:
                    post.append(
                        "Commit SHA is no longer unique among open PRs"
                    )
            if (
                not post
                and preview_status(
                    token,
                    repository,
                    identity.number,
                    identity.base_sha,
                    identity.head_sha,
                    identity.head_repository,
                )
                != "success"
            ):
                post.append("Preview is no longer successful")
            if post:
                set_status(
                    token,
                    repository,
                    identity.head_sha,
                    "pending",
                    target_url,
                    "Terminal trusted binding changed",
                )
                return post
        return []
    except Exception as error:
        if not success_attempted:
            raise
        try:
            set_status(
                token,
                repository,
                identity.head_sha,
                "pending",
                target_url,
                "Trusted success publication is unverified",
            )
        except Exception as rollback_error:
            raise RuntimeError(
                "Trusted success is unverified and pending rollback "
                f"failed: {rollback_error}"
            ) from error
        raise


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--invalidate-only", action="store_true")
    arguments = parser.parse_args()
    token = os.environ.get("GITHUB_TOKEN", "")
    repository = os.environ.get("GITHUB_REPOSITORY", "")
    target_url = os.environ.get("STATUS_URL", "")
    expected_policy_sha = os.environ.get("POLICY_SHA", "")
    if not token or not repository:
        print(
            "GitHub read/write token or repository is missing",
            file=sys.stderr,
        )
        return 1
    if SHA_PATTERN.fullmatch(expected_policy_sha) is None:
        print(
            "POLICY_SHA is not an exact commit SHA",
            file=sys.stderr,
        )
        return 1
    policy_sha, policy_error = run_git(
        ["rev-parse", "HEAD"],
        cwd=POLICY_ROOT,
    )
    if (
        policy_sha is None
        or policy_error is not None
        or policy_sha.stdout.strip() != expected_policy_sha
    ):
        print(
            "Trusted policy checkout differs from POLICY_SHA",
            file=sys.stderr,
        )
        return 1
    try:
        pulls = open_pulls(token, repository)
    except RuntimeError as error:
        print(f"Cannot list open pull requests: {error}", file=sys.stderr)
        return 1
    identities: list[PullIdentity] = []
    failed = False
    for pull in pulls:
        try:
            identities.append(pull_identity(pull, repository))
        except RuntimeError as error:
            print(f"Invalid pull request data: {error}", file=sys.stderr)
            failed = True
    shared_heads = Counter(
        identity.head_sha for identity in identities
    )
    active_identities: list[PullIdentity] = []
    for identity in identities:
        try:
            binding = current_binding_problems(
                token,
                repository,
                identity,
                expected_policy_sha,
                require_current_base=False,
            )
            if binding:
                print(
                    f"PR #{identity.number}: "
                    + "; ".join(binding),
                    file=sys.stderr,
                )
                failed = True
                continue
            set_status(
                token,
                repository,
                identity.head_sha,
                "pending",
                target_url,
                (
                    "Validating with policy "
                    f"{expected_policy_sha[:7]}"
                ),
            )
            active_identities.append(identity)
            print(
                f"PR #{identity.number}: prior status invalidated"
            )
        except RuntimeError as error:
            failed = True
            print(
                f"PR #{identity.number}: {error}",
                file=sys.stderr,
            )
    if arguments.invalidate_only:
        return 1 if failed else 0
    for identity in active_identities:
        try:
            binding = current_binding_problems(
                token,
                repository,
                identity,
                expected_policy_sha,
            )
            if binding:
                print(
                    f"PR #{identity.number}: "
                    + "; ".join(binding),
                    file=sys.stderr,
                )
                if binding != [STALE_BASE_MESSAGE]:
                    failed = True
                continue
            if shared_heads[identity.head_sha] > 1:
                problems = publish_if_current(
                    token,
                    repository,
                    identity,
                    expected_policy_sha,
                    "failure",
                    target_url,
                    "Commit SHA is used by multiple open PRs",
                )
                if problems:
                    print(
                        f"PR #{identity.number}: "
                        + "; ".join(problems),
                        file=sys.stderr,
                    )
                    failed = True
                continue
            state = preview_status(
                token,
                repository,
                identity.number,
                identity.base_sha,
                identity.head_sha,
                identity.head_repository,
            )
            if state == "pending":
                print(
                    f"PR #{identity.number}: preview is pending"
                )
                continue
            if state == "failure":
                problems = publish_if_current(
                    token,
                    repository,
                    identity,
                    expected_policy_sha,
                    "failure",
                    target_url,
                    (
                        "Preview failed for policy "
                        f"{expected_policy_sha[:7]}"
                    ),
                )
                if problems:
                    print(
                        f"PR #{identity.number}: "
                        + "; ".join(problems),
                        file=sys.stderr,
                    )
                    failed = True
                continue
            problems = validate_pr(repository, identity)
            terminal_state = "success" if not problems else "failure"
            if not problems:
                final_preview = preview_status(
                    token,
                    repository,
                    identity.number,
                    identity.base_sha,
                    identity.head_sha,
                    identity.head_repository,
                )
                if final_preview != "success":
                    publication = publish_if_current(
                        token,
                        repository,
                        identity,
                        expected_policy_sha,
                        (
                            "pending"
                            if final_preview == "pending"
                            else "failure"
                        ),
                        target_url,
                        (
                            "Preview changed to "
                            f"{final_preview}"
                        ),
                    )
                    if publication:
                        print(
                            f"PR #{identity.number}: "
                            + "; ".join(publication),
                            file=sys.stderr,
                        )
                        failed = True
                    else:
                        print(
                            f"PR #{identity.number}: preview "
                            f"changed to {final_preview}"
                        )
                    continue
            terminal_description = (
                "Trusted policy "
                f"{expected_policy_sha[:7]} / base "
                f"{identity.base_sha[:7]}"
                if not problems
                else None
            )
            publication = publish_if_current(
                token,
                repository,
                identity,
                expected_policy_sha,
                terminal_state,
                target_url,
                terminal_description,
            )
            if publication:
                print(
                    f"PR #{identity.number}: "
                    + "; ".join(publication),
                    file=sys.stderr,
                )
                failed = True
                continue
            if problems:
                print(
                    f"PR #{identity.number}: "
                    + "; ".join(problems),
                    file=sys.stderr,
                )
            else:
                print(
                    f"PR #{identity.number}: "
                    "trusted data-only check pass"
                )
        except RuntimeError as error:
            failed = True
            print(
                f"PR #{identity.number}: {error}",
                file=sys.stderr,
            )
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
