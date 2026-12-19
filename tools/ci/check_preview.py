#!/usr/bin/env python3
"""Require the unprivileged preview run for the exact PR head."""

from __future__ import annotations

import argparse
import http.client
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request


API = "https://api.github.com"
WORKFLOW_PATH = ".github/workflows/preview.yml"
PREVIEW_JOB = "preview"


def api_get(token: str, url: str) -> dict[str, object]:
    request = urllib.request.Request(
        url,
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "augur-preview-verifier",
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
    if not isinstance(value, dict):
        raise RuntimeError("GitHub API response is not an object")
    return value


def same_repository(actual: object, expected: str) -> bool:
    return (
        isinstance(actual, str)
        and actual.casefold() == expected.casefold()
    )


def same_repository_ref(actual: object, expected: str) -> bool:
    if not isinstance(actual, dict):
        return False
    if same_repository(actual.get("full_name"), expected):
        return True
    url = actual.get("url")
    return (
        isinstance(url, str)
        and url.rstrip("/").casefold()
        == f"{API}/repos/{expected}".rstrip("/").casefold()
    )


def run_matches_pull(
    run: dict[str, object],
    repository: str,
    pull_number: int,
    base_sha: str,
    head_sha: str,
    head_repository: str,
) -> bool:
    if (
        run.get("path") != WORKFLOW_PATH
        or run.get("event") != "pull_request"
        or run.get("head_sha") != head_sha
    ):
        return False
    run_repository = run.get("head_repository")
    if (
        not same_repository_ref(
            run_repository,
            head_repository,
        )
    ):
        return False
    associations = run.get("pull_requests")
    if not isinstance(associations, list):
        return False
    for association in associations:
        if not isinstance(association, dict):
            continue
        if (
            association.get("number") != pull_number
            or not isinstance(association.get("base"), dict)
            or not isinstance(association.get("head"), dict)
        ):
            continue
        base = association["base"]
        head = association["head"]
        if (
            not isinstance(base, dict)
            or not isinstance(head, dict)
            or base.get("sha") != base_sha
            or head.get("sha") != head_sha
            or not isinstance(base.get("repo"), dict)
            or not isinstance(head.get("repo"), dict)
        ):
            continue
        base_repository = base["repo"]
        pull_head_repository = head["repo"]
        if (
            same_repository_ref(
                base_repository,
                repository,
            )
            and same_repository_ref(
                pull_head_repository,
                head_repository,
            )
        ):
            return True
    return False


def preview_status(
    token: str,
    repository: str,
    pull_number: int,
    base_sha: str,
    head_sha: str,
    head_repository: str,
) -> str:
    runs = api_get(
        token,
        (
            f"{API}/repos/{repository}/actions/runs"
            f"?event=pull_request&head_sha={head_sha}&per_page=100"
        ),
    )
    values = runs.get("workflow_runs")
    if not isinstance(values, list):
        raise RuntimeError("Actions runs response has no workflow_runs")
    matches = [
        run
        for run in values
        if isinstance(run, dict)
        and run_matches_pull(
            run,
            repository,
            pull_number,
            base_sha,
            head_sha,
            head_repository,
        )
    ]
    if not matches:
        return "pending"
    latest = max(
        matches,
        key=lambda run: (
            run.get("run_number")
            if type(run.get("run_number")) is int
            else -1,
            run.get("run_attempt")
            if type(run.get("run_attempt")) is int
            else 0,
        ),
    )
    if latest.get("status") != "completed":
        return "pending"
    if latest.get("conclusion") != "success":
        return "failure"
    jobs_url = latest.get("jobs_url")
    if not isinstance(jobs_url, str):
        raise RuntimeError("Actions run has no jobs URL")
    jobs = api_get(token, jobs_url).get("jobs")
    if not isinstance(jobs, list):
        raise RuntimeError("Actions jobs response has no jobs")
    preview_jobs = [
        job
        for job in jobs
        if isinstance(job, dict)
        and job.get("name") == PREVIEW_JOB
    ]
    if len(preview_jobs) != 1:
        return "failure"
    succeeded = all(
        job.get("status") == "completed"
        and job.get("conclusion") == "success"
        for job in preview_jobs
    )
    return "success" if succeeded else "failure"


def preview_succeeded(
    token: str,
    repository: str,
    pull_number: int,
    base_sha: str,
    head_sha: str,
    head_repository: str,
) -> bool:
    return (
        preview_status(
            token,
            repository,
            pull_number,
            base_sha,
            head_sha,
            head_repository,
        )
        == "success"
    )


def set_status(
    token: str,
    repository: str,
    head_sha: str,
    state: str,
    target_url: str,
    description: str | None = None,
) -> None:
    if state not in {"pending", "failure", "error", "success"}:
        raise RuntimeError(f"Unsupported status state {state!r}")
    body = json.dumps(
        {
            "state": state,
            "target_url": target_url,
            "description": (
                description
                or "Trusted Augur data-only validation"
            ),
            "context": "checks",
        },
        separators=(",", ":"),
    ).encode("utf-8")
    request = urllib.request.Request(
        f"{API}/repos/{repository}/statuses/{head_sha}",
        data=body,
        method="POST",
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "augur-preview-verifier",
        },
    )
    try:
        with urllib.request.urlopen(
            request, timeout=30
        ) as response:
            response.read()
    except (
        OSError,
        http.client.HTTPException,
        urllib.error.URLError,
    ) as error:
        raise RuntimeError(f"GitHub status write failed: {error}") from error


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--set-state",
        choices=("pending", "failure", "error", "success"),
    )
    arguments = parser.parse_args()
    token = os.environ.get("GITHUB_TOKEN", "")
    repository = os.environ.get("GITHUB_REPOSITORY", "")
    head_sha = os.environ.get("SOURCE_SHA", "")
    base_sha = os.environ.get("BASE_SHA", "")
    head_repository = os.environ.get("HEAD_REPOSITORY", "")
    pull_number_text = os.environ.get("PR_NUMBER", "")
    timeout = int(os.environ.get("PREVIEW_TIMEOUT_SECONDS", "1200"))
    if not token or not repository:
        print("GitHub read token or repository is missing", file=sys.stderr)
        return 1
    if re.fullmatch(r"[0-9a-f]{40}", head_sha) is None:
        print("SOURCE_SHA is not an exact commit SHA", file=sys.stderr)
        return 1
    if arguments.set_state is not None:
        try:
            set_status(
                token,
                repository,
                head_sha,
                arguments.set_state,
                os.environ.get("STATUS_URL", ""),
            )
        except RuntimeError as error:
            print(f"Status publication error: {error}", file=sys.stderr)
            return 1
        print(
            f"Trusted status: {arguments.set_state} "
            f"{head_sha}"
        )
        return 0
    try:
        pull_number = int(pull_number_text)
    except ValueError:
        print("PR_NUMBER is not an integer", file=sys.stderr)
        return 1
    if (
        pull_number < 1
        or re.fullmatch(r"[0-9a-f]{40}", base_sha) is None
        or not head_repository
    ):
        print(
            "PR_NUMBER, BASE_SHA, or HEAD_REPOSITORY is invalid",
            file=sys.stderr,
        )
        return 1
    deadline = time.monotonic() + timeout
    while True:
        try:
            if preview_succeeded(
                token,
                repository,
                pull_number,
                base_sha,
                head_sha,
                head_repository,
            ):
                print(
                    "Unprivileged preview: pass "
                    f"{head_sha}"
                )
                return 0
        except RuntimeError as error:
            print(f"Preview verification error: {error}", file=sys.stderr)
            return 1
        if time.monotonic() >= deadline:
            print(
                "Unprivileged preview did not complete successfully "
                "before timeout",
                file=sys.stderr,
            )
            return 1
        time.sleep(10)


if __name__ == "__main__":
    raise SystemExit(main())
