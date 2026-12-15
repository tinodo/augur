#!/usr/bin/env python3
"""Require the unprivileged preview run for the exact PR head."""

from __future__ import annotations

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
        urllib.error.URLError,
    ) as error:
        raise RuntimeError(f"GitHub API read failed: {error}") from error
    if not isinstance(value, dict):
        raise RuntimeError("GitHub API response is not an object")
    return value


def preview_succeeded(
    token: str,
    repository: str,
    head_sha: str,
) -> bool:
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
        and run.get("path") == WORKFLOW_PATH
        and run.get("event") == "pull_request"
        and run.get("head_sha") == head_sha
    ]
    if not matches:
        return False
    latest = max(
        matches,
        key=lambda run: int(run.get("run_number", 0)),
    )
    if latest.get("status") != "completed":
        return False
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
    return len(preview_jobs) == 1 and all(
        job.get("status") == "completed"
        and job.get("conclusion") == "success"
        for job in preview_jobs
    )


def main() -> int:
    token = os.environ.get("GITHUB_TOKEN", "")
    repository = os.environ.get("GITHUB_REPOSITORY", "")
    head_sha = os.environ.get("SOURCE_SHA", "")
    timeout = int(os.environ.get("PREVIEW_TIMEOUT_SECONDS", "1200"))
    if not token or not repository:
        print("GitHub read token or repository is missing", file=sys.stderr)
        return 1
    if re.fullmatch(r"[0-9a-f]{40}", head_sha) is None:
        print("SOURCE_SHA is not an exact commit SHA", file=sys.stderr)
        return 1
    deadline = time.monotonic() + timeout
    while True:
        try:
            if preview_succeeded(token, repository, head_sha):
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
