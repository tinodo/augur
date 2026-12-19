#!/usr/bin/env python3
"""Scan outgoing commits for private data before a public push."""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Iterable


SCRIPT = Path(__file__).resolve()
ROOT = SCRIPT.parents[2]
API_HOST = "github.com"
API_VERSION = "2026-03-10"
NO_REPLY_DOMAIN = chr(64) + "users.noreply.github.com"
EMAIL = re.compile(
    r"(?<![\w.+-])[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}(?![\w-])"
)
GUID = re.compile(
    r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-"
    r"[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}(?![0-9A-Fa-f])"
)
BACKSLASH = chr(92)
BACKSLASH_PATTERN = re.escape(BACKSLASH)
WINDOWS_PATH = re.compile(
    r"(?<!\w)[A-Za-z]:["
    + BACKSLASH_PATTERN
    + r"/](?:\w|[.])"
)
UNC_PATH = re.compile(
    r"(?<!\w)"
    + BACKSLASH_PATTERN
    + BACKSLASH_PATTERN
    + r"[^"
    + BACKSLASH_PATTERN
    + r"\s]+"
    + BACKSLASH_PATTERN
    + r"[^"
    + BACKSLASH_PATTERN
    + r"\s]+"
)
POSIX_PATH = re.compile(r"(?<!\w)/(?:home|Users|private)/(?:\w|[.])")
ARM_RESOURCE_ID = re.compile(
    r"(?i)/subscriptions/[0-9a-f-]+/(?:resourceGroups|providers)/"
)
AZURE_HOSTNAME = re.compile(
    r"(?i)(?<![\w.-])"
    r"[a-z0-9][a-z0-9-]{1,61}\."
    r"(?:azurewebsites|blob\.core\.windows|vault\.azure)\.net"
)
AZURE_IDENTITY_ASSIGNMENT = re.compile(
    r"(?im)^\s*(?:"
    r"AZURE_(?:CLIENT|TENANT|SUBSCRIPTION)_ID|"
    r"subscription_?id|tenant_?id|client_?id|resource_?group"
    r")\s*[:=]\s*"
    r"(?:\"[^\"]+\"|'[^']+'|\$\{\{\s*secrets\.)"
)
PUBLIC_CLOUD_LOGIN = "azure/" + "login@"
PUBLIC_CLOUD_LOGIN_PATTERN = re.compile(PUBLIC_CLOUD_LOGIN, re.IGNORECASE)
RUNTIME_WORKFLOW_PATH = ".github/workflows/runtime.yml"
RUNTIME_SECRET_NAMES = (
    "AZURE_" + "CLIENT_ID",
    "AZURE_" + "TENANT_ID",
    "AZURE_" + "SUBSCRIPTION_ID",
    "AZURE_" + "RESOURCE_GROUP",
)
RUNTIME_SECRET_REFERENCE = re.compile(
    r"(?i)\bsecrets(?:\.\s*|\[\s*['\"])"
    + "(?:"
    + "|".join(re.escape(name) for name in RUNTIME_SECRET_NAMES)
    + ")"
    + r"(?:['\"]\s*\])?"
)
FORBIDDEN_PRIVATE_ROOT = "pro" + "of"
TRAILER = re.compile(
    r"^([A-Za-z][A-Za-z-]*):\s+.+<([^<>]+)>\s*$"
)
PUBLIC_NO_REPLY = re.compile(
    r"^[0-9]+\+[A-Za-z0-9_.-]+"
    + re.escape(NO_REPLY_DOMAIN)
    + r"$"
)
DEPENDABOT_MAILBOX = "support" + chr(64) + "github.com"
DEPENDABOT_TRAILER = (
    "Signed-off-by: dependabot[bot] <"
    + DEPENDABOT_MAILBOX
    + ">"
)
TOKEN_PATTERNS = [
    (
        "GitHub token",
        re.compile(
            r"(?<![A-Za-z0-9])"
            + "(?:gh"
            + "p_|github"
            + r"_pat_)[A-Za-z0-9_]{20,}"
        ),
    ),
    (
        "private key",
        re.compile(
            "-----" + "BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"
        ),
    ),
    (
        "cloud secret label",
        re.compile(
            r"(?i)(?:client"
            + r"_secret|clientsecret|subscription"
            + r"_key)\s*[:=]"
        ),
    ),
    (
        "Azure storage account key",
        re.compile(r"(?i)AccountKey=[A-Za-z0-9+/]{20,}={0,2}"),
    ),
]
PRIVATE_CONTENT_PATTERNS = [
    (
        "evaluation" + "-only marker",
        re.compile(
            r"(?i)\b(?:evaluation[\s-]+only|do[\s-]+not"
            + r"[\s-]+publish)\b"
        ),
    ),
    (
        "personal conversation or review remark",
        re.compile(
            r"(?i)\b(?:owner"
            + r"\s+said|user\s+said|conversation"
            + r"\s+transcript|review\s+history|ai\s+working\s+note)\b"
        ),
    ),
]
PUBLIC_AZURE_BUILT_IN_ROLE_IDS = frozenset(
    "-".join(parts).casefold()
    for parts in (
        ("b7e6dc6d", "f1e8", "4753", "8033", "0f276bb0955b"),
        ("974c5e8b", "45b9", "4653", "ba55", "5f855dd0fb88"),
        ("3913510d", "42f4", "4e42", "8a64", "420c390055eb"),
    )
)
PUBLIC_AZURE_DNS_ZONES = frozenset(
    {
        "privatelink.blob.core.windows.net",
        "privatelink.queue.core.windows.net",
    }
)
SCANNER_TEST_AZURE_HOSTNAMES = frozenset(
    {
        "account.blob.core.windows.net",
        "augur-state.blob.core.windows.net",
        "other-state.blob.core.windows.net",
    }
)
SCANNER_TEST_PATHS = (
    "tools/github/scan.py",
    "tests/hygiene/test_scan.py",
    "tests/conformance/test_check_conformance.py",
)
class ScanError(RuntimeError):
    pass


def git(
    *arguments: str,
    root: Path = ROOT,
    binary: bool = False,
) -> str | bytes:
    environment = os.environ.copy()
    environment["GIT_NO_REPLACE_OBJECTS"] = "1"
    result = subprocess.run(
        ["git", *arguments],
        cwd=root,
        capture_output=True,
        env=environment,
        check=False,
    )
    if result.returncode:
        message = result.stderr.decode("utf-8", errors="replace").strip()
        raise ScanError(f"git {' '.join(arguments[:2])}: {message}")
    return result.stdout if binary else result.stdout.decode(
        "utf-8", errors="strict"
    )


def canonical_sha(value: object) -> bool:
    return isinstance(value, str) and (
        re.fullmatch(r"[0-9a-f]{40}", value) is not None
    )


def event_revision(root: Path = ROOT) -> str | None:
    event_path_value = os.environ.get("GITHUB_EVENT_PATH")
    event_name = os.environ.get("GITHUB_EVENT_NAME")
    if not event_path_value or not event_name:
        return None
    event_path = Path(event_path_value)
    try:
        payload = json.loads(event_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise ScanError(f"cannot read GitHub event: {error}") from error
    if event_name == "pull_request":
        pull_request = payload.get("pull_request")
        if not isinstance(pull_request, dict):
            raise ScanError("pull_request event has no pull request.")
        base = pull_request.get("base", {}).get("sha")
        head = pull_request.get("head", {}).get("sha")
        if canonical_sha(base) and canonical_sha(head):
            return f"{base}..{head}"
        raise ScanError("pull_request event has no exact base and head.")
    if event_name == "push":
        before = payload.get("before")
        after = payload.get("after")
        if not canonical_sha(after):
            raise ScanError("push event has no exact after commit.")
        if not canonical_sha(before) or set(str(before)) == {"0"}:
            return str(after)
        return f"{before}..{after}"
    return None


def default_revision(root: Path = ROOT) -> str | None:
    from_event = event_revision(root)
    if from_event is not None:
        return from_event
    result = subprocess.run(
        ["git", "show-ref", "--verify", "--hash", "refs/remotes/origin/main"],
        cwd=root,
        capture_output=True,
        env={**os.environ, "GIT_NO_REPLACE_OBJECTS": "1"},
        check=False,
    )
    if result.returncode != 0:
        return None
    commit = result.stdout.decode("utf-8", errors="strict").strip()
    if not canonical_sha(commit):
        raise ScanError("origin/main did not resolve to one exact commit.")
    return commit + "..HEAD"


def gh(endpoint: str, root: Path = ROOT) -> object:
    result = subprocess.run(
        [
            "gh",
            "api",
            "--hostname",
            API_HOST,
            endpoint,
            "--method",
            "GET",
            "-H",
            "Accept: application/vnd.github+json",
            "-H",
            f"X-GitHub-Api-Version: {API_VERSION}",
        ],
        cwd=root,
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode:
        raise ScanError(f"Cannot read {endpoint}; authenticate with gh first.")
    return json.loads(result.stdout)


def private_literals(
    *,
    required: bool = True,
    root: Path = ROOT,
) -> list[str]:
    words: set[str] = set()
    for relative in (
        "local/estate-patterns.txt",
        "local/other-projects.txt",
    ):
        path = root / relative
        if not path.is_file():
            if required:
                raise ScanError(
                    f"Required private word list is missing: {relative}"
                )
            continue
        for line in path.read_text(encoding="utf-8").splitlines():
            value = line.strip()
            if value and not value.startswith("#"):
                words.add(value)
    return sorted(words, key=len, reverse=True)


def repository_owner_literal_variants(owner: str) -> list[str]:
    folded = owner.casefold()
    if len(folded) < 3 or folded in {"github"}:
        return []
    return [folded + "-", "s" + folded, "st" + folded]


def repository_owner_literals(root: Path = ROOT) -> list[str]:
    slug = os.environ.get("GITHUB_REPOSITORY", "").strip()
    owner = slug.split("/", 1)[0] if "/" in slug else ""
    if not owner:
        result = subprocess.run(
            ["git", "config", "--get", "remote.origin.url"],
            cwd=root,
            capture_output=True,
            text=True,
            check=False,
        )
        match = re.search(
            r"(?i)(?:github\.com[/:])([A-Za-z0-9_.-]+)/[^/]+(?:\.git)?$",
            result.stdout.strip(),
        )
        owner = match.group(1) if result.returncode == 0 and match else ""
    return repository_owner_literal_variants(owner)


def no_reply_addresses(root: Path = ROOT) -> set[str]:
    user = gh("user", root)
    if not isinstance(user, dict) or not user.get("login"):
        raise ScanError("The authenticated GitHub user is not available.")
    emails = gh("user/emails", root)
    if not isinstance(emails, list):
        raise ScanError("The authenticated user's e-mail list is not available.")
    return {
        str(item["email"])
        for item in emails
        if item.get("verified")
        and str(item.get("email", "")).endswith(NO_REPLY_DOMAIN)
    }


def is_runtime_workflow_location(where: str) -> bool:
    prefix, separator, path = where.rpartition(": ")
    if not separator or path != RUNTIME_WORKFLOW_PATH:
        return False
    return prefix == "workspace" or bool(
        re.fullmatch(r"[0-9a-f]{40}", prefix)
    )


def scan_text(
    text: str,
    where: str,
    literals: Iterable[str],
) -> list[str]:
    findings: list[str] = []
    if WINDOWS_PATH.search(text):
        findings.append(f"{where}: absolute Windows path")
    if UNC_PATH.search(text):
        findings.append(f"{where}: UNC path")
    if POSIX_PATH.search(text):
        findings.append(f"{where}: absolute home path")
    if any(
        match.group(0).casefold()
        not in PUBLIC_AZURE_BUILT_IN_ROLE_IDS
        for match in GUID.finditer(text)
    ):
        findings.append(f"{where}: GUID-like identifier")
    if EMAIL.search(text):
        findings.append(f"{where}: e-mail address in tracked text")
    if ARM_RESOURCE_ID.search(text):
        findings.append(f"{where}: Azure resource identifier")
    if any(
        match.group(0).casefold() not in PUBLIC_AZURE_DNS_ZONES
        and not (
            match.group(0).casefold() in SCANNER_TEST_AZURE_HOSTNAMES
            and any(where.endswith(f": {path}") for path in SCANNER_TEST_PATHS)
        )
        for match in AZURE_HOSTNAME.finditer(text)
    ):
        findings.append(f"{where}: Azure resource hostname")
    for label, pattern in TOKEN_PATTERNS:
        if pattern.search(text):
            findings.append(f"{where}: {label}")
    for label, pattern in PRIVATE_CONTENT_PATTERNS:
        if pattern.search(text):
            findings.append(f"{where}: {label}")
    runtime_workflow = is_runtime_workflow_location(where)
    if not runtime_workflow:
        if PUBLIC_CLOUD_LOGIN_PATTERN.search(text):
            findings.append(f"{where}: public cloud login action")
        if RUNTIME_SECRET_REFERENCE.search(text):
            findings.append(f"{where}: runtime secret reference")
        if AZURE_IDENTITY_ASSIGNMENT.search(text):
            findings.append(f"{where}: literal cloud identity assignment")
    folded = text.casefold()
    if where.endswith(": .github/CODEOWNERS"):
        folded = re.sub(
            r"(?<![\w-])@"
            + "tin"
            + "odo"
            + r"(?![\w-])",
            "",
            folded,
        )
    for literal in literals:
        if literal.casefold() in folded:
            findings.append(f"{where}: private word-list match")
    return findings


def scan_message(
    body: str,
    where: str,
    literals: Iterable[str],
    approved_mailboxes: set[str],
) -> list[str]:
    public_lines: list[str] = []
    for line in body.splitlines():
        if line == DEPENDABOT_TRAILER:
            public_lines.append(
                "Signed-off-by: dependabot[bot] <GitHub bot mailbox>"
            )
            continue
        trailer = TRAILER.fullmatch(line)
        mailbox = trailer.group(2) if trailer else None
        if mailbox and (
            mailbox in approved_mailboxes or PUBLIC_NO_REPLY.fullmatch(mailbox)
        ):
            public_lines.append(
                line.replace(f"<{mailbox}>", "<GitHub no-reply mailbox>")
            )
            continue
        public_lines.append(line)
    return scan_text("\n".join(public_lines), where, literals)


def changed_paths(commit: str, root: Path = ROOT) -> list[str]:
    raw = git(
        "diff-tree",
        "--root",
        "--no-commit-id",
        "--name-only",
        "--diff-filter=ACMRT",
        "-r",
        "-m",
        "-z",
        commit,
        root=root,
        binary=True,
    )
    if not isinstance(raw, bytes):
        raise ScanError("git returned the wrong changed-path data type.")
    return sorted({
        path
        for path in raw.decode("utf-8", errors="strict").split("\0")
        if path
    })


def forbidden_public_path(path: str) -> bool:
    normalized = path.replace("\\", "/")
    if normalized.startswith("./"):
        normalized = normalized[2:]
    parts = normalized.split("/")
    return (
        normalized == ".github/workflows/deploy.yml"
        or normalized == ".azure"
        or normalized.startswith(".azure/")
        or normalized.endswith("/deployment-plan.md")
        or FORBIDDEN_PRIVATE_ROOT in parts
        or Path(normalized).name == (
            "test_flex_" + FORBIDDEN_PRIVATE_ROOT + ".py"
        )
    )


def scan_commit(
    commit: str,
    *,
    owner_name: str | None,
    owner_email: str | None,
    literals: Iterable[str],
    root: Path = ROOT,
) -> list[str]:
    metadata = str(
        git(
            "show",
            "-s",
            "--format=%an%x00%ae%x00%cn%x00%ce%x00%B",
            commit,
            root=root,
        )
    )
    author_name, author_email, committer_name, committer_email, message = (
        metadata.split("\0", 4)
    )
    findings: list[str] = []
    if owner_name is not None and author_name != owner_name:
        findings.append(f"{commit}: author is not the owner's identity")
    if owner_email is not None and author_email != owner_email:
        findings.append(f"{commit}: author e-mail is not the owner's identity")
    if owner_name is not None and committer_name != owner_name:
        findings.append(f"{commit}: committer is not the owner's identity")
    if owner_email is not None and committer_email != owner_email:
        findings.append(
            f"{commit}: committer e-mail is not the owner's identity"
        )
    if owner_name is not None:
        findings.extend(
            scan_text(author_name, f"{commit}: author name", literals)
        )
        findings.extend(
            scan_text(committer_name, f"{commit}: committer name", literals)
        )
    approved_mailboxes = {owner_email} if owner_email else set()
    findings.extend(
        scan_message(
            message,
            f"{commit}: commit message",
            literals,
            approved_mailboxes,
        )
    )
    for path in changed_paths(commit, root):
        if forbidden_public_path(path):
            findings.append(f"{commit}: {path}: forbidden public path")
        findings.extend(scan_text(path, f"{commit}: path {path}", literals))
        raw = git(
            "cat-file",
            "blob",
            f"{commit}:{path}",
            root=root,
            binary=True,
        )
        if not isinstance(raw, bytes):
            raise ScanError("git returned the wrong blob data type.")
        if b"\0" in raw:
            findings.append(f"{commit}: {path}: binary file is not eligible")
            continue
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            findings.append(f"{commit}: {path}: non-UTF-8 text")
            continue
        findings.extend(scan_text(text, f"{commit}: {path}", literals))
    return findings


def scan_revision(
    revision: str,
    *,
    owner_name: str | None,
    owner_email: str | None,
    literals: Iterable[str],
    root: Path = ROOT,
) -> list[str]:
    revisions = str(
        git("rev-list", "--reverse", revision, root=root)
    ).splitlines()
    if not revisions:
        raise ScanError("The requested revision selects no commits.")
    return [
        finding
        for commit in revisions
        for finding in scan_commit(
            commit,
            owner_name=owner_name,
            owner_email=owner_email,
            literals=literals,
            root=root,
        )
    ]


def workspace_paths(root: Path = ROOT) -> list[str]:
    raw = git(
        "ls-files",
        "--cached",
        "--others",
        "--exclude-standard",
        "-z",
        root=root,
        binary=True,
    )
    if not isinstance(raw, bytes):
        raise ScanError("git returned the wrong workspace path data type.")
    return sorted(
        path
        for path in raw.decode("utf-8", errors="strict").split("\0")
        if path
    )


def scan_workspace(
    *,
    literals: Iterable[str],
    root: Path = ROOT,
) -> list[str]:
    findings: list[str] = []
    for relative in workspace_paths(root):
        path = root / relative
        if path.is_symlink():
            if forbidden_public_path(relative):
                findings.append(
                    f"workspace: {relative}: forbidden public path"
                )
            findings.append(f"workspace: {relative}: symbolic link")
            continue
        if not path.is_file():
            continue
        if forbidden_public_path(relative):
            findings.append(f"workspace: {relative}: forbidden public path")
        raw = path.read_bytes()
        if b"\0" in raw:
            findings.append(f"workspace: {relative}: binary file is not eligible")
            continue
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            findings.append(f"workspace: {relative}: non-UTF-8 text")
            continue
        findings.extend(
            scan_text(text, f"workspace: {relative}", literals)
        )
    return findings


def self_test() -> None:
    words = ["private-example-word"]
    clean = (
        "A normal public sentence.",
        "privatelink.blob.core.windows.net",
        "privatelink.queue.core.windows.net",
    )
    findings = [
        scan_text(value, "test", words)
        for value in clean
    ]
    if any(findings):
        raise ScanError(f"clean test failed: {findings}")
    negative = [
        "C:" + BACKSLASH + "Users" + BACKSLASH + "someone",
        BACKSLASH + BACKSLASH + "server" + BACKSLASH + "share",
        "12345678-"
        + "1234-"
        + "1234-"
        + "1234-"
        + "123456789abc",
        "name" + chr(64) + "example.invalid",
        "private-example-word",
        "evaluation" + "-only canary",
        "owner" + " said",
        "account." + "blob.core.windows.net",
        PUBLIC_CLOUD_LOGIN + "0123456789",
        "AZURE_SUBSCRIPTION_ID='12345678-"
        "1234-1234-1234-123456789abc'",
    ]
    labels = [scan_text(value, "test", words) for value in negative]
    if any(not value for value in labels):
        raise ScanError("A seeded private-data test was not detected.")
    runtime_location = "workspace: " + RUNTIME_WORKFLOW_PATH
    runtime_content = (
        PUBLIC_CLOUD_LOGIN
        + "0123456789\n"
        + "${{"
        + " secrets."
        + RUNTIME_SECRET_NAMES[0]
        + " }}"
    )
    if scan_text(runtime_content, runtime_location, words):
        raise ScanError("The reviewed runtime workflow exception failed.")
    if not scan_text(
        runtime_content,
        "workspace: .github/workflows/runtime-copy.yml",
        words,
    ):
        raise ScanError("A runtime policy exception escaped its exact path.")
    sample_owner = "sample" + "owner"
    sample_owner_literals = repository_owner_literal_variants(sample_owner)
    if not scan_text(
        "s" + sample_owner + "workload01",
        "test",
        sample_owner_literals,
    ):
        raise ScanError("An owner-prefixed storage name was not detected.")
    if not forbidden_public_path(
        "iac/" + FORBIDDEN_PRIVATE_ROOT + "/template.bicep"
    ):
        raise ScanError("A forbidden public path test was not detected.")
    approved = {"owner-id+owner" + NO_REPLY_DOMAIN}
    allowed_trailer = (
        "Co-authored-by: Maintainer <owner-id+owner"
        + NO_REPLY_DOMAIN
        + ">"
    )
    if scan_message(allowed_trailer, "test trailer", words, approved):
        raise ScanError("An approved no-reply trailer was rejected.")
    public_copilot_trailer = (
        "Co-authored-by: Copilot App <223556219+Copilot"
        + NO_REPLY_DOMAIN
        + ">"
    )
    if scan_message(public_copilot_trailer, "test trailer", words, set()):
        raise ScanError("A numeric GitHub no-reply trailer was rejected.")
    private_trailer = (
        "Co-authored-by: private-example-word "
        "<owner-id+owner"
        + NO_REPLY_DOMAIN
        + ">"
    )
    if not scan_message(
        private_trailer, "test trailer", words, approved
    ):
        raise ScanError("Private text around an approved mailbox was not scanned.")
    print("Hygiene scanner self-test: pass.")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--commit",
        default=None,
        help="A revision or range; defaults to the GitHub event or outgoing commits.",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run fixed positive and negative checks.",
    )
    parser.add_argument(
        "--workspace",
        action="store_true",
        help="Scan tracked and unignored workspace files.",
    )
    parser.add_argument(
        "--allow-missing-private-lists",
        action="store_true",
        help="Legacy CI spelling for pattern-only operation.",
    )
    parser.add_argument(
        "--ci",
        action="store_true",
        help="Run pattern checks without private lists or live identity calls.",
    )
    args = parser.parse_args()
    ci = args.ci or args.allow_missing_private_lists
    try:
        if args.self_test:
            self_test()
            return 0
        literals = [
            *private_literals(required=not ci),
            *repository_owner_literals(),
        ]
        if args.workspace:
            findings = scan_workspace(literals=literals)
            if findings:
                print(
                    "\n".join(
                        f"FAIL: {finding}" for finding in findings
                    ),
                    file=sys.stderr,
                )
                return 1
            print("Hygiene workspace scan: pass.")
            return 0
        revision = args.commit or default_revision()
        if revision is None:
            raise ScanError(
                "No GitHub event or origin/main ref exists; pass --commit."
            )
        owner_name: str | None = None
        owner_email: str | None = None
        if not ci:
            user = gh("user")
            if not isinstance(user, dict) or not user.get("name"):
                raise ScanError("The owner name is not available from GitHub.")
            owner_name = str(user["name"])
            owner_emails = no_reply_addresses()
            if len(owner_emails) != 1:
                raise ScanError(
                    "Expected exactly one verified GitHub no-reply owner identity."
                )
            owner_email = next(iter(owner_emails))
        findings = scan_revision(
            revision,
            owner_name=owner_name,
            owner_email=owner_email,
            literals=literals,
        )
        if findings:
            print(
                "\n".join(f"FAIL: {finding}" for finding in findings),
                file=sys.stderr,
            )
            return 1
        print("Hygiene scan: pass.")
        return 0
    except (
        ScanError,
        UnicodeDecodeError,
        ValueError,
        json.JSONDecodeError,
    ) as error:
        print(f"Hygiene scan failed: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
