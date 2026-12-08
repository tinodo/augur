#!/usr/bin/env python3
"""Scan outgoing commits for private data before a push to a public repository."""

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
EMAIL = re.compile(r"(?<![\w.+-])[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}(?![\w-])")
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
TRAILER = re.compile(r"^([A-Za-z][A-Za-z-]*):\s+.+<([^<>]+)>\s*$")
TOKEN_PATTERNS = [
    (
        "GitHub token",
        re.compile(
            r"(?<![A-Za-z0-9])"
            + "(?:"
            + "gh"
            + "p_|github"
            + "_pat_)[A-Za-z0-9_]{20,}"
        ),
    ),
    ("private key", re.compile("-----" + "BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    (
        "cloud secret label",
        re.compile(
            "(?i)(?:client" + r"_secret|clientsecret|subscription" + r"_key)\s*[:=]"
        ),
    ),
    (
        "Azure storage account key",
        re.compile(r"(?i)AccountKey=[A-Za-z0-9+/]{20,}={0,2}"),
    ),
]


class ScanError(RuntimeError):
    pass


def git(*arguments: str, binary: bool = False) -> str | bytes:
    environment = os.environ.copy()
    environment["GIT_NO_REPLACE_OBJECTS"] = "1"
    result = subprocess.run(
        ["git", *arguments],
        cwd=ROOT,
        capture_output=True,
        env=environment,
        check=False,
    )
    if result.returncode:
        message = result.stderr.decode("utf-8", errors="replace").strip()
        raise ScanError(f"git {' '.join(arguments[:2])}: {message}")
    return result.stdout if binary else result.stdout.decode("utf-8", errors="strict")


def default_revision() -> str | None:
    result = subprocess.run(
        ["git", "show-ref", "--verify", "--hash", "refs/remotes/origin/main"],
        cwd=ROOT,
        capture_output=True,
        env={**os.environ, "GIT_NO_REPLACE_OBJECTS": "1"},
        check=False,
    )
    if result.returncode != 0:
        return None
    commit = result.stdout.decode("utf-8", errors="strict").strip()
    if re.fullmatch(r"[0-9a-f]{40}", commit) is None:
        raise ScanError("origin/main did not resolve to one exact commit.")
    return commit + "..HEAD"


def gh(endpoint: str) -> object:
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
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode:
        raise ScanError(f"Cannot read {endpoint}; authenticate with gh first.")
    return json.loads(result.stdout)


def private_literals(*, required: bool = True) -> list[str]:
    words: set[str] = set()
    for relative in ("local/estate-patterns.txt", "local/other-projects.txt"):
        path = ROOT / relative
        if not path.is_file():
            if required:
                raise ScanError(f"Required private word list is missing: {relative}")
            continue
        for line in path.read_text(encoding="utf-8").splitlines():
            value = line.strip()
            if value and not value.startswith("#"):
                words.add(value)
    return sorted(words, key=len, reverse=True)


def no_reply_addresses() -> set[str]:
    user = gh("user")
    if not isinstance(user, dict) or not user.get("login"):
        raise ScanError("The authenticated GitHub user is not available.")
    emails = gh("user/emails")
    if not isinstance(emails, list):
        raise ScanError("The authenticated user's e-mail list is not available.")
    return {
        str(item["email"])
        for item in emails
        if item.get("verified")
        and str(item.get("email", "")).endswith(NO_REPLY_DOMAIN)
    }


def scan_text(
    text: str,
    where: str,
    literals: Iterable[str],
    allow_email: bool = False,
) -> list[str]:
    findings: list[str] = []
    if WINDOWS_PATH.search(text):
        findings.append(f"{where}: absolute Windows path")
    if UNC_PATH.search(text):
        findings.append(f"{where}: UNC path")
    if POSIX_PATH.search(text):
        findings.append(f"{where}: absolute home path")
    if GUID.search(text):
        findings.append(f"{where}: GUID-like identifier")
    if not allow_email and EMAIL.search(text):
        findings.append(f"{where}: e-mail address in tracked text")
    for label, pattern in TOKEN_PATTERNS:
        if pattern.search(text):
            findings.append(f"{where}: {label}")
    folded = text.casefold()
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
        trailer = TRAILER.fullmatch(line)
        if trailer and trailer.group(2) in approved_mailboxes:
            public_lines.append(
                line.replace(f"<{trailer.group(2)}>", "<no-reply mailbox>")
            )
            continue
        public_lines.append(line)
    return scan_text("\n".join(public_lines), where, literals)


def scan_commit(
    commit: str, owner_name: str, owner_email: str, literals: Iterable[str]
) -> list[str]:
    metadata = str(
        git(
            "show",
            "-s",
            "--format=%an%x00%ae%x00%cn%x00%ce%x00%B",
            commit,
        )
    )
    author_name, author_email, committer_name, committer_email, message = (
        metadata.split("\0", 4)
    )
    findings: list[str] = []
    if author_name != owner_name or author_email != owner_email:
        findings.append(f"{commit}: author is not the owner's no-reply identity")
    if committer_name != owner_name or committer_email != owner_email:
        findings.append(f"{commit}: committer is not the owner's no-reply identity")
    findings.extend(
        scan_text(author_name, f"{commit}: author name", literals)
    )
    findings.extend(
        scan_text(
            committer_name,
            f"{commit}: committer name",
            literals,
        )
    )
    approved_mailboxes = {owner_email}
    findings.extend(
        scan_message(
            message,
            f"{commit}: commit message",
            literals,
            approved_mailboxes,
        )
    )
    tree = git("ls-tree", "-r", "--full-tree", "-z", commit, binary=True)
    if not isinstance(tree, bytes):
        raise ScanError("git returned the wrong tree data type.")
    records = sorted(filter(None, tree.decode("utf-8", errors="strict").split("\0")))
    for record in records:
        try:
            header, path = record.split("\t", 1)
            _, object_type, object_id = header.split()
        except ValueError as error:
            raise ScanError(f"{commit}: malformed git tree record") from error
        if object_type != "blob":
            findings.append(f"{commit}: {path}: non-blob tree entry")
            continue
        findings.extend(scan_text(path, f"{commit}: path {path}", literals))
        raw = git("cat-file", "blob", object_id, binary=True)
        if not isinstance(raw, bytes):
            raise ScanError("git returned the wrong file data type.")
        if b"\0" in raw:
            findings.append(f"{commit}: {path}: binary file is not eligible in WP-012")
            continue
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            findings.append(f"{commit}: {path}: non-UTF-8 text")
            continue
        findings.extend(scan_text(text, f"{commit}: {path}", literals))
    return findings


def self_test() -> None:
    words = ["private-example-word"]
    clean = scan_text("A normal public sentence.", "test", words)
    if clean:
        raise ScanError(f"clean test failed: {clean}")
    negative = [
        "C:" + "\\" + "Users" + "\\" + "someone",
        "\\" + "\\" + "server" + "\\" + "share",
        "12345678-"
        + "1234-"
        + "1234-"
        + "1234-"
        + "123456789abc",
        "name" + chr(64) + "example.invalid",
        "private-example-word",
    ]
    labels = [
        scan_text(value, "test", words)
        for value in negative
    ]
    if any(not value for value in labels):
        raise ScanError("A seeded private-data test was not detected.")
    approved = {"owner-id+owner" + NO_REPLY_DOMAIN}
    allowed_trailer = (
        "Co-authored-by: Maintainer "
        "<owner-id+owner"
        + NO_REPLY_DOMAIN
        + ">"
    )
    if scan_message(allowed_trailer, "test trailer", words, approved):
        raise ScanError("An approved no-reply trailer was rejected.")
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
        default=default_revision(),
        help="A revision or revision range; defaults to outgoing commits after origin/main when available.",
    )
    parser.add_argument(
        "--self-test", action="store_true", help="Run fixed positive and negative checks."
    )
    parser.add_argument(
        "--allow-missing-private-lists",
        action="store_true",
        help="CI-only: allow the git-ignored owner word lists to be absent.",
    )
    args = parser.parse_args()
    try:
        if args.self_test:
            self_test()
            return 0
        if args.commit is None:
            raise ScanError(
                "No origin/main tracking ref exists; pass an explicit --commit."
            )
        user = gh("user")
        if not isinstance(user, dict) or not user.get("name"):
            raise ScanError("The owner name is not available from GitHub.")
        owner_emails = no_reply_addresses()
        if len(owner_emails) != 1:
            raise ScanError(
                "Expected exactly one verified GitHub no-reply identity for the owner."
            )
        owner_email = next(iter(owner_emails))
        revisions = str(git("rev-list", "--reverse", args.commit)).splitlines()
        if not revisions:
            raise ScanError("The requested revision selects no commits.")
        literals = private_literals(required=not args.allow_missing_private_lists)
        findings = [
            finding
            for revision in revisions
            for finding in scan_commit(
                revision, str(user["name"]), owner_email, literals
            )
        ]
        if findings:
            print("\n".join(f"FAIL: {finding}" for finding in findings), file=sys.stderr)
            return 1
        print(
            f"Hygiene scan: pass ({len(revisions)} commit"
            f"{'s' if len(revisions) != 1 else ''})."
        )
        return 0
    except (ScanError, UnicodeDecodeError, ValueError) as error:
        print(f"Hygiene scan failed: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
