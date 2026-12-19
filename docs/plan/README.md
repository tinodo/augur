# Execution records and pins

This directory describes the offline verifier for Augur. The verifier checks; it does not grant access, approve a gate, deploy, or run an action.

## What is pinned

- The IDEA, DESIGN, PLAN, work-package source, and this package.
- The Herald and Augur checkout registrations.
- The package and gate dependency graph.
- The four record schemas: package evidence, owner/gate approval, immutable artifact manifest, and protected execution ticket.

The full governance sources and real records stay outside the public repositories. A command receives the approved private governance root and records directory for one run; their paths are never committed here.

## Checks

From the Augur repository:

```text
python tools\plan\check_execution.py verify \
  --governance-root <approved-private-root> \
  --workspace-root <approved-workspace-root> \
  --expected-owner <github-owner> \
  --require-clean

python tools\plan\check_execution.py status \
  --governance-root <approved-private-root> \
  --workspace-root <approved-workspace-root> \
  --records-dir <approved-private-records>

python tools\plan\check_execution.py ticket \
  --governance-root <approved-private-root> \
  --workspace-root <approved-workspace-root> \
  --records-dir <approved-private-records> \
  --ticket <approved-private-ticket.json> \
  --owner-allowed-signers <approved-private-allowed-signers> \
  --owner-signature-identity <owner-signing-identity> \
  --owner-signature-namespace <owner-signing-namespace>
```

`ticket` can only report whether a ticket is runnable. It uses the actual UTC clock; `--as-of` is available only for diagnostic status output, never for a runnable verdict. The command returns no credential and performs no network, Azure, GitHub, release, or deployment action.

The owner provisions the external allowed-signers file and detached signatures; this package does not create, import, rotate, or publish a signing key. A status report without an owner trust anchor can show structure and unsigned readiness gaps, but it cannot pass a signed gate or make a ticket runnable.
The allowed-signers file uses plain, non-certificate entries without time-limited options. Its bytes are captured with the initial ticket inputs, and OpenSSH verifies captured detached-signature bytes rather than reopening either trust file later in the run.

## Record invariants

- A record with an unknown package, gate, owner item, test ID, source pin, or mode is rejected.
- A package needs all of its numbered tests and all of its prerequisites.
- A package whose plan boundary is `both` needs independent evidence from Herald and Augur.
- A blocked or failed prerequisite never satisfies a later package or gate.
- A blocked record remains blocked until a later explicit `supersedes` chain replaces it; ambiguous parallel records are rejected.
- Every ticket has a signed operation-bound authorization. Packages with listed owner items use their exact signed owner-item approvals; ownerless repository packages use a signed `operation_approval`.
- Owner approvals are verified with a fixed executable from the local system OpenSSH installation, never a program resolved from a checkout or records directory.
- A package passed with `read_only`, `repository`, or `live` mode cannot rely on weaker offline evidence.
- Every required test for one package and repository must use one commit and artifact manifest; multiple required owner approvals for that package/repository must bind the same operation.
- A blocked, failed, or unauthorized current package cannot produce a runnable ticket. Any error enumerating the private records directory aborts verification.
- The verifier launches fixed system copies of Git and OpenSSH. It compares the complete index entry set with the pinned HEAD tree, hashes every indexed worktree entry, rejects index flags, split indexes, Windows filesystem path aliases, and effective filter drivers, checks submodule cleanliness without ignore overrides, and refuses effective origin URL rewriting. Git materialization disables replacement objects, filesystem monitors and optional index writes, normalizes native Git boolean values such as `yes`, and runs in an isolated temporary policy snapshot so live filter changes cannot launch helpers. Artifact ancestry is derived from raw commit-parent bytes, not graft-sensitive merge-base metadata.
- OpenSSH verifies detached-signature bytes captured in the initial private record snapshot, not a signature reopened by path. The command rechecks the complete record inventory and reports its SHA-256; an in-flight add, delete, or change makes the ticket stale.
- A gate needs current owner signatures, a current owner decision, approvals for every named owner item, exact witness digests, and signed admitted-scope references supported by cited evidence. A ticket must match a directly required gate's admitted scope.
- Cloud gate scopes must also match the exact signed read-only/live operation scope, and a package cannot pass under a prerequisite gate that does not admit its approved operation scope.
- A ticket needs current signed approvals, an operation binding to its exact repository, action, scope reference, commit, artifact digest, distinct template/parameter digests where mutation is allowed, a clean current checkout, and a verified manifest.
- The verifier rechecks the actual UTC/monotonic clock and every referenced approval before returning a runnable verdict. Private record inventories are enumerated twice, and checkout sealing alternates full clean-worktree scans with private-record and signer generations so a final full checkout is followed by one more trust scan before clocks and authorization boundaries are sampled.
- Artifact bytes are read from the pinned Git commit and checked by SHA-256 and byte count.
- An artifact manifest proves the complete base-to-head change set. Both base and head objects are checked; unlisted additions, modifications, deletions, renames, symlinks, submodules, binaries, and out-of-bound paths are rejected.
- A live manifest separately pins exact template and parameter files in `execution_inputs`; they must be distinct and are verified in the commit even when unchanged by the package change set.
- JSON configuration and record identities use canonical JSON SHA-256, so CRLF and LF line endings do not change a pin.
- A changed source pin, stale evidence, malformed approval, expired ticket, wrong repository, wrong action mode, missing parameter digest, or dirty checkout produces no runnable ticket.

The records checked by this package are private operating data. Do not put real scope identifiers, credentials, deployment evidence, or owner decisions in public test fixtures or public documentation.
