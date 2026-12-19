# Typed Augur contracts

This package pins Herald's reviewed feed v2 bundle and defines the finite
offline envelopes shared by later Augur components. It creates no alert policy,
resource recipe, Azure grant or runtime behavior.

## Pinned feed dependency

`contracts/feed/herald-v2.pin.json` binds the copied Herald bundle root, its
major version, aggregate SHA-256 and source commit. The copied bundle includes
its original manifest and standard-library verifier. Verify the pin with:

```text
python tools\contract\check_contract.py verify-feed-pin
```

A future Herald release must publish the same bytes before Augur can update the
pin. A changed file, digest or major version fails closed.

## Autopilot envelopes

`config/schemas/autopilot-contracts.schema.json` defines exact version-1 shapes
for:

- current approvals and revocation;
- generic cards, evidence hashes, finite dimensions and canonical content hash;
- `upsert` versus cleanup rule operations;
- cost holds;
- current outcomes;
- reviewed operator commands; and
- bounded assessment telemetry.

An `upsert` requires model, active card, approved route, expected rule hashes
and a proposed cost. A cleanup is deliberately different: it requires ownership
and target-absence evidence plus an approved teardown reason, and forbids model,
card and route fields. Card dimensions are limited to eight dimensions, 25
values each and 10,000 finite combinations.

Canonical documents use sorted compact UTF-8 JSON, strict whole-second UTC `Z`
times, exact hashes and bounded symbols. `check_contract.py` also forbids
executable text, recipients and recipe fields.

Validate a portable fixture with:

```text
python tools\contract\check_contract.py validate --path contracts\fixtures\upsert.valid.json
python tools\contract\check_contract.py validate-feed-event --path event.json
```

An upsert's approval must bind both the exact operation hash and the exact card
version/content hash; cleanup's approval binds the exact operation hash and
must not carry a card. Approval records therefore carry `operationHash` and an
artifact hash; the bundle validator recomputes both rather than trusting
symbols. Use
`validate-operation` with those separate files and an explicit UTC time. The
ordinary `validate` command accepts an optional `--as-of` for envelope
liveness checks:

```text
python tools\contract\check_contract.py validate-operation --operation operation.json --approval approval.json --card card.json --as-of 2026-01-02T03:00:00Z
```

The repository carries positive and negative operation fixtures and tests. The
schemas are transport and storage contracts; they do not authorize a live
operation, prove live state, select a recipient or grant apply access.
