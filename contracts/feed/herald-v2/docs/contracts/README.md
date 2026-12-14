# Feed v2 contract

Herald publishes CloudEvents 1.0. The major version is carried in the
CloudEvent `type`, not inferred from a producer, route or consumer.

## Event contracts

The portable bundle contains three exact shapes:

| Type | Purpose | Required data |
|---|---|---|
| `feed.resource.changed.v2` | A successful write or action hint for one canonical ARM resource | `subscriptionId`, `resourceType`, `operation`, `outcome`, `occurredAt`, `observedAt` |
| `feed.resource.deleted.v2` | A successful delete hint for one canonical ARM resource | The same resource fields, with `operation: delete` |
| `feed.subscription.connected.v2` | Control evidence that a verified subscription connection is active | `subscriptionId`, `connectionGeneration`, `connectedAt` |

Resource events require `subject` to be the canonical resource ID and require
its subscription and provider resource type to match `data`. Control events do
not admit `subject`, `resourceId`, `resourceType` or `operation`. The CloudEvent
`source` is `urn:herald:subscription:<UUID>`, and `(source, id)` is the portable
deduplication key.

Canonical events are at most 64 KiB, use explicit UTC `Z` timestamps, and have
no arbitrary top-level or data properties. The publisher-side sanitizer may
ignore at most eight bounded unknown extension fields at each event boundary,
but those fields are never copied into canonical output. Required fields stay
required.

The subscription control event uses a deterministic ID derived from the
subscription, positive connection generation and `connectedAt` value. A
consumer must not infer resource state from that event.

## Registry and replay

`registry/schema/subscriber-registry.schema.json` binds one consumer to a
subscription scope, bounded resource-group/resource-type/operation/event-type
filters, one approved destination and one delivery identity. Destinations are
Storage Queue, Service Bus queue/topic or Event Hubs only. A registry entry is
reviewed for at most 366 days.

`registry/schema/replay-command.schema.json` binds replay to an entry and a
reviewed command reference. The replay window is shorter than 14 days, cannot
extend after `requestedAt`, includes the exact approved `registryRevision`, and cannot name a consumer, subscription, resource
scope or event type outside the registry grant. It carries no alternate
destination.

## Verify a bundle

The manifest records sorted relative paths and SHA-256 file digests. Its
`bundleSha256` is SHA-256 over the UTF-8 canonical JSON of:

```text
{"bundle":"herald-feed-contract","files":[...],"majorVersion":2,"schemaVersion":1}
```

Keys are sorted, arrays retain manifest order, JSON is compact, and the
encoding is UTF-8. Before hashing, text files are normalized from CRLF or bare
CR to LF; this makes Git blobs and CRLF checkouts produce the same digest.
Verify every file digest and then the aggregate:

```text
python contracts\feed\verify_bundle.py
```

The standalone verifier is itself listed and hashed in the manifest. The
command needs only the distributed bundle and Python's standard library. It
needs no feed application checkout, credentials, network or Azure SDK.

Validate a canonical input and inspect the emitted sanitized form with:

```text
python tools\contract\check_contract.py validate --kind event --path event.json
python tools\contract\check_contract.py sanitize-event --path event.json
python tools\contract\check_contract.py validate --kind registry --path registry.json
python tools\contract\check_contract.py validate --kind replay --path replay.json --registry registry.json
```

## Evolution

Minor evolution may add optional fields only. A breaking shape change needs a
new major `type`, a new bundle major where needed and explicit consumer opt-in.
No v1 deployment, migration or consumer is inferred by these files.
