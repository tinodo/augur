# Augur

Augur turns canonical Herald resource-change events into reviewable Azure
monitoring drafts. It validates each candidate, resolves the admitted scope
and supporting evidence, stores a versioned draft, and exposes an
approval-gated path for Azure Monitor operations.

**Documentation:** [GitHub Pages](https://tinodo.github.io/augur/)

**Runtime:** five .NET Azure Function workers provide Herald ingestion,
candidate registration, scope and evidence reads, draft retrieval, and
fail-closed execution. The reference development deployment uses managed
identities and private data endpoints.

## Capabilities

- Consume the pinned Herald v2 event bundle.
- Create bounded monitoring candidates without static resource-kind rules.
- Persist versioned review drafts for authenticated retrieval.
- Bind execution to exact scope, approval, package, operation, and artifact
  hashes.
- Keep Azure Monitor changes disabled until execution is explicitly enabled.

**Licence:** [MIT](LICENSE).

Microsoft Azure, Azure Monitor, and the named Microsoft services are trademarks of the Microsoft group of companies. They are named only to describe the technologies Augur uses; no endorsement is implied.
