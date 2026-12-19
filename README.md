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

## Observe the running system

There is no packaged Grafana dashboard or Azure Workbook. The deployed
reference sends worker telemetry to workspace-based Application Insights,
then uses Azure Monitor and Log Analytics for health and diagnostics.

1. Open the deployment resource group in the Azure portal and locate the
   Augur Function App workers and Application Insights resource.
2. Filter to **Function App** resources to see `Brain`, `Hands`,
   `ScopeController`, `Librarian`, and `Registrar`. Each app provides
   **Functions**, **Monitor**, and **Log stream**.
3. Open the Augur Application Insights resource for **Live metrics**,
   **Failures**, and **Logs**. This query summarizes worker invocations:

   ```kusto
   requests
   | where timestamp > ago(24h)
   | summarize invocations = count(), failures = countif(success == false)
       by cloud_RoleName, operation_Name
   | order by failures desc, invocations desc
   ```

4. Open the Augur Storage account. The `herald-events` queue is the ingress
   handoff from Herald, and `augur-monitoring-candidates` is the candidate
   handoff to Registrar. Backlog should drain while the workers are healthy.
5. Inspect the `augur-drafts`, `augur-scopes`, `augur-evidence`, and
   `augur-approvals` Blob containers to see the persisted review records.
   Drafts can be awaiting approval without any Azure Monitor resource being
   changed.
6. Open **GitHub Actions** in `tinodo/augur` to check the `validate` run, the
   OIDC-only `runtime` deployment that follows a successful exact-`main`
   validation, and the `docs` build and Pages deployment for the same commit.

Hands defaults to disabled. Until it is explicitly enabled and receives exact
scope, approval, operation, and content bindings, a controlled denial is the
expected execution result.

The runtime Storage accounts disable public network access. Browse queue and
Blob data only from an authorized host or network path that can reach their
private endpoints.

**Licence:** [MIT](LICENSE).

Microsoft Azure, Azure Monitor, and the named Microsoft services are trademarks of the Microsoft group of companies. They are named only to describe the technologies Augur uses; no endorsement is implied.
