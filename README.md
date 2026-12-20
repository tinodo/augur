# Augur

Augur turns canonical Herald resource-change events into reviewable Azure
monitoring drafts. It validates each candidate, resolves the admitted scope
and supporting evidence, stores a versioned draft, and exposes an
approval-gated path for Azure Monitor operations.

**Documentation:** [GitHub Pages](https://tinodo.github.io/augur/)

**Runtime:** five .NET Azure Function workers provide Herald ingestion,
candidate registration, scope and evidence reads, draft retrieval, and
fail-closed execution. A sixth Function app, the operator console, shows what
they are doing. The reference development deployment uses managed identities
and private data endpoints.

## Capabilities

- Consume the pinned Herald v2 event bundle.
- Create bounded monitoring candidates without static resource-kind rules.
- Persist versioned review drafts for authenticated retrieval.
- Bind execution to exact scope, approval, package, operation, and artifact
  hashes.
- Keep Azure Monitor changes disabled until execution is explicitly enabled.
- Show Augur's own running state in a sign-in-protected operator console and
  an Azure Monitor workbook. Both show only what belongs to Augur.

## Observe the running system

Two views ship with the runtime. Neither can change Azure Monitor, scopes or
approvals, and neither shows anything that belongs to the event feed: the feed
has its own console and workbook.

**Operator console.** One web page, hosted as its own Function app with its
own managed identity. Only the people you list can sign in, through Microsoft
Entra ID. It refreshes every 30 seconds and shows:

- the depth of Augur's inbound and candidate queues, and messages that failed;
- the newest review drafts (up to 50), with full detail one click away. Augur
  keeps a resource only as a hash, so a draft's target shows as a short hash;
- optionally, a **Simulate a delivery** button. It is off unless the
  deployment turns it on for a development environment. It places one clearly
  labelled synthetic delivery in Augur's inbound queue, as the feed would, so
  you can watch a test draft appear. It enters at Augur's own queue and does
  not pass through the feed, so it exercises Augur, not the feed. It changes
  nothing in Azure and is limited to one delivery every 30 seconds.

**Azure Monitor workbook.** *Augur operations*, in the deployment resource
group (also under **Monitor → Workbooks**). It shows a funnel from feed event
to review draft with runs and failures for each stage, throughput over time,
failed runs, exceptions, messages moved to failed queues and the Function App
inventory. It reads only Augur's own Application Insights. The console links
to it.

Turn both on once with your own Azure CLI sign-in. The script is safe to run
again and stores nothing in the repository:

```text
python iac/runtime/enable_console.py --product augur --resource-group <group>
```

It creates the console app and a secretless Microsoft Entra app registration,
always allows you (add `--allow <user>` for others; the list is complete, so
anyone else who had access loses it), removes any role the console's identity
holds that the template no longer declares, and publishes the workbook. Add
`--enable-simulation` to turn on the simulated delivery in a development
environment; running again without it takes the grant away. The `runtime`
workflow expects the console app, so run the script before the first
deployment that includes it. Then run the workflow once so the pipeline
publishes the console code with the other workers.

To go deeper, use the standard Azure views:

1. Open the deployment resource group in the Azure portal and locate the
   Augur Function App workers and Application Insights resource.
2. Filter to **Function App** resources to see `Brain`, `Hands`,
   `ScopeController`, `Librarian`, `Registrar`, and the console. Each app
   provides **Functions**, **Monitor**, and **Log stream**.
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
