# Security overview

This repository is public. Keep secrets, tenant identifiers, subscription
identifiers, real resource names, private addresses, local paths, personal
data, copied vendor documentation, and unredacted incident evidence out of
tracked files, commit messages, issues, pull requests, logs, and artifacts.

Report vulnerabilities through GitHub private vulnerability reporting as
described in `SECURITY.md`. Public issues are for non-sensitive product
defects only.

Changes arrive through pull requests. Preview, validation, documentation and
package-build workflows do not receive deployment credentials or a cloud
identity. The sole privileged workflow is the hash-reviewed `runtime`
workflow. It runs only after a successful validation of the exact `main`
commit, or through an explicit dispatch from `main`.

Only the runtime workflow's deployment job can request an OpenID Connect token.
That job uses a protected `runtime` environment with four exact-name
environment secrets for tenant, subscription, client and resource-group
selection. A workload-federation credential binds the identity to the Augur
repository and that environment; the secret values and concrete targets
remain outside the repository. The build job runs without those secrets or
cloud identity.

Trusted workflows pin actions to immutable commits, use restricted
permissions, and invoke only reviewed scripts. The deployment helper rejects
unexpected destructive Azure changes, redacts command output, verifies package
hashes and checks the live runtime before reporting success. Release approval
remains manual.

## Operator console

The operator console is a separate Function app with its own managed identity.
It stays closed until an owner turns it on and lists the people who may use it:

- Microsoft Entra ID built-in authentication protects every route, and sign-in
  requires an explicit user assignment. The app also checks the signed-in
  object identifier against its own allow list, and it fails closed when that
  list is empty or authentication is off.
- The app registration holds no secret. The console's managed identity is its
  only credential.
- The managed identity can read the review draft container and the properties
  (message counts) of four named queues, and it can send to the `herald-events`
  queue, which is Augur's own inbound queue, only while the simulated delivery
  is switched on. The queue read role is a custom role that grants nothing but
  reading queue properties: it cannot peek, receive, add or delete messages.
  It has no role on scopes, evidence, approvals, the Hands settings, any Azure
  Monitor resource or any other product's Storage, archive or telemetry: the
  console shows nothing that belongs to the event feed. Apart from full access
  to its own deployment-and-state Storage account, each role assignment is
  scoped to one container or queue, never to a Storage account. A deployment
  only ever adds roles, so the enable script removes any other role the
  identity holds in the resource group on every run.
- The only state-changing call places one synthetic, clearly labelled delivery
  in the inbound queue. It exists only when the deployment turns it on for a
  development environment, it requires a same-origin request, a custom header
  and an explicit confirmation header, and it is limited to one delivery every
  30 seconds.
- Pages are served with a strict content security policy, and the console
  never reads or shows secrets or keys.
- The Azure Monitor workbook reads Augur's own Application Insights with the
  viewer's own permissions and grants nothing to any worker.

Before a push, run:

```text
python -B tools/hygiene/check.py
```

The command scans the complete candidate workspace and outgoing commits, lints
workflows, runs the focused Python checks, and verifies locked restore inputs
without writing feed configuration.
The read-only settings verifier reports pass or fail for each settings group:

```text
python -B tools/github/verify.py --repository owner/repository
```
