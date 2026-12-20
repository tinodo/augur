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
- The managed identity can read the review draft and proposal containers and
  the properties (message counts) of four named queues. When approvals are on
  it can also send to the `augur-approved-operations` and `augur-reconcile`
  queues, and it can send to the `herald-events` queue (Augur's own inbound
  queue) only while the simulated delivery is switched on. The queue read role
  is a custom role that grants nothing but reading queue properties: it cannot
  peek, receive, add or delete messages. It has no role on the Hands settings,
  any Azure Monitor resource or any other product's Storage, archive or
  telemetry: the console shows nothing that belongs to the event feed. Apart
  from full access to its own Storage account, which holds the approvals, each
  role assignment is scoped to one container or queue, never to a Storage
  account. A deployment only ever adds roles, so the enable script removes any
  other role the identity holds in the resource group on every run.
- The state-changing calls are: approve (one or up to 25 changes), try again,
  ask for a fresh look at the resources, and, only when the deployment turns
  it on for a development environment, one synthetic, clearly labelled
  delivery. Each requires a same-origin request, a custom header and an
  explicit per-action confirmation header. The simulated delivery is limited to
  one every 30 seconds and a fresh look to one a minute.
- Pages are served with a strict content security policy, and the console
  never reads or shows secrets or keys.
- The Azure Monitor workbook reads Augur's own Application Insights with the
  viewer's own permissions and grants nothing to any worker.

## Monitoring changes

Augur creates an alert rule only after the owner approves that exact change in
the operator console. The boundaries that make that true:

- **Who can write what.** The console writes the owner's decisions (the
  request, the scope and the approval for each change) to its own Storage
  account, where no other identity can write them. The executor (Hands) and
  Brain can read what they need there and nothing more; the executor alone can
  write its outcome ledger. Brain, which proposes, holds no right to write an
  approval, a scope or a request, so a proposal cannot authorize itself.
- **What the owner approves is what runs.** The console re-validates the
  proposal on approval with the same exact-key and hash checks the executor
  applies, shows the plain-words condition built from the request itself (not
  from text next to it), and refuses a proposal that changed after it was
  shown, expired, is outside the enrolled resource groups, or would go over the
  monthly allowance. The queue message carries only the operation identifier.
- **Who may approve, and Azure's own answer.** Being allowed to open the
  console is not being allowed to approve. A person is named as an approver in
  one of two ways: an operator (listed when the console is set up), or the
  approver of the team that declared the resource, in a route that an operator
  wrote in the console. A resource that no team declared can be approved by
  operators only. Being named is half of it: the person must also hold, at that
  resource, the permission to write metric alert rules, and Azure itself says
  so. Approving sends the person to Microsoft Entra to sign in for Azure
  Resource Manager (the authorization code flow with PKCE, the delegated
  `user_impersonation` scope, no refresh token). The registration has no
  secret: the console proves who it is with a token of its managed identity.
  The console reads the person's own permissions at the resource, their deny
  assignments and, as a live proof, the resource's metric definitions, all with
  the person's own token, which lives in memory for that one request. A
  deny assignment that might apply (it names the person, everyone or a group
  the console cannot resolve), a partial or malformed answer and an error all
  refuse: nothing is approved on a guess. Removing a rule whose resource is
  gone needs no metric read. Role-assignment conditions are not visible to the
  permissions call; they exist only for data actions and cannot apply to the
  metric alert write this check asks about, which is a stated residual. The
  step that sends the person away records a single-use state bound to the
  person, the exact proposals and hashes, and the browser that started it; the
  return is refused when any of them differs, and a request from anyone else
  leaves the state for its owner instead of using it up. Each sign-in has its
  own cookie, so two open sign-ins do not clear each other. Who may approve is
  read from storage, never from a copy, when the person returns and again just
  before anything is written, so a route edited in between is honoured. The
  evidence of the check is stored before the approval, and each change in a
  request is recorded or refused for itself. The executor still makes the
  write with its own identity in Augur's rules group, so the check shows that
  Azure would let this person author the monitoring, not that they could write
  into that group.
- **What people see.** Operators see every proposal, rule and decision. A
  person named on a route sees that route's items and nobody else's, and the
  detail of a proposal follows the same rule.
- **Routes.** Routes and the scopes teams declare are stored in the console's
  own Storage account as versioned records that only an operator can change;
  a version becomes current only when the guarded current record is
  published, so a failed save never blocks the next one. Approver groups are
  read from the token's group claim, which the registration limits to groups
  assigned to the console's application, so only direct members count, a
  person whose claim overflows counts as being in no group, and a group that
  the console does not admit cannot be named. Email and Teams destinations
  are checked against the domains and exact hosts the deployment names, and a
  Teams address that carries a signature is refused because a signature would
  make the address itself a credential.
- **Messages to the people who decide.** The Notifier is an app of its own
  with its own managed identity, and it shares none with another worker: the
  identity the other workers use for their host storage and telemetry can write
  their code and send to their queues, and the Notifier is the one worker that
  holds a right outside Azure. Its code and its host's own state are kept in
  containers of its own, each writable only by that identity, and its only role
  on Application Insights is to publish telemetry. It holds no Azure Resource
  Manager role and no right to write an approval, a scope or an alert rule. It
  can read what was proposed, decided and done and the routes, and write one
  container of its own record of what it sent. A message is generic: a count
  and a link to the console, never a resource name or a decision, and it is
  never sent with an approve action, because the decision needs the approver's
  own sign-in. Email goes through Microsoft Graph from one mailbox: the identity
  holds no mail permission in Microsoft Entra, only the Exchange role
  `Application Mail.Send` limited to that mailbox, and the Notifier mails only
  the domains the deployment names, one recipient to a message, while an
  Exchange mail-flow rule rejects mail from the mailbox to every other domain.
  The setup tool puts that rule in force before it grants the right to send,
  refuses to adopt a mailbox that is not the shared one, and names its Exchange
  objects per deployment. A Teams destination is a Workflows webhook: the
  Notifier sends its own token only to an exact host the deployment names, on
  the documented path, without a signature in the address, over a connection
  that follows no redirect and refuses a name that resolves to a private
  address, and only to an address that has passed a test in which the flow
  rejected a request with no token; changing the address means testing again.
  Each message is reserved in storage before it is sent, so two runs never send
  the same one and an uncertain send is never repeated; a destination gets at
  most 48 messages a day, of all kinds and tests together.
- **The executor's reach.** Hands signs in as its own managed identity. Its
  only write right is a custom role that can read, write and delete metric
  alert rules in one dedicated resource group, and it also holds Reader on the
  runtime resource group, which Azure requires before it accepts a rule on a
  resource and which lets it confirm a resource is gone before deleting that
  resource's rule. Placement is also bound in configuration: an approval for
  another group, or for a resource outside the enrolled groups, is refused. It
  refuses to change or delete a rule Augur did not create, and it deletes a
  rule only after Azure itself says the resource no longer exists. The code the
  executor runs is kept in its own blob-only Storage account that only the
  executor's identity can write, so no other worker can swap in different code
  and skip the approval.
- **The model.** One answer is asked per resource type, and one per size or
  tier class of that type. The model sees only the type, the metric names,
  units and aggregations Azure publishes for it, and a short list of the
  resource's size and tier settings that Augur has redacted first (property
  names that are plain camel-case words only, no identifiers, addresses,
  dates, secrets, free text or long values, at most 80 settings).
  Its answer is checked against those facts. A level the model may not state,
  anything other than a percentage, is measured by code from the resource's own
  history and shown with its basis, and the proposed rule is replayed on the
  newer part of that history before it is offered. Daily calls are capped, and
  the model account answers through Microsoft Entra only. Brain reads those
  settings with the runtime identity it shares with the other workers, which
  can read the runtime resource group; a resource it may not read stays
  unclassified.

Residual risks, stated plainly: the executor and package-deployment code are
trusted; Brain and the other workers still share one identity that can reach
all of Augur's own storage account (it cannot reach the console's decisions
or the executor's code);
that shared identity and the executor can read the runtime resource group;
there is one rule per resource; rules only detect and notify nobody; and
approvals are made by a person, so the system never approves on its own.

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
