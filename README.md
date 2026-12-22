# Augur

Augur turns canonical Herald resource-change events into reviewable Azure
monitoring proposals. It looks at each resource, asks a model which metric is
worth watching, measures what is normal for that resource from its own metric
history, tests the resulting alert rule on history it did not use to choose the
level, and shows the proposal in its operator console. **Nothing is
created until you approve it**; after you do, Augur creates that one alert
rule in Azure.

**Documentation:** [GitHub Pages](https://tinodo.github.io/augur/):
[the manual](https://tinodo.github.io/augur/manual.html),
[how Augur learns](https://tinodo.github.io/augur/learning.html),
[architecture](https://tinodo.github.io/augur/architecture.html) and
[operate it](https://tinodo.github.io/augur/operate.html).

**Runtime:** six .NET Azure Function workers provide Herald ingestion,
candidate registration, scope and evidence reads, draft retrieval, notification
and fail-closed execution. A seventh Function app, the operator console, shows
what they are doing and is where you decide. The reference development
deployment uses managed identities and private data endpoints.

## Capabilities

- Consume the pinned Herald v2 event bundle.
- Create bounded monitoring candidates without static resource-kind rules.
- Persist versioned review drafts for authenticated retrieval.
- Propose one metric alert rule per resource. A model is asked once per
  resource type and once per size or tier class, never per resource. It sees
  only the resource type, the metric names Azure publishes for it and a short
  redacted list of the resource's size and tier settings. A level with no fixed
  meaning is measured from the resource's own history; the model never states
  it.
- Create or remove an alert rule only after the owner approves that exact
  change in the operator console. The approval is recorded where only the
  console can write, and the executor carries out exactly what it records.
- Bind execution to exact scope, approval, package, operation, and artifact
  hashes. The executor writes only metric alert rules, only in one dedicated
  resource group, and only for resources in the enrolled groups.
- Tell the team that owns a resource, by email or a Teams webhook, that a change
  waits. A message is only a pointer to the console.
- Show Augur's own running state in a sign-in-protected operator console and
  an Azure Monitor workbook. Both show only what belongs to Augur.

## What you do

1. Open the Augur operator console (Function App, then **Overview** and
   **Default domain**) and sign in.
2. Augur proposes monitoring on its own: when a resource changes, every six
   hours, and when you choose **Check resources now**. Under **Approvals** each
   proposal shows the resource, the condition in plain words (for example,
   "Total Transactions is above 80 over 15 minutes"), why, what the level was
   measured from (or that it has a meaning of its own, such as a percentage),
   how often it would have fired in the history that was checked, on days that
   were not used to choose a measured level, and about what it costs (a rule is
   roughly ten US cents a month).
3. Choose **Review** to see the exact request, then **Approve**. To approve
   several, select them and choose **Approve selected** (at most 25 at a time).
   Augur sends you to Microsoft Entra for a moment, usually without asking you
   for anything, so Azure can check that you personally may make that change.
   The console refuses an approval that would go over the monthly allowance
   (5 US dollars unless you set another).
4. Within about a minute Augur creates the rule in its rules resource group.
   **Rules** lists it with a link, and **Recent decisions** shows whether it
   worked, with **Try again** if Azure refused it.
5. When a resource is deleted, Augur proposes removing its rule; you approve
   that too. A proposal you do not approve expires after 24 hours and Augur
   proposes it again. Each resource gets one rule, and one **Check resources
   now** looks at up to 100 resources, those never looked at first.

Rules only detect. When one fires, the alert appears in **Azure Monitor,
Alerts**; Augur does not notify anyone about a fired alert. The
[manual](https://tinodo.github.io/augur/manual.html) walks through every tab of
the console and answers the common questions.

## Who approves

Two things decide whether you can approve a change, and both must say yes.

1. **You are named.** Operators (the people you list with `--approver`) may
   approve any change. A team's own people may approve changes to what that
   team owns. An operator sets that up in the console, under **Teams**: add a
   team, name its approvers (people, or groups whose direct members count) and
   declare what the team owns (a subscription, a resource group or a resource;
   the most specific one wins). A resource no team declared can be approved by
   operators only.
2. **Azure agrees.** You must hold, at that resource, the permission to write
   metric alert rules (a Contributor on its resource group does). Augur does
   not guess this from a list of roles. When you press **Approve** it asks
   Azure with your own sign-in, in your name, and it stores nothing of that
   sign-in. If Azure cannot tell, because of a deny assignment that might
   apply or an error, nothing is approved and the console says why.

A Reader can see everything their team may see and approve nothing. The
approval needs a one-time administrator consent so that the console may ask
Azure about each person; the setup script records it when an administrator
runs it and says so when it could not.

**What you see.** Operators see every proposal, rule and decision. Anyone else
sees only those of the teams whose route names them, so one team never reads
another team's resources. A person who is in no route sees nothing.

Add a team's group with `--allow-group <object id>` when you run the setup
script, so its direct members can sign in. A route can only name a group that
the console admits this way, and a group that is taken off the list stops
nominating at once. Allowing a group turns on a group lookup in the built-in
sign-in that may need an extra Microsoft Graph right; that path has not been
tried live, so try it with one person before you rely on it.

## Who is told

A message tells the people a route names that a change waits for them. It is
only a pointer to the console: it says how many changes wait and links to the
right tab, and never names a resource or carries a decision. The approval
happens in the console with your own sign-in.

The **Notifier**, an app of its own with its own identity, sends them. It looks
every five minutes and sends:

- a message to the team's destinations when changes wait: the first one when
  work appears, then at most one per period the route sets;
- a reminder to the team's backup when nobody has answered within the
  escalation period, which is shorter than the 24 hours a request lives (60 to
  1380 minutes, 480 by default);
- a notice when a change expires without a decision (nothing was created) and
  when an approved change was carried out;
- to the team named `operators`, a message about work that no team owns and
  about messages that could not be delivered.

A destination gets at most 48 messages a day, tests included, so a fault can
never flood anyone. Every message is recorded and shown in the console under
**Teams**, in **Messages sent**. Press **Test** next to a destination to send a
test message. A channel that answers "accepted" has taken the message, which is
not proof that anyone read it.

**Email** goes out through Microsoft Graph from one shared mailbox, as a small
HTML page with a button and the same address as visible text. A person who may
administer Exchange Online sets it up once:

```text
python iac/runtime/enable_mail.py apply --resource-group <group> --mail-domain <domain> --apply
```

That creates the mailbox, gives the Notifier the one Exchange right to send as
it (`Application Mail.Send`, limited to that mailbox) and adds a mail-flow rule
that rejects mail from the mailbox to any domain you did not list. The rule is
put in place before the right to send is granted, and the tool stops, changing
nothing, when the address is a mailbox that is not the shared one, when the
mailbox's sign-in is not blocked or when the rule is switched off. Names in
Exchange are tenant-wide, so the scope and the rule carry this deployment's
suffix. The Notifier sends every message to one recipient, which matters
because Exchange treats a rule's exception as met when any recipient of a
message is on the list. Then run `enable_autopilot.py` again with the
`--mail-sender` it prints and the same `--mail-domain` values.

**Teams** needs no app and no bot. An ordinary Teams user creates a Workflows
webhook for a channel or chat (the template that posts a message when a
webhook request is received) and sets who can start it to the Notifier as a
specific user, never to anyone in the tenant. An operator adds the flow's
exact host with `--teams-host`, pastes the address into the route without any
`sig=` part, and presses **Test**. The test first proves that the flow refuses
a caller with no token, and only then sends the Notifier's own token. Nothing
goes to a Teams address, and no token with it, until that address has passed a
test, and changing the address means testing again. The test cannot show who
else in your tenant may start the flow: that is the "specific users" setting you
make in the flow. A webhook card cannot be updated or withdrawn, and the flow
belongs to the person who created it, so give it a co-owner.

## How Augur learns

Augur starts out knowing nothing about your resources and learns only from what
Azure itself says about them. It does not yet learn from your approvals and
rejections. [How Augur learns](https://tinodo.github.io/augur/learning.html)
has the full description; in short:

- **What kind of resource this is.** A model, asked once per resource type, picks
  which of a short, redacted list of size and tier settings change what normal
  looks like. Resources of one type that differ in them are different classes
  (at most 32 per type) and each class gets its own answer.
- **What is normal for this resource.** A level with a fixed meaning, such as a
  percentage, may come from the model. For anything else the model only chooses
  the form of the rule, and Augur measures the level itself from up to 14 days
  of that resource's own metrics. It needs 48 windows with data first.
- **Whether the rule would have worked.** Augur chooses the level on the older
  part of that history and replays the rule on the newer part, which it did not
  use, and shows how often the rule would have fired.

The console's **Learning** tab (operators only) shows what Augur has learned for
each resource type and how many model calls it has used today.

Not built yet: reading the published limits of a size from Microsoft
documentation (for example the network bandwidth of a virtual machine size),
learning from your approvals and rejections, and noticing that a resource
changed size or tier and proposing a new level for it.

## Observe the running system

Two views ship with the runtime. They show what Augur is doing and, in the
console, hold your approvals; they never show anything that belongs to the
event feed: the feed has its own console and workbook.

- **Operator console.** One web page, hosted as its own Function app with its
  own managed identity; only the people you list can sign in, through Microsoft
  Entra ID. Tabs: **Overview** (one sentence on whether Augur is working),
  **Approvals**, **Rules**, **Learning**, **Teams**, **Pipeline** (queue depth,
  failed messages and the newest review drafts) and **Help**. It refreshes every
  30 seconds. Optionally, a development-only **Simulate a delivery** button
  places one clearly labelled synthetic delivery in Augur's inbound queue; it
  enters at Augur's own queue, not at the feed, and changes nothing in Azure.
- **Azure Monitor workbook.** *Augur operations*, with a status line and tabs
  for the overview (what Augur decided for each resource), proposals, learning
  activity, what people did in the console, and health. It reads only Augur's
  own Application Insights.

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

Turn the approval path on once, too (you need Owner on the runtime resource
group and on the subscription, because it creates the rules resource group):

```text
python iac/runtime/enable_autopilot.py --resource-group <group>
```

It applies the runtime template (the executor's own identity and its own code
storage, the model account, the queues and settings), creates the rules
resource group with a role that can only read, write and delete metric alert
rules there, turns on approvals in the console, and grants the executor and
Brain their narrow access. It is safe to run again. Add `--approver <user>` to
let someone else approve; the people allowed to sign in but not named as
approvers see what their team may see and approve nothing. Then run the
`runtime` workflow once so the pipeline publishes the new code.

The [Operate page](https://tinodo.github.io/augur/operate.html) lists the Azure
views to open, a Kusto query for the last 24 hours, and a table of what to do
when something looks wrong. Hands creates or removes an alert rule only for an
operation you approved; without exact scope, approval, operation and content
bindings, a controlled denial is the result, and the console shows why.
Stopping the Hands Function app, or setting its `Hands__ExecutionEnabled` app
setting to `false`, stops all changes at once. The runtime Storage accounts
disable public network access: browse queue and Blob data only from a host that
can reach their private endpoints.

## Build and verify

```text
dotnet restore Augur.slnx --locked-mode
dotnet build Augur.slnx -c Release --no-restore
dotnet test Augur.slnx -c Release --no-build
python -B tools/contract/check_contract.py verify-feed-pin
python -B tools/hygiene/check.py --verify-only
```

**Licence:** [MIT](LICENSE).

Microsoft Azure, Azure Monitor, and the named Microsoft services are trademarks of the Microsoft group of companies. They are named only to describe the technologies Augur uses; no endorsement is implied.
