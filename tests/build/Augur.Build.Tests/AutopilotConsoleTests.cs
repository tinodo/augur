using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using Augur.OperatorConsole;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;
using ConsoleJson = Augur.OperatorConsole.CanonicalJson;

namespace Augur.Build.Tests;

public sealed class AutopilotConsoleTests
{
    private static readonly DateTimeOffset Now =
        DateTimeOffset.Parse("2026-12-20T10:00:00Z");

    private static readonly Approver Owner =
        new(ProposalFixture.OwnerId, "owner");

    [Fact]
    public void OptionsKeepOnlyWellFormedGroupsAndAWithinLimitAllowance()
    {
        AutopilotOptions good = AutopilotOptions.FromSettings(
            ProposalFixture.RulesGroup,
            $"{RuntimeFixtures.ResourceGroupId}, nope ,",
            "250000");
        AutopilotOptions bad = AutopilotOptions.FromSettings(
            "rg-augur-rules",
            "x",
            "-1");

        Assert.True(good.Configured);
        Assert.Single(good.EnrolledResourceGroupIds);
        Assert.Equal(250_000, good.RuleAllowanceMicrosUsd);
        Assert.False(bad.Configured);
        Assert.Equal(
            AutopilotOptions.DefaultAllowanceMicrosUsd,
            bad.RuleAllowanceMicrosUsd);
    }

    [Fact]
    public void ValidatorExplainsAWellFormedProposalInPlainWords()
    {
        ProposalCheck check = Validate(ProposalFixture.Upsert());

        Assert.True(check.IsValid, check.Reason);
        ProposalView view = check.Proposal!.View;
        Assert.Equal("Add monitoring for storage-one", view.Headline);
        Assert.Equal(
            "Total Transactions is above 80 over 15 minutes, " +
            "checked every 5 minutes.",
            view.Condition);
        Assert.Equal("Warning", view.Severity);
        Assert.Equal("Microsoft.Storage/storageAccounts", view.ResourceType);
        Assert.Equal("rg-augur", view.ResourceGroup);
        Assert.Equal(100_000, view.CostMicrosUsd);
        Assert.Contains("fired 2 times in 96 checks", view.Evidence);
    }

    [Fact]
    public void ValidatorRejectsProposalsThatBreakAnyBinding()
    {
        (string Name, Action<JsonNode> Change, bool Rebind)[] cases =
        [
            ("edited after it was hashed",
                p => p["request"]!["metricAlertPlan"]!["threshold"] = 1,
                false),
            ("different rules group",
                p => p["scope"]!["alertResourceGroupId"] =
                    RuntimeFixtures.ResourceGroupId,
                true),
            ("target outside the enrolled groups",
                p => p["scope"]!["target"]!["azureResourceId"] =
                    RuntimeFixtures.ResourceId.Replace(
                        "rg-augur",
                        "rg-other"),
                true),
            ("scope for another operation kind",
                p => p["scope"]!["allowedOperations"] =
                    new JsonArray("cleanup"),
                true),
            ("extra root property",
                p => p["note"] = "hello",
                true),
            ("extra operation property",
                p => p["request"]!["operation"]!["extra"] = 1,
                true),
            ("window longer than a day",
                p =>
                {
                    p["request"]!["operation"]!["expiresAt"] =
                        "2026-12-22T10:00:00Z";
                    p["expiresAt"] = "2026-12-22T10:00:00Z";
                },
                true),
            ("approval id of the wrong shape",
                p => p["request"]!["operation"]!["approvalRef"] =
                    "approval-1",
                true),
            ("rule name that is not the target's",
                p => p["request"]!["metricAlertPlan"]!["alertRuleName"] =
                    "augur-other",
                true),
            ("plan for another resource",
                p => p["request"]!["metricAlertPlan"]!["azureResourceId"] =
                    RuntimeFixtures.ResourceId.Replace(
                        "storage-one",
                        "storage-two"),
                true),
            ("metric the card does not name",
                p => p["request"]!["metricAlertPlan"]!["metricName"] =
                    "Egress",
                true),
            ("names of a different resource",
                p =>
                {
                    string other = RuntimeFixtures.ResourceId.Replace(
                        "storage-one",
                        "storage-two");
                    p["scope"]!["target"]!["azureResourceId"] = other;
                    p["request"]!["metricAlertPlan"]!["azureResourceId"] = other;
                },
                true),
            ("price that is not the console's",
                p => p["request"]!["operation"]!["proposedCostMicrosUsd"] = 0,
                true),
            ("scope that is disabled",
                p => p["scope"]!["enabled"] = false,
                true),
            ("unsupported location",
                p => p["scope"]!["alertLocation"] = "eastus2",
                true),
        ];

        foreach ((string name, Action<JsonNode> change, bool rebind)
            in cases)
        {
            JsonNode proposal = ProposalFixture.Upsert();
            change(proposal);
            byte[] bytes = ProposalFixture.Seal(proposal, rebind);

            Assert.False(Validate(bytes).IsValid, name);
        }
    }

    [Fact]
    public void ValidatorOnlyAcceptsWhatTheExecutorAlsoAccepts()
    {
        var parser = new Hands.HandsExecutionParser();
        JsonNode valid = ProposalFixture.Upsert();
        ProposalCheck check = Validate(ProposalFixture.Seal(valid, false));
        Assert.True(check.IsValid, check.Reason);

        Assert.True(
            parser.TryParseRequest(
                check.Proposal!.RequestBytes,
                out _,
                out string reason),
            reason);
        Assert.True(parser.TryParseScope(check.Proposal.ScopeBytes, out _));

        // Edits the console and the executor must judge the same way: when the
        // console accepts a request, the executor has to accept it too.
        Action<JsonNode>[] edits =
        [
            p => p["request"]!["card"]!["purpose"] = "has space",
            p => p["request"]!["card"]!["id"] = "bad:id",
            p => p["request"]!["card"]!["dimensions"] = new JsonArray(),
            p => p["request"]!["card"]!["limitations"] = new JsonArray(),
            p => p["request"]!["metricAlertPlan"]!["metricName"] =
                "Percentage CPU",
            p => p["request"]!["metricAlertPlan"]!["windowSize"] = "PT2D",
            p => p["request"]!["metricAlertPlan"]!["severity"] = 9,
            p => p["request"]!["operation"]!["modelRef"] = "gpt",
            p => p["request"]!["operation"]!["routeKey"] = "detection",
            p => p["request"]!["metricAlertPlan"]!["threshold"] = 0.5,
            p => p["request"]!["metricAlertPlan"]!["severity"] = 0,
            p => p["request"]!["metricAlertPlan"]!["windowSize"] = "PT1H",
            p => p["request"]!["metricAlertPlan"]!["metricNamespace"] =
                "Microsoft.Web/sites",
            p => p["request"]!["metricAlertPlan"]!["operator"] = "LessThan",
        ];
        int accepted = 0;
        foreach (Action<JsonNode> edit in edits)
        {
            JsonNode changed = ProposalFixture.Upsert();
            edit(changed);
            ProposalCheck verdict = Validate(
                ProposalFixture.Seal(changed, true));
            if (!verdict.IsValid)
            {
                continue;
            }

            accepted++;
            Assert.True(
                parser.TryParseRequest(
                    verdict.Proposal!.RequestBytes,
                    out _,
                    out _),
                "The console accepted a request the executor refuses.");
        }

        Assert.Equal(5, accepted);
    }

    [Fact]
    public async Task ApprovingRecordsExactlyWhatTheExecutorReadsAndTheRuleIsCreated()
    {
        var world = new AutopilotWorld();
        string proposalId = world.AddUpsert("one");
        AutopilotService service = world.Service(Now);

        IReadOnlyList<DecisionResult> results = await service.ApproveAsync(
            [world.Item(proposalId)],
            Owner,
            default);

        DecisionResult result = Assert.Single(results);
        Assert.Equal("approved", result.Status);
        string operationId = result.OperationId!;
        Assert.Equal(new[] { operationId }, world.Dispatched);
        Assert.Single(world.Requests);
        Assert.Single(world.Scopes);
        Assert.Single(world.Approvals);
        Assert.Single(world.Audits);
        using JsonDocument audit = JsonDocument.Parse(
            world.Audits.Values.Single());
        Assert.Equal(
            Owner.ObjectId,
            audit.RootElement.GetProperty("approvedBy").GetString());

        var alerts = new RecordingAlerts();
        Hands.ApprovedOperationRunner runner = world.Runner(Now, alerts);
        Hands.RunDisposition disposition = await runner.RunAsync(
            operationId,
            default);

        Assert.Equal(Hands.RunDisposition.Recorded, disposition);
        Assert.Equal(1, alerts.Upserts);
        Assert.Equal("applied", world.Outcomes[operationId].Status);
        TargetEntry target = Assert.Single(world.Targets.Values);
        Assert.Equal("active", target.State);

        AutopilotSnapshot snapshot = await world.Service(Now)
            .GetSnapshotAsync(default);
        Assert.Empty(snapshot.Proposals);
        RuleItem rule = Assert.Single(snapshot.Rules);
        Assert.Equal("storage-one", rule.Resource);
        Assert.Contains("Total Transactions is above 80", rule.Condition);
        Assert.Equal(100_000, snapshot.Budget.CommittedMicrosUsd);
        DecisionItem decision = Assert.Single(snapshot.Decisions);
        Assert.Equal("applied", decision.State);
        Assert.False(decision.CanRetry);
    }

    [Fact]
    public async Task CleanupIsApprovedAndExecutedOnlyAfterTheTargetIsGone()
    {
        var world = new AutopilotWorld();
        world.AddUpsert("one");
        AutopilotService service = world.Service(Now);
        string upsert = (await service.ApproveAsync(
            [world.Item(world.Proposals.Keys.Single())],
            Owner,
            default)).Single().OperationId!;
        await world.Runner(Now, new RecordingAlerts())
            .RunAsync(upsert, default);

        string cleanup = world.AddCleanup("two");
        DecisionResult approved = (await world.Service(Now).ApproveAsync(
            [world.Item(cleanup)],
            Owner,
            default)).Single();
        Assert.Equal("approved", approved.Status);

        var stillThere = new RecordingAlerts();
        await world.Runner(Now, stillThere, Hands.ProbeResult.Present)
            .RunAsync(approved.OperationId!, default);
        Assert.Equal(0, stillThere.Deletes);
        Assert.Equal("denied", world.Outcomes[approved.OperationId!].Status);

        world.Outcomes.Remove(approved.OperationId!);
        var gone = new RecordingAlerts();
        await world.Runner(Now, gone, Hands.ProbeResult.Absent)
            .RunAsync(approved.OperationId!, default);
        Assert.Equal(1, gone.Deletes);
        Assert.Equal("removed", world.Targets.Values.Single().State);
    }

    [Fact]
    public async Task OnlyAnApproverCanApproveRetryOrAskForACheck()
    {
        var world = new AutopilotWorld(approvers: [ProposalFixture.OtherApproverId]);
        string proposalId = world.AddUpsert("one");
        AutopilotService service = world.Service(Now);

        DecisionResult approve = (await service.ApproveAsync(
            [world.Item(proposalId)],
            Owner,
            default)).Single();
        DecisionResult retry = await service.RetryAsync(
            "operation-" + new string('a', 32),
            Owner,
            default);
        AssessmentRequestResult check =
            await service.RequestAssessmentAsync(Owner, default);

        Assert.Equal("forbidden", approve.Status);
        Assert.Equal("forbidden", retry.Status);
        Assert.True(check.Forbidden);
        Assert.False(service.CanApprove(Owner.ObjectId));
        Assert.True(service.CanApprove(ProposalFixture.OtherApproverId));
        Assert.Empty(world.Approvals);
        Assert.Empty(world.Dispatched);
        Assert.Equal(0, world.Assessments);
    }

    [Fact]
    public async Task ApprovalMustNameTheProposalThatWasShown()
    {
        var world = new AutopilotWorld();
        string proposalId = world.AddUpsert("one");

        IReadOnlyList<DecisionResult> results = await world.Service(Now)
            .ApproveAsync(
                [new ApprovalItem(proposalId, null), new ApprovalItem(proposalId, string.Empty)],
                Owner,
                default);

        Assert.All(results, result => Assert.Equal("invalid", result.Status));
        Assert.Empty(world.Approvals);
    }

    [Fact]
    public async Task ApprovalIsIdempotentAndResendsTheOperation()
    {
        var world = new AutopilotWorld();
        string proposalId = world.AddUpsert("one");
        AutopilotService service = world.Service(Now);

        DecisionResult first = (await service.ApproveAsync(
            [world.Item(proposalId)],
            Owner,
            default)).Single();
        DecisionResult second = (await service.ApproveAsync(
            [world.Item(proposalId)],
            Owner,
            default)).Single();

        Assert.Equal("approved", first.Status);
        Assert.Equal("already_approved", second.Status);
        Assert.Equal(1, world.RequestWrites);
        Assert.Equal(2, world.Dispatched.Count);
        Assert.Equal(first.OperationId, second.OperationId);
    }

    [Fact]
    public async Task ApprovalRefusesChangedExpiredInvalidAndMissingProposals()
    {
        var world = new AutopilotWorld();
        string proposalId = world.AddUpsert("one");
        string expiredId = world.AddUpsert(
            "old",
            created: Now.AddDays(-2));
        string invalidId = world.AddRaw(
            ProposalFixture.Seal(
                Mutated(
                    ProposalFixture.Upsert("bad"),
                    p => p["request"]!["metricAlertPlan"]!["threshold"] = 1),
                false));
        AutopilotService service = world.Service(Now);

        DecisionResult changed = (await service.ApproveAsync(
            [new ApprovalItem(proposalId, new string('0', 64))],
            Owner,
            default)).Single();
        DecisionResult expired = (await service.ApproveAsync(
            [world.Item(expiredId)],
            Owner,
            default)).Single();
        DecisionResult invalid = (await service.ApproveAsync(
            [world.Item(invalidId)],
            Owner,
            default)).Single();
        DecisionResult missing = (await service.ApproveAsync(
            [new ApprovalItem("proposal-" + new string('f', 32), null)],
            Owner,
            default)).Single();
        DecisionResult malformed = (await service.ApproveAsync(
            [new ApprovalItem("../records/x", null)],
            Owner,
            default)).Single();

        Assert.Equal("changed", changed.Status);
        Assert.Equal("expired", expired.Status);
        Assert.Equal("invalid", invalid.Status);
        Assert.Equal("not_found", missing.Status);
        Assert.Equal("invalid", malformed.Status);
        Assert.Empty(world.Requests);
        Assert.Empty(world.Approvals);
        Assert.Empty(world.Dispatched);
    }

    [Fact]
    public async Task ApprovalStopsAtTheMonthlyAllowance()
    {
        var world = new AutopilotWorld(allowance: 150_000);
        string first = world.AddUpsert("one");
        string second = world.AddUpsert(
            "two",
            ProposalFixture.OtherResourceId("storage-two"));
        AutopilotService service = world.Service(Now);

        IReadOnlyList<DecisionResult> results = await service.ApproveAsync(
            [world.Item(first), world.Item(second)],
            Owner,
            default);

        Assert.Equal("approved", results[0].Status);
        Assert.Equal("over_budget", results[1].Status);
        Assert.Single(world.Approvals);
        Assert.Single(world.Dispatched);
    }

    [Fact]
    public async Task BulkApprovalIsCappedAndRefusesDuplicates()
    {
        var world = new AutopilotWorld();
        string id = world.AddUpsert("one");
        AutopilotService service = world.Service(Now);

        ApprovalItem[] tooMany = Enumerable.Range(0, 26)
            .Select(i => new ApprovalItem(id + i, null))
            .ToArray();
        DecisionResult capped = (await service.ApproveAsync(
            tooMany,
            Owner,
            default)).Single();
        IReadOnlyList<DecisionResult> twice = await service.ApproveAsync(
            [world.Item(id), world.Item(id)],
            Owner,
            default);

        Assert.Equal("invalid", capped.Status);
        Assert.Equal("approved", twice[0].Status);
        Assert.Equal("invalid", twice[1].Status);
        Assert.Single(world.Dispatched);
    }

    [Fact]
    public async Task ADifferentApprovalUnderTheSameIdIsNeverOverwritten()
    {
        var world = new AutopilotWorld();
        string proposalId = world.AddUpsert("one");
        ProposalCheck check = Validate(world.Proposals[proposalId]);
        world.Approvals[check.Proposal!.View.ApprovalId] =
            System.Text.Encoding.UTF8.GetBytes(
                "{\"operationHash\":\"" + new string('1', 64) + "\"}");

        DecisionResult result = (await world.Service(Now).ApproveAsync(
            [world.Item(proposalId)],
            Owner,
            default)).Single();

        Assert.Equal("conflict", result.Status);
        Assert.Empty(world.Dispatched);
    }

    [Fact]
    public async Task RetryRepeatsOnlyFailedOrUnfinishedApprovedOperations()
    {
        var world = new AutopilotWorld();
        string proposalId = world.AddUpsert("one");
        AutopilotService service = world.Service(Now);
        string operationId = (await service.ApproveAsync(
            [world.Item(proposalId)],
            Owner,
            default)).Single().OperationId!;
        world.Dispatched.Clear();

        world.Outcomes[operationId] = Outcome(operationId, "failed");
        DecisionResult retried = await service.RetryAsync(operationId, Owner, default);
        Assert.Equal("retried", retried.Status);
        Assert.False(world.Outcomes.ContainsKey(operationId));
        Assert.Equal(new[] { operationId }, world.Dispatched);

        world.Outcomes[operationId] = Outcome(operationId, "applied");
        DecisionResult finished = await service.RetryAsync(operationId, Owner, default);
        Assert.Equal("conflict", finished.Status);

        DecisionResult unknown = await service.RetryAsync(
            "operation-" + new string('e', 32),
            Owner,
            default);
        DecisionResult malformed = await service.RetryAsync("nope", Owner, default);
        Assert.Equal("not_found", unknown.Status);
        Assert.Equal("invalid", malformed.Status);

        world.Outcomes.Remove(operationId);
        DecisionResult late = await world.Service(Now.AddDays(2))
            .RetryAsync(operationId, Owner, default);
        Assert.Equal("expired", late.Status);
    }

    [Fact]
    public async Task StaleApprovalsOfferARetryButFreshOnesDoNot()
    {
        var world = new AutopilotWorld();
        string proposalId = world.AddUpsert("one");
        await world.Service(Now).ApproveAsync(
            [world.Item(proposalId)],
            Owner,
            default);

        DecisionItem fresh = Assert.Single(
            (await world.Service(Now.AddSeconds(30))
                .GetSnapshotAsync(default)).Decisions);
        DecisionItem stale = Assert.Single(
            (await world.Service(Now.AddMinutes(5))
                .GetSnapshotAsync(default)).Decisions);

        Assert.Equal("waiting", fresh.State);
        Assert.False(fresh.CanRetry);
        Assert.True(stale.CanRetry);
    }

    [Fact]
    public async Task SnapshotShowsOnlyOpenProposalsAndCountsTheRest()
    {
        var world = new AutopilotWorld();
        world.AddUpsert("one");
        world.AddUpsert("old", created: Now.AddDays(-2));
        world.AddRaw("{}"u8.ToArray());

        AutopilotSnapshot snapshot = await world.Service(Now)
            .GetSnapshotAsync(default);

        Assert.True(snapshot.Ok);
        ProposalItem pending = Assert.Single(snapshot.Proposals);
        Assert.Equal("storage-one", pending.Resource);
        Assert.Equal(1, snapshot.Expired);
        Assert.Equal(1, snapshot.Unreadable);
        Assert.NotNull(snapshot.Links.RulesGroup);
    }

    [Fact]
    public async Task AssessmentRequestsAreThrottledAndQueued()
    {
        var world = new AutopilotWorld();
        var clock = new MutableClock(Now);
        AutopilotService service = world.Service(clock);

        AssessmentRequestResult first = await service.RequestAssessmentAsync(Owner, default);
        AssessmentRequestResult second = await service.RequestAssessmentAsync(Owner, default);
        clock.Now = Now.AddMinutes(2);
        AssessmentRequestResult third = await service.RequestAssessmentAsync(Owner, default);

        Assert.True(first.Accepted);
        Assert.False(second.Accepted);
        Assert.InRange(second.RetryAfterSeconds, 1, 60);
        Assert.True(third.Accepted);
        Assert.Equal(2, world.Assessments);
    }

    [Fact]
    public async Task AConsoleWithoutAutopilotSettingsAnswersNotEnabled()
    {
        var world = new AutopilotWorld(configured: false);
        AutopilotService service = world.Service(Now);

        AutopilotSnapshot snapshot = await service.GetSnapshotAsync(default);
        DecisionResult approve = (await service.ApproveAsync(
            [new ApprovalItem("proposal-" + new string('a', 32), null)],
            Owner,
            default)).Single();

        Assert.False(service.Enabled);
        Assert.False(snapshot.Enabled);
        Assert.Equal("unavailable", approve.Status);
        Assert.Empty(world.Dispatched);
    }

    [Fact]
    public void TargetStatesWrittenByTheExecutorAreReadBack()
    {
        var state = new Hands.TargetState(
            1,
            "target_state",
            new string('a', 32),
            RuntimeFixtures.ResourceId,
            "augur-" + new string('a', 32),
            "/rules/alert",
            new string('b', 64),
            "operation-" + new string('c', 32),
            100_000,
            "active",
            "2026-12-20T10:01:00Z");
        byte[] json = JsonSerializer.SerializeToUtf8Bytes(
            state,
            new JsonSerializerOptions(JsonSerializerDefaults.Web));

        TargetEntry? entry = BlobOutcomeReader.Parse(json);

        Assert.NotNull(entry);
        Assert.Equal("active", entry!.State);
        Assert.Equal(100_000, entry.CostMicrosUsd);
        Assert.Null(BlobOutcomeReader.Parse("{\"kind\":\"other\"}"u8.ToArray()));
        Assert.Null(BlobOutcomeReader.Parse("not json"u8.ToArray()));
    }

    private static OutcomeEntry Outcome(string operationId, string status)
    {
        return new OutcomeEntry(operationId, status, "upsert", "azure_403", Now);
    }

    private static JsonNode Mutated(JsonNode node, Action<JsonNode> change)
    {
        change(node);
        return node;
    }

    private static ProposalCheck Validate(JsonNode proposal)
    {
        return Validate(ProposalFixture.Seal(proposal, false));
    }

    private static ProposalCheck Validate(byte[] bytes)
    {
        return new ProposalValidator(ProposalFixture.Options())
            .Check(bytes, Now);
    }
}

internal sealed class MutableClock(DateTimeOffset start) : TimeProvider
{
    public DateTimeOffset Now { get; set; } = start;

    public override DateTimeOffset GetUtcNow()
    {
        return Now;
    }
}

internal static class ProposalFixture
{
    public static readonly string RulesGroup =
        $"/subscriptions/{RuntimeFixtures.SubscriptionId}" +
        "/resourceGroups/rg-augur-rules";

    public const string OwnerId =
        "aaaaaaaa" + "-aaaa-4aaa-8aaa-" + "aaaaaaaaaaaa";

    public const string OtherApproverId =
        "bbbbbbbb" + "-bbbb-4bbb-8bbb-" + "bbbbbbbbbbbb";

    public static AutopilotOptions Options(
        long allowance = 5_000_000,
        string[]? approvers = null,
        string[]? admitted = null)
    {
        return new AutopilotOptions(
            RulesGroup,
            [RuntimeFixtures.ResourceGroupId],
            allowance,
            approvers ?? [OwnerId],
            admitted is null
                ? null
                : new DestinationRules(
                    [],
                    [],
                    new HashSet<string>(
                        admitted,
                        StringComparer.OrdinalIgnoreCase)));
    }

    public static string OtherResourceId(string name)
    {
        return RuntimeFixtures.ResourceId.Replace("storage-one", name);
    }

    public static string Hex(string seed)
    {
        return RuntimeJson.Hash(seed)[..32];
    }

    public static string TimeText(DateTimeOffset value)
    {
        return value.UtcDateTime.ToString(
            "yyyy-MM-dd'T'HH:mm:ss'Z'",
            CultureInfo.InvariantCulture);
    }

    public static JsonNode Upsert(
        string seed = "one",
        string? azureResourceId = null,
        DateTimeOffset? created = null,
        decimal threshold = 80,
        long cost = 100_000)
    {
        Identity id = Identify(seed, azureResourceId, created);
        var plan = new Dictionary<string, object?>
        {
            ["schemaVersion"] = 1,
            ["kind"] = "metric_alert_plan",
            ["id"] = "plan-" + Hex("plan|" + seed),
            ["operationId"] = id.OperationId,
            ["scopeId"] = id.ScopeId,
            ["targetResourceId"] = id.Target,
            ["azureResourceId"] = id.Azure,
            ["alertRuleName"] = "augur-" + id.Key,
            ["metricNamespace"] = "Microsoft.Storage.storageAccounts",
            ["metricName"] = "Transactions",
            ["timeAggregation"] = "Total",
            ["operator"] = "GreaterThan",
            ["threshold"] = threshold,
            ["evaluationFrequency"] = "PT5M",
            ["windowSize"] = "PT15M",
            ["severity"] = 2,
            ["enabled"] = true,
        };
        string planHash = RuntimeJson.Hash(RuntimeJson.Element(plan));
        plan["contentHash"] = planHash;

        var card = new Dictionary<string, object?>
        {
            ["schemaVersion"] = 1,
            ["kind"] = "card",
            ["id"] = "card-" + Hex("card|" + seed),
            ["version"] = 1,
            ["purpose"] = "monitoring_proposal",
            ["scenario"] = "owner_approved_metric",
            ["signalTypes"] = new[] { "Transactions" },
            ["dimensions"] = new[]
            {
                new { name = "resource", values = new[] { id.Target } },
            },
            ["evidenceHashes"] = new[] { planHash },
            ["limitations"] = new[] { "provider_metadata_only" },
            ["epoch"] = "epoch:1",
        };
        card["contentHash"] = RuntimeJson.Hash(RuntimeJson.Element(card));

        var operation = new Dictionary<string, object?>
        {
            ["schemaVersion"] = 1,
            ["kind"] = "rule_operation",
            ["operation"] = "upsert",
            ["id"] = id.OperationId,
            ["generation"] = 1,
            ["scopeId"] = id.ScopeId,
            ["target"] = new { resourceId = id.Target, incarnation = id.Incarnation },
            ["modelRef"] = "model:gpt-6-luna",
            ["cardRef"] = $"{card["id"]}:1",
            ["routeKey"] = "route:detection-only",
            ["expectedRuleHashes"] = new[] { planHash },
            ["proposedCostMicrosUsd"] = cost,
            ["approvalRef"] = id.ApprovalId,
            ["observedAt"] = TimeText(id.Created),
            ["expiresAt"] = TimeText(id.Created.AddHours(24)),
            ["idempotencyKey"] = "idempotency:" + Hex("idem|" + seed),
        };

        return Envelope(
            id,
            "upsert",
            new Dictionary<string, object?>
            {
                ["operation"] = operation,
                ["card"] = card,
                ["metricAlertPlan"] = plan,
            },
            ["upsert"]);
    }

    public static JsonNode Cleanup(
        string seed = "two",
        string? azureResourceId = null,
        DateTimeOffset? created = null)
    {
        Identity id = Identify(seed, azureResourceId, created);
        var operation = new Dictionary<string, object?>
        {
            ["schemaVersion"] = 1,
            ["kind"] = "rule_operation",
            ["operation"] = "cleanup",
            ["id"] = id.OperationId,
            ["generation"] = 1,
            ["scopeId"] = id.ScopeId,
            ["target"] = new { resourceId = id.Target, incarnation = id.Incarnation },
            ["ownershipEvidenceHash"] = Hex("own|" + seed) + Hex("own2|" + seed),
            ["absenceEvidenceHash"] = Hex("abs|" + seed) + Hex("abs2|" + seed),
            ["reason"] = "verified_target_absence",
            ["approvalRef"] = id.ApprovalId,
            ["observedAt"] = TimeText(id.Created),
            ["expiresAt"] = TimeText(id.Created.AddHours(24)),
            ["idempotencyKey"] = "idempotency:" + Hex("idem|" + seed),
        };
        return Envelope(
            id,
            "cleanup",
            new Dictionary<string, object?> { ["operation"] = operation },
            ["cleanup"]);
    }

    public static byte[] Seal(JsonNode proposal, bool rebind)
    {
        if (rebind)
        {
            Rebind(proposal);
        }

        return System.Text.Encoding.UTF8.GetBytes(proposal.ToJsonString());
    }

    public static void Reseal(JsonNode proposal)
    {
        proposal["contentHash"] = RootHash(proposal);
    }

    // Recomputes every hash that binds the parts of a proposal together, so
    // an edit to one field is judged on its own merits and not on a stale hash.
    public static void Rebind(JsonNode proposal)
    {
        JsonNode request = proposal["request"]!;
        JsonNode plan = request["metricAlertPlan"]!;
        plan["contentHash"] = InnerHash(plan);
        string planHash = plan["contentHash"]!.GetValue<string>();
        JsonNode card = request["card"]!;
        card["evidenceHashes"] = new JsonArray(planHash);
        card["contentHash"] = InnerHash(card);
        request["operation"]!["expectedRuleHashes"] = new JsonArray(planHash);
        Reseal(proposal);
    }

    private static string InnerHash(JsonNode node)
    {
        using JsonDocument document = JsonDocument.Parse(node.ToJsonString());
        return ConsoleJson.HashWithout(document.RootElement, "contentHash");
    }

    private static string RootHash(JsonNode proposal)
    {
        using JsonDocument document =
            JsonDocument.Parse(proposal.ToJsonString());
        return ConsoleJson.HashWithout(document.RootElement, "contentHash");
    }

    private static JsonNode Envelope(
        Identity id,
        string kind,
        Dictionary<string, object?> request,
        string[] allowed)
    {
        var scope = new Dictionary<string, object?>
        {
            ["schemaVersion"] = 1,
            ["kind"] = "scope",
            ["id"] = id.ScopeId,
            ["generation"] = 1,
            ["scopeClass"] = "resource",
            ["enabled"] = true,
            ["target"] = new
            {
                resourceId = id.Target,
                incarnation = id.Incarnation,
                azureResourceId = id.Azure,
            },
            ["alertResourceGroupId"] = RulesGroup,
            ["alertLocation"] = "global",
            ["allowedOperations"] = allowed,
            ["expiresAt"] = TimeText(id.Created.AddHours(24)),
        };
        var root = new Dictionary<string, object?>
        {
            ["schemaVersion"] = 1,
            ["kind"] = "proposal",
            ["id"] = "proposal-" + Hex("proposal|" + id.OperationId),
            ["operationKind"] = kind,
            ["createdAt"] = TimeText(id.Created),
            ["expiresAt"] = TimeText(id.Created.AddHours(24)),
            ["context"] = new Dictionary<string, object?>
            {
                ["rationale"] = "Watches how busy the storage account is.",
                ["model"] = "gpt-6-luna",
                ["knowledgeId"] = "knowledge-" + Hex("k"),
                ["catalogHash"] = Hex("c") + Hex("c2"),
                ["backtest"] = new { windows = 96, withData = 96, fired = 2 },
                ["sourceEventId"] = "event-0001",
            },
            ["request"] = request,
            ["scope"] = scope,
        };
        JsonNode node = JsonNode.Parse(RuntimeJson.Serialize(root))!;
        node["contentHash"] = "0";
        Reseal(node);
        return node;
    }

    private static Identity Identify(
        string seed,
        string? azureResourceId,
        DateTimeOffset? created)
    {
        string azure = azureResourceId ?? RuntimeFixtures.ResourceId;
        string subject = RuntimeJson.Hash(azure.ToLowerInvariant());
        string target = "resource:" + subject;
        string incarnation = "incarnation:" + subject;
        return new Identity(
            azure,
            target,
            incarnation,
            "scope:" + subject[..32],
            ProposalValidator.TargetKeyOf(target, incarnation),
            "operation-" + Hex("op|" + seed),
            "approval-" + Hex("ap|" + seed),
            created ?? DateTimeOffset.Parse("2026-12-20T10:00:00Z"));
    }

    private sealed record Identity(
        string Azure,
        string Target,
        string Incarnation,
        string ScopeId,
        string Key,
        string OperationId,
        string ApprovalId,
        DateTimeOffset Created);
}

// One in-memory stand-in for everything the console and the executor share,
// so a test can approve in the console and then run the real executor.
internal sealed class AutopilotWorld
    : IProposalReader,
        IDecisionStore,
        IOutcomeReader,
        IOperationDispatcher
{
    private readonly bool configured;
    private readonly long allowance;
    private readonly MemoryThrottle assessThrottle = new();

    private readonly string[]? approvers;

    public AutopilotWorld(
        long allowance = 5_000_000,
        bool configured = true,
        string[]? approvers = null)
    {
        this.allowance = allowance;
        this.configured = configured;
        this.approvers = approvers;
    }

    public Dictionary<string, byte[]> Proposals { get; } = [];

    public Dictionary<string, byte[]> Requests { get; } = [];

    public Dictionary<string, byte[]> Scopes { get; } = [];

    public Dictionary<string, byte[]> Approvals { get; } = [];

    public Dictionary<string, byte[]> Audits { get; } = [];

    public Dictionary<string, OutcomeEntry> Outcomes { get; } = [];

    public Dictionary<string, TargetEntry> Targets { get; } = [];

    public List<string> Dispatched { get; } = [];

    public bool FailAudit { get; set; }

    public HashSet<string> FailApprovalFor { get; } = [];

    public int Assessments { get; private set; }

    public int RequestWrites { get; private set; }

    // The approval of a proposal, naming the exact content that was shown.
    public ApprovalItem Item(string proposalId)
    {
        using JsonDocument document = JsonDocument.Parse(Proposals[proposalId]);
        return new ApprovalItem(
            proposalId,
            document.RootElement.GetProperty("contentHash").GetString());
    }

    public string AddUpsert(
        string seed,
        string? azureResourceId = null,
        DateTimeOffset? created = null)
    {
        return AddRaw(
            ProposalFixture.Seal(
                ProposalFixture.Upsert(seed, azureResourceId, created),
                false));
    }

    public string AddCleanup(string seed)
    {
        return AddRaw(
            ProposalFixture.Seal(ProposalFixture.Cleanup(seed), false));
    }

    public string AddRaw(byte[] bytes)
    {
        string id;
        using (JsonDocument document = JsonDocument.Parse(bytes))
        {
            id = document.RootElement.TryGetProperty("id", out JsonElement value)
                && value.ValueKind == JsonValueKind.String
                    ? value.GetString()!
                    : "proposal-" + ProposalFixture.Hex(Proposals.Count.ToString(CultureInfo.InvariantCulture));
        }

        Proposals[id] = bytes;
        return id;
    }

    public AutopilotService Service(DateTimeOffset now)
    {
        return Service(new MutableClock(now));
    }

    public LearningService LearningService(
        ILearningReader reader,
        DateTimeOffset now)
    {
        return new LearningService(
            reader,
            Service(now),
            new MutableClock(now),
            NullLogger<LearningService>.Instance);
    }

    public AutopilotService Service(
        TimeProvider clock,
        IRouteStore? routes = null,
        IApprovalSignIn? signIn = null,
        EntitlementChecker? entitlement = null,
        DestinationRules? destinations = null)
    {
        AutopilotOptions options =
            new(string.Empty, [], allowance);
        if (configured)
        {
            options = ProposalFixture.Options(allowance, approvers);
            options = options with { Destinations = destinations };
        }
        return new AutopilotService(
            this,
            this,
            this,
            this,
            new TestAssessmentThrottle(assessThrottle),
            new ProposalValidator(options),
            options,
            new PortalLinks(null, null, null),
            clock,
            NullLogger<AutopilotService>.Instance,
            routes,
            signIn,
            entitlement);
    }

    public Hands.ApprovedOperationRunner Runner(
        DateTimeOffset now,
        RecordingAlerts alerts,
        Hands.ProbeResult probe = Hands.ProbeResult.Absent)
    {
        var clock = new MutableClock(now);
        var service = new Hands.HandsOperationService(
            new Hands.HandsExecutionParser(),
            new HandsApprovals(this),
            new HandsScopes(this),
            alerts,
            new StubProbe(probe),
            RuntimeJson.Options(
                new Hands.HandsOptions
                {
                    ExecutionEnabled = true,
                    RulesResourceGroupId = ProposalFixture.RulesGroup,
                    EnrolledResourceGroupIds =
                        RuntimeFixtures.ResourceGroupId,
                }),
            clock);
        return new Hands.ApprovedOperationRunner(
            new Hands.HandsExecutionParser(),
            service,
            new HandsRequests(this),
            new HandsLedger(this),
            clock,
            NullLogger<Hands.ApprovedOperationRunner>.Instance);
    }

    public Task<IReadOnlyList<ProposalBlob>> ListAsync(
        int limit,
        CancellationToken cancellationToken)
    {
        IReadOnlyList<ProposalBlob> items = Proposals
            .Select(pair => new ProposalBlob(
                pair.Key,
                pair.Value,
                DateTimeOffset.MinValue))
            .ToArray();
        return Task.FromResult(items);
    }

    public Task<byte[]?> GetRawAsync(
        string proposalId,
        CancellationToken cancellationToken)
    {
        return Task.FromResult(
            Proposals.TryGetValue(proposalId, out byte[]? bytes)
                ? bytes
                : null);
    }

    public Task PutRequestAsync(
        string operationId,
        ReadOnlyMemory<byte> request,
        CancellationToken cancellationToken)
    {
        if (Requests.TryGetValue(operationId, out byte[]? existing))
        {
            if (!existing.AsSpan().SequenceEqual(request.Span))
            {
                throw new DecisionConflictException("different request");
            }

            return Task.CompletedTask;
        }

        RequestWrites++;
        Requests[operationId] = request.ToArray();
        return Task.CompletedTask;
    }

    public Task PutScopeAsync(
        string scopeId,
        ReadOnlyMemory<byte> scope,
        CancellationToken cancellationToken)
    {
        Scopes[scopeId] = scope.ToArray();
        return Task.CompletedTask;
    }

    public Task PutApprovalAsync(
        string approvalId,
        ReadOnlyMemory<byte> approval,
        string operationHash,
        CancellationToken cancellationToken)
    {
        if (FailApprovalFor.Contains(approvalId))
        {
            throw new Azure.RequestFailedException("the store is down");
        }

        if (Approvals.TryGetValue(approvalId, out byte[]? existing))
        {
            using JsonDocument document = JsonDocument.Parse(existing);
            if (document.RootElement.GetProperty("operationHash").GetString()
                != operationHash)
            {
                throw new DecisionConflictException("different approval");
            }

            return Task.CompletedTask;
        }

        Approvals[approvalId] = approval.ToArray();
        return Task.CompletedTask;
    }

    public Task PutAuditAsync(
        string approvalId,
        ReadOnlyMemory<byte> audit,
        CancellationToken cancellationToken)
    {
        if (FailAudit)
        {
            throw new Azure.RequestFailedException("the store is down");
        }

        Audits[approvalId] = audit.ToArray();
        return Task.CompletedTask;
    }

    public Task<ISet<string>> ListApprovalIdsAsync(
        CancellationToken cancellationToken)
    {
        ISet<string> ids = new HashSet<string>(Approvals.Keys);
        return Task.FromResult(ids);
    }

    public Task<string?> GetApprovalOperationHashAsync(
        string approvalId,
        CancellationToken cancellationToken)
    {
        if (!Approvals.TryGetValue(approvalId, out byte[]? bytes))
        {
            return Task.FromResult<string?>(null);
        }

        using JsonDocument document = JsonDocument.Parse(bytes);
        return Task.FromResult<string?>(
            document.RootElement.GetProperty("operationHash").GetString());
    }

    public Task<byte[]?> GetRequestAsync(
        string operationId,
        CancellationToken cancellationToken)
    {
        return Task.FromResult(
            Requests.TryGetValue(operationId, out byte[]? bytes)
                ? bytes
                : null);
    }

    public Task DeleteOutcomeAsync(
        string operationId,
        CancellationToken cancellationToken)
    {
        Outcomes.Remove(operationId);
        return Task.CompletedTask;
    }

    public Task<IReadOnlyList<OutcomeEntry>> ListOutcomesAsync(
        CancellationToken cancellationToken)
    {
        return Task.FromResult<IReadOnlyList<OutcomeEntry>>(
            Outcomes.Values.ToArray());
    }

    public Task<OutcomeEntry?> GetOutcomeAsync(
        string operationId,
        CancellationToken cancellationToken)
    {
        return Task.FromResult(
            Outcomes.TryGetValue(operationId, out OutcomeEntry? entry)
                ? entry
                : null);
    }

    public Task<IReadOnlyList<TargetEntry>> ListTargetsAsync(
        CancellationToken cancellationToken)
    {
        return Task.FromResult<IReadOnlyList<TargetEntry>>(
            Targets.Values.ToArray());
    }

    public Task EnqueueOperationAsync(
        string operationId,
        CancellationToken cancellationToken)
    {
        Dispatched.Add(operationId);
        return Task.CompletedTask;
    }

    public Task EnqueueAssessmentAsync(
        CancellationToken cancellationToken)
    {
        Assessments++;
        return Task.CompletedTask;
    }

    private sealed class TestAssessmentThrottle(MemoryThrottle store)
        : IAssessmentThrottle
    {
        private readonly AssessmentThrottle inner = new(store);

        public Task<ThrottleDecision> TryAcquireAsync(
            DateTimeOffset now,
            CancellationToken cancellationToken)
        {
            return inner.TryAcquireAsync(now, cancellationToken);
        }
    }

    private sealed class MemoryThrottle : IThrottleStore
    {
        private ThrottleRecord? stored;
        private int version;

        public Task<ThrottleRecord?> ReadAsync(
            CancellationToken cancellationToken)
        {
            return Task.FromResult(stored);
        }

        public Task<bool> TryWriteAsync(
            DateTimeOffset now,
            string? expectedETag,
            CancellationToken cancellationToken)
        {
            if (stored?.ETag != expectedETag)
            {
                return Task.FromResult(false);
            }

            stored = new ThrottleRecord(now, $"v{++version}");
            return Task.FromResult(true);
        }
    }

    private sealed class StubProbe(Hands.ProbeResult result)
        : Hands.IResourceProbe
    {
        public Task<Hands.ProbeResult> CheckAsync(
            string azureResourceId,
            CancellationToken cancellationToken)
        {
            return Task.FromResult(result);
        }
    }

    private sealed class HandsApprovals(AutopilotWorld world)
        : Hands.IApprovalStore
    {
        public Task<ReadOnlyMemory<byte>?> GetAsync(
            string approvalId,
            CancellationToken cancellationToken)
        {
            return Task.FromResult(Find(world.Approvals, approvalId));
        }
    }

    private sealed class HandsScopes(AutopilotWorld world)
        : Hands.IExecutionScopeStore
    {
        public Task<ReadOnlyMemory<byte>?> GetAsync(
            string scopeId,
            CancellationToken cancellationToken)
        {
            return Task.FromResult(Find(world.Scopes, scopeId));
        }
    }

    private sealed class HandsRequests(AutopilotWorld world)
        : Hands.IExecutionRequestStore
    {
        public Task<ReadOnlyMemory<byte>?> GetAsync(
            string operationId,
            CancellationToken cancellationToken)
        {
            return Task.FromResult(Find(world.Requests, operationId));
        }
    }

    private sealed class HandsLedger(AutopilotWorld world)
        : Hands.IOutcomeLedger
    {
        public Task<bool> HasOutcomeAsync(
            string operationId,
            CancellationToken cancellationToken)
        {
            return Task.FromResult(world.Outcomes.ContainsKey(operationId));
        }

        public Task<Hands.ClaimOutcome> TryClaimAsync(
            string operationId,
            DateTimeOffset now,
            TimeSpan lease,
            CancellationToken cancellationToken)
        {
            return Task.FromResult(Hands.ClaimOutcome.Claimed);
        }

        public Task WriteTargetStateAsync(
            Hands.TargetState state,
            CancellationToken cancellationToken)
        {
            world.Targets[state.TargetKey] = new TargetEntry(
                state.TargetKey,
                state.AzureResourceId,
                state.AlertRuleName,
                state.AlertRuleId,
                state.OperationId,
                state.CostMicrosUsd,
                state.State,
                DateTimeOffset.Parse(
                    state.UpdatedAt,
                    CultureInfo.InvariantCulture));
            return Task.CompletedTask;
        }

        public Task WriteOutcomeAsync(
            Hands.OutcomeRecord outcome,
            CancellationToken cancellationToken)
        {
            world.Outcomes[outcome.OperationId] = new OutcomeEntry(
                outcome.OperationId,
                outcome.Status,
                outcome.Operation,
                outcome.Reason,
                DateTimeOffset.Parse(
                    outcome.CompletedAt,
                    CultureInfo.InvariantCulture));
            return Task.CompletedTask;
        }
    }

    private static ReadOnlyMemory<byte>? Find(
        Dictionary<string, byte[]> store,
        string key)
    {
        return store.TryGetValue(key, out byte[]? bytes)
            ? bytes
            : null;
    }
}

internal sealed class RecordingAlerts : Hands.IMetricAlertClient
{
    public int Upserts { get; private set; }

    public int Deletes { get; private set; }

    public Task<string> UpsertAsync(
        Hands.RuleOperation operation,
        Hands.ExecutionScope scope,
        Hands.MetricAlertPlan plan,
        string alertRuleName,
        CancellationToken cancellationToken)
    {
        Upserts++;
        return Task.FromResult(RuleId(scope, alertRuleName));
    }

    public Task<string> DeleteAsync(
        Hands.RuleOperation operation,
        Hands.ExecutionScope scope,
        string alertRuleName,
        CancellationToken cancellationToken)
    {
        Deletes++;
        return Task.FromResult(RuleId(scope, alertRuleName));
    }

    private static string RuleId(
        Hands.ExecutionScope scope,
        string alertRuleName)
    {
        return $"{scope.AlertResourceGroupId}/providers/" +
            $"Microsoft.Insights/metricAlerts/{alertRuleName}";
    }
}
