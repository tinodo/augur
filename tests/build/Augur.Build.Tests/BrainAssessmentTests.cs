using System.Net;
using System.Text;
using System.Text.Json;
using Augur.Brain;
using Augur.OperatorConsole;
using Azure.Core;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace Augur.Build.Tests;

public sealed class BrainAssessmentTests
{
    private static readonly DateTimeOffset Now =
        DateTimeOffset.Parse("2026-12-20T10:00:00Z");

    private const string StorageType = "Microsoft.Storage/storageAccounts";

    [Fact]
    public void CatalogDropsMetricsThatCannotBecomeAPerResourceRule()
    {
        SignalCatalog catalog = SignalCatalog.Build(
            StorageType,
            [
                Definition("Transactions", aggregations: ["Total", "None"]),
                Definition("Egress", dimensionRequired: true),
                Definition("Percentage CPU"),
                Definition("Weird/Name"),
                Definition("Latency", aggregations: ["None"]),
                Definition("Availability", unit: "Percent"),
                Definition("Transactions", aggregations: ["Total"]),
            ]);

        Assert.Equal(
            ["Availability", "Transactions"],
            catalog.Entries.Select(entry => entry.Name).ToArray());
        Assert.Equal(["Total"], catalog.Find("Transactions")!.Aggregations);
        Assert.DoesNotContain("Percentage", catalog.ToPromptJson());
        SignalCatalog again = SignalCatalog.Build(
            StorageType,
            [
                Definition("Availability", unit: "Percent"),
                Definition("Transactions", aggregations: ["Total"]),
            ]);
        Assert.Equal(catalog.Hash, again.Hash);
    }

    [Fact]
    public void ValidatorKeepsOnlyAnswersThatFitThePublishedFacts()
    {
        SignalCatalog catalog = Catalog();
        string good = Signal("Availability", "Average", "LessThan", 99, "PT5M", "PT15M");

        Assert.Single(KnowledgeValidator.Validate(Wrap(good), catalog));
        string[] bad =
        [
            Signal("Unknown", "Average", "LessThan", 99, "PT5M", "PT15M"),
            Signal("Availability", "Total", "LessThan", 99, "PT5M", "PT15M"),
            Signal("Availability", "Average", "LessThan", 150, "PT5M", "PT15M"),
            Signal("Availability", "Average", "LessThan", -1, "PT5M", "PT15M"),
            Signal("Availability", "Average", "LessThan", 99, "PT15M", "PT5M"),
            Signal("Availability", "Average", "LessThan", 99, "PT7M", "PT15M"),
            Signal("Availability", "Average", "LessThan", 99, "PT5M", "PT45M"),
            Signal("Availability", "Average", "Equals", 99, "PT5M", "PT15M"),
            Signal("Availability", "Average", "LessThan", 99, "PT5M", "PT15M", severity: 9),
            Signal("Availability", "Average", "LessThan", 99, "PT5M", "PT15M", extra: true),
        ];
        foreach (string signal in bad)
        {
            Assert.Empty(KnowledgeValidator.Validate(Wrap(signal), catalog));
        }

        Assert.Empty(KnowledgeValidator.Validate("not json", catalog));
        Assert.Empty(KnowledgeValidator.Validate("{\"signals\":5}", catalog));
        Assert.Single(
            KnowledgeValidator.Validate(Wrap(good, good, good), catalog));
    }

    [Fact]
    public void ValidatorNeverAcceptsAWindowShorterThanTheMetricsGrain()
    {
        SignalCatalog catalog = SignalCatalog.Build(
            StorageType,
            [Definition("Capacity", grain: "PT1H", aggregations: ["Average"])]);

        Assert.Empty(
            KnowledgeValidator.Validate(
                Wrap(
                    Signal(
                        "Capacity",
                        "Average",
                        "GreaterThan",
                        0,
                        "PT5M",
                        "PT15M",
                        form: "baseline",
                        statistic: "p99",
                        factor: 1.5m)),
                catalog));
        Assert.Single(
            KnowledgeValidator.Validate(
                Wrap(
                    Signal(
                        "Capacity",
                        "Average",
                        "GreaterThan",
                        0,
                        "PT1H",
                        "PT1H",
                        form: "baseline",
                        statistic: "p99",
                        factor: 1.5m)),
                catalog));
    }

    [Fact]
    public void BacktestRejectsSilentAndNoisyRulesAndCountsFirings()
    {
        KnowledgeSignal signal = new(
            "Errors", "ns", "Total", "GreaterThan", 5, "PT15M", "PT15M", 2, "r");
        DateTimeOffset end = Now;
        DateTimeOffset start = end - TimeSpan.FromHours(24);
        MetricPoint[] quiet = Series(start, end, _ => 0);
        MetricPoint[] noisy = Series(start, end, _ => 100);
        MetricPoint[] occasional = Series(
            start,
            end,
            index => index % 60 == 0 ? 100 : 0);

        BacktestResult ok = Backtester.Evaluate(
            quiet, signal, TimeSpan.FromMinutes(15), TimeSpan.FromMinutes(15), start, end);
        BacktestResult loud = Backtester.Evaluate(
            noisy, signal, TimeSpan.FromMinutes(15), TimeSpan.FromMinutes(15), start, end);
        BacktestResult some = Backtester.Evaluate(
            occasional, signal, TimeSpan.FromMinutes(15), TimeSpan.FromMinutes(15), start, end);
        BacktestResult none = Backtester.Evaluate(
            [], signal, TimeSpan.FromMinutes(15), TimeSpan.FromMinutes(15), start, end);

        Assert.True(ok.Passed);
        Assert.Equal(0, ok.Fired);
        Assert.False(loud.Passed);
        Assert.Equal("would_fire_too_often", loud.Reason);
        Assert.True(some.Passed);
        Assert.InRange(some.Fired, 1, 4);
        Assert.False(none.Passed);
        Assert.Equal("not_enough_history", none.Reason);
        Assert.Equal(96, ok.Windows);
    }

    [Fact]
    public async Task OneModelAnswerServesEveryResourceOfTheSameType()
    {
        var world = new BrainWorld();
        world.AddResource("storage-one");
        world.AddResource("storage-two");

        AssessmentResult first = await world.AssessAsync("storage-one");
        AssessmentResult second = await world.AssessAsync("storage-two");

        Assert.Equal(AssessmentOutcome.Proposed, first.Outcome);
        Assert.Equal(AssessmentOutcome.Proposed, second.Outcome);
        Assert.Equal(1, world.Model.Calls);
        Assert.Equal(2, world.Proposals.Records.Count);
        Assert.DoesNotContain(
            "storage-one",
            world.Model.LastUser,
            StringComparison.Ordinal);
        Assert.DoesNotContain(
            RuntimeFixtures.SubscriptionId,
            world.Model.LastUser,
            StringComparison.Ordinal);
    }

    [Fact]
    public async Task ProposalsFromBrainAreAcceptedByTheConsoleAndTheExecutor()
    {
        var world = new BrainWorld();
        world.AddResource("storage-one");
        AssessmentResult proposed = await world.AssessAsync("storage-one");
        Assert.Equal(AssessmentOutcome.Proposed, proposed.Outcome);

        var shared = new AutopilotWorld();
        shared.AddRaw(world.Proposals.Records.Values.Single());
        string proposalId = shared.Proposals.Keys.Single();
        AutopilotService service = shared.Service(Now);

        AutopilotSnapshot before = await service.GetSnapshotAsync(default);
        ProposalItem item = Assert.Single(before.Proposals);
        Assert.Equal("storage-one", item.Resource);
        Assert.Equal("Add monitoring for storage-one", item.Headline);
        Assert.Contains("Availability is below 99", item.Condition);
        Assert.Contains("The level has a meaning of its own", item.Evidence);
        Assert.Contains("Over the last 14 days this would have fired 0 times in", item.Evidence);
        Assert.DoesNotContain("not used to choose", item.Evidence);

        DecisionResult approved = (await service.ApproveAsync(
            [new ApprovalItem(proposalId, item.Hash)],
            new Approver(ProposalFixture.OwnerId, "owner"),
            default)).Single();
        Assert.Equal("approved", approved.Status);

        var alerts = new RecordingAlerts();
        await shared.Runner(Now, alerts).RunAsync(approved.OperationId!, default);
        Assert.Equal(1, alerts.Upserts);
        Assert.Equal("applied", shared.Outcomes[approved.OperationId!].Status);
        Assert.Equal("active", shared.Targets.Values.Single().State);
    }

    [Fact]
    public async Task ResourcesWithARuleOrAnOpenProposalAreLeftAlone()
    {
        var world = new BrainWorld();
        world.AddResource("storage-one");
        world.AddResource("storage-two");
        ProposalTarget one = ProposalTarget.Identify(world.IdOf("storage-one"));
        world.Ledger.Active[one.TargetKey] = new ActiveRule(
            one.TargetKey,
            world.IdOf("storage-one"),
            "augur-" + one.TargetKey,
            "operation-x",
            new string('a', 64));

        AssessmentResult active = await world.AssessAsync("storage-one");
        AssessmentResult first = await world.AssessAsync("storage-two");
        AssessmentResult again = await world.AssessAsync("storage-two");

        Assert.Equal(AssessmentOutcome.RuleActive, active.Outcome);
        Assert.Equal(AssessmentOutcome.Proposed, first.Outcome);
        Assert.Equal(AssessmentOutcome.ProposalOpen, again.Outcome);
        Assert.Single(world.Proposals.Records);
    }

    [Fact]
    public async Task ResourcesOutsideTheEnrolledGroupsAreIgnoredWithoutAnyCall()
    {
        var world = new BrainWorld();
        string other = world.IdOf("storage-one").Replace("rg-augur", "rg-other");

        AssessmentResult result = await world.Service().AssessAsync(
            AssessmentMessage.For("upsert", other, "event"),
            default);

        Assert.Equal(AssessmentOutcome.NotEnrolled, result.Outcome);
        Assert.Equal(0, world.Arm.Calls);
        Assert.Equal(0, world.Model.Calls);
    }

    [Fact]
    public async Task ARuleThatWouldFireConstantlyIsNotProposed()
    {
        var world = new BrainWorld { Series = _ => 0 };
        world.AddResource("storage-one");

        AssessmentResult result = await world.AssessAsync("storage-one");

        Assert.Equal(AssessmentOutcome.NoViableSignal, result.Outcome);
        Assert.Empty(world.Proposals.Records);
        AssessmentResult quiet = await world.AssessAsync("storage-one");
        Assert.Equal(AssessmentOutcome.Recent, quiet.Outcome);
        AssessmentResult forced = await world.Service().AssessAsync(
            AssessmentMessage.For(
                "upsert",
                world.IdOf("storage-one"),
                "owner_requested",
                null,
                true),
            default);
        Assert.Equal(AssessmentOutcome.NoViableSignal, forced.Outcome);
    }

    [Fact]
    public async Task ResourcesWithoutMetricsAreRememberedAndNeverReachTheModel()
    {
        var world = new BrainWorld { NoDefinitions = true };
        world.AddResource("storage-one");

        AssessmentResult first = await world.AssessAsync("storage-one");
        AssessmentResult second = await world.AssessAsync("storage-one");

        Assert.Equal(AssessmentOutcome.NoMetrics, first.Outcome);
        Assert.Equal(AssessmentOutcome.Recent, second.Outcome);
        Assert.Equal(0, world.Model.Calls);
    }

    [Fact]
    public async Task TheDailyModelAllowanceStopsNewQuestionsButNotKnownTypes()
    {
        var world = new BrainWorld(callsPerDay: 1);
        world.AddResource("storage-one");
        world.AddResource("site-one", "Microsoft.Web/sites");

        AssessmentResult storage = await world.AssessAsync("storage-one");
        AssessmentResult site = await world.AssessAsync("site-one");
        AssessmentResult storageAgain = await world.AssessAsync("storage-one");

        Assert.Equal(AssessmentOutcome.Proposed, storage.Outcome);
        Assert.Equal(AssessmentOutcome.ModelBudget, site.Outcome);
        Assert.Equal(AssessmentOutcome.ProposalOpen, storageAgain.Outcome);
        Assert.Equal(1, world.Model.Calls);
        Assert.DoesNotContain(
            ProposalTarget.Identify(world.IdOf("site-one")).TargetKey,
            world.Proposals.Assessments.Keys);
    }

    [Fact]
    public async Task AModelRefusalIsRememberedForAWhile()
    {
        var world = new BrainWorld();
        world.Model.Refuse = true;
        world.AddResource("storage-one");

        AssessmentResult first = await world.AssessAsync("storage-one");
        AssessmentResult second = await world.AssessAsync("storage-one");

        Assert.Equal(AssessmentOutcome.ModelRefused, first.Outcome);
        Assert.Equal(AssessmentOutcome.Recent, second.Outcome);
        Assert.Equal(1, world.Model.Calls);
    }

    [Fact]
    public async Task ADependencyThatIsNotAnsweringIsRetriedNotRemembered()
    {
        var world = new BrainWorld();
        world.Model.Unavailable = true;
        world.AddResource("storage-one");

        await Assert.ThrowsAsync<DependencyUnavailableException>(
            () => world.AssessAsync("storage-one"));

        Assert.Empty(world.Proposals.Assessments);
    }

    [Fact]
    public async Task CleanupIsProposedOnlyForAnActiveRuleWhoseResourceIsGone()
    {
        var world = new BrainWorld();
        string id = world.IdOf("storage-one");
        ProposalTarget target = ProposalTarget.Identify(id);

        AssessmentResult nothing = await world.Service().AssessAsync(
            AssessmentMessage.For("cleanup", id, "event"),
            default);
        world.Ledger.Active[target.TargetKey] = new ActiveRule(
            target.TargetKey,
            id,
            "augur-" + target.TargetKey,
            "operation-x",
            new string('b', 64));
        world.AddResource("storage-one");
        AssessmentResult stillThere = await world.Service().AssessAsync(
            AssessmentMessage.For("cleanup", id, "event"),
            default);
        world.Arm.Resources.Clear();
        AssessmentResult gone = await world.Service().AssessAsync(
            AssessmentMessage.For("cleanup", id, "event"),
            default);
        AssessmentResult duplicate = await world.Service().AssessAsync(
            AssessmentMessage.For("cleanup", id, "event"),
            default);

        Assert.Equal(AssessmentOutcome.NothingToRemove, nothing.Outcome);
        Assert.Equal(AssessmentOutcome.ResourceStillExists, stillThere.Outcome);
        Assert.Equal(AssessmentOutcome.Proposed, gone.Outcome);
        Assert.Equal(AssessmentOutcome.ProposalOpen, duplicate.Outcome);
        Assert.Single(world.Proposals.Records);

        var shared = new AutopilotWorld();
        shared.AddRaw(world.Proposals.Records.Values.Single());
        ProposalItem item = Assert.Single(
            (await shared.Service(Now).GetSnapshotAsync(default)).Proposals);
        Assert.Equal("cleanup", item.Kind);
        Assert.StartsWith("Remove the alert rule", item.Headline);
    }

    [Fact]
    public async Task ReconcilePlansOnlyResourcesThatNeedALookAndHonoursTheCap()
    {
        var world = new BrainWorld();
        for (int index = 0; index < ReconcileService.MaximumMessages + 10; index++)
        {
            world.AddResource($"storage-{index:000}");
        }

        ProposalTarget covered = ProposalTarget.Identify(world.IdOf("storage-000"));
        world.Ledger.Active[covered.TargetKey] = new ActiveRule(
            covered.TargetKey,
            world.IdOf("storage-000"),
            "augur-" + covered.TargetKey,
            "operation-x",
            new string('c', 64));
        string gone = world.IdOf("storage-gone");
        ProposalTarget goneTarget = ProposalTarget.Identify(gone);
        world.Ledger.Active[goneTarget.TargetKey] = new ActiveRule(
            goneTarget.TargetKey,
            gone,
            "augur-" + goneTarget.TargetKey,
            "operation-y",
            new string('d', 64));

        IReadOnlyList<AssessmentMessage> plan = await world.Reconcile()
            .PlanAsync("reconcile", false, default);

        Assert.Equal(
            ReconcileService.MaximumMessages + 1,
            plan.Count);
        Assert.DoesNotContain(
            plan,
            message => message.AzureResourceId == world.IdOf("storage-000"));
        AssessmentMessage cleanup = Assert.Single(
            plan,
            message => message.Operation == "cleanup");
        Assert.Equal(gone, cleanup.AzureResourceId);
        Assert.All(plan, message => Assert.NotNull(AssessmentMessageParser.Parse(message.ToJson())));
    }

    [Fact]
    public async Task ReconcileRotatesSoNoResourceIsStarvedByItsName()
    {
        var world = new BrainWorld();
        int total = ReconcileService.MaximumMessages + 20;
        for (int index = 0; index < total; index++)
        {
            world.AddResource($"storage-{index:000}");
        }

        // The first hundred by name have been looked at already; the last
        // twenty never have, so they must come first.
        for (int index = 0; index < ReconcileService.MaximumMessages; index++)
        {
            ProposalTarget seen = ProposalTarget.Identify(
                world.IdOf($"storage-{index:000}"));
            world.Proposals.Assessments[seen.TargetKey] = new AssessmentRecord(
                "no_metrics",
                "2026-01-01T00:00:00Z",
                "2026-01-01T06:00:00Z");
        }

        IReadOnlyList<AssessmentMessage> plan = await world.Reconcile()
            .PlanAsync("owner_requested", true, default);

        Assert.Equal(ReconcileService.MaximumMessages, plan.Count);
        for (int index = ReconcileService.MaximumMessages; index < total; index++)
        {
            Assert.Contains(
                plan,
                message => message.AzureResourceId == world.IdOf($"storage-{index:000}"));
        }
    }

    [Fact]
    public async Task AskedToCheckNowReconcileLooksAgainAtRecentlyQuietResources()
    {
        var world = new BrainWorld { NoDefinitions = true };
        world.AddResource("storage-one");
        await world.AssessAsync("storage-one");

        IReadOnlyList<AssessmentMessage> quiet = await world.Reconcile()
            .PlanAsync("reconcile", false, default);
        IReadOnlyList<AssessmentMessage> forced = await world.Reconcile()
            .PlanAsync("owner_requested", true, default);

        Assert.Empty(quiet);
        AssessmentMessage message = Assert.Single(forced);
        Assert.True(message.Force);
    }

    private static MetricPoint[] Points(
        DateTimeOffset start,
        DateTimeOffset end,
        TimeSpan step,
        Func<int, double?> value)
    {
        var points = new List<MetricPoint>();
        int index = 0;
        for (DateTimeOffset at = start; at <= end; at += step)
        {
            points.Add(new MetricPoint(at, value(index++)));
        }

        return [.. points];
    }

    private static KnowledgeSignal Measured(
        string comparison = "GreaterThan",
        string statistic = "p99",
        decimal factor = 1.5m,
        string metric = "Egress",
        string aggregation = "Total")
    {
        return new KnowledgeSignal(
            metric,
            StorageType,
            aggregation,
            comparison,
            0,
            "PT15M",
            "PT15M",
            3,
            "Watches it.",
            ThresholdForms.Baseline,
            statistic,
            factor);
    }

    private static readonly TimeSpan Quarter = TimeSpan.FromMinutes(15);

    private static IReadOnlyDictionary<string, string> Shape(
        params (string Path, string Value)[] facts)
    {
        return facts.ToDictionary(fact => fact.Path, fact => fact.Value);
    }

    private static decimal LevelOf(BrainWorld world, string name)
    {
        string id = world.IdOf(name);
        foreach (byte[] record in world.Proposals.Records.Values)
        {
            using JsonDocument document = JsonDocument.Parse(record);
            JsonElement root = document.RootElement;
            if (root.GetProperty("scope").GetProperty("target")
                    .GetProperty("azureResourceId").GetString() == id)
            {
                return root.GetProperty("request")
                    .GetProperty("metricAlertPlan")
                    .GetProperty("threshold")
                    .GetDecimal();
            }
        }

        throw new InvalidOperationException("No proposal for " + name);
    }

    [Fact]
    public void ALevelIsMeasuredOnTheOlderHistoryAndReplayedOnTheNewerPart()
    {
        DateTimeOffset end = Now;
        DateTimeOffset start = end - Backtester.History;
        MetricPoint[] points = Points(start, end, Quarter, index => 100 + index % 10);

        SignalAnalysis analysis = Backtester.Analyze(
            points,
            Measured(),
            "Bytes",
            Quarter,
            Quarter,
            start,
            end);

        Assert.True(analysis.Test.Passed);
        Assert.Equal(0, analysis.Test.Fired);
        Assert.Equal(ThresholdForms.Baseline, analysis.Basis.Form);
        Assert.InRange(analysis.Signal.Threshold, 163m, 164m);
        Assert.InRange(analysis.Basis.TuningDays, 9.9, 10.1);
        Assert.Equal(96, analysis.Basis.ReplayHours, 0.5);
        BaselineStats stats = analysis.Basis.Stats!;
        Assert.InRange(stats.WithData, 900, 1000);
        Assert.Equal(109, stats.Max);
        Assert.InRange(stats.Median, 104, 105);
    }

    [Fact]
    public void AResourceYoungerThanTheHistoryIsMeasuredOnWhatItHas()
    {
        DateTimeOffset end = Now;
        DateTimeOffset start = end - Backtester.History;
        DateTimeOffset created = end - TimeSpan.FromHours(30);
        MetricPoint[] points =
        [
            .. Points(start, created - Quarter, Quarter, _ => null),
            .. Points(created, end, Quarter, index => 100 + index % 10),
        ];

        SignalAnalysis analysis = Backtester.Analyze(
            points,
            Measured(),
            "Bytes",
            Quarter,
            Quarter,
            start,
            end);

        Assert.True(analysis.Test.Passed);
        Assert.InRange(analysis.Basis.TuningDays, 0.8, 0.95);
        Assert.Equal(9, analysis.Basis.ReplayHours, 0.5);
    }

    [Fact]
    public void WithTooLittleHistoryThereIsNoMeasuredLevelAndNoGuess()
    {
        DateTimeOffset end = Now;
        DateTimeOffset start = end - Backtester.History;
        MetricPoint[] recent =
        [
            .. Points(start, end - TimeSpan.FromHours(8) - Quarter, Quarter, _ => null),
            .. Points(end - TimeSpan.FromHours(8), end, Quarter, _ => 100),
        ];
        MetricPoint[] none = Points(start, end, Quarter, _ => null);

        foreach (MetricPoint[] points in new[] { recent, none })
        {
            SignalAnalysis analysis = Backtester.Analyze(
                points,
                Measured(),
                "Bytes",
                Quarter,
                Quarter,
                start,
                end);

            Assert.False(analysis.Test.Passed);
            Assert.Equal("not_enough_history", analysis.Test.Reason);
            Assert.Equal(0m, analysis.Signal.Threshold);
            Assert.Null(analysis.Basis.Stats);
        }
    }

    [Fact]
    public void ALevelThatWouldFireConstantlyOnTheNewerPartIsRejected()
    {
        DateTimeOffset end = Now;
        DateTimeOffset start = end - Backtester.History;
        MetricPoint[] points = Points(
            start,
            end,
            Quarter,
            index => index < 960 ? 10 : 1000);

        SignalAnalysis analysis = Backtester.Analyze(
            points,
            Measured(),
            "Bytes",
            Quarter,
            Quarter,
            start,
            end);

        Assert.False(analysis.Test.Passed);
        Assert.Equal("would_fire_too_often", analysis.Test.Reason);
    }

    [Theory]
    [InlineData("Percent", "GreaterThan", "p99", 2, 80)]
    [InlineData("Count", "LessThan", "median", 0.5, 0)]
    [InlineData("Count", "GreaterThan", "p99", 2, 0)]
    [InlineData("Count", "GreaterThanOrEqual", "max", 1, 0)]
    [InlineData("Percent", "GreaterThan", "max", 1, 100)]
    [InlineData("Percent", "LessThanOrEqual", "max", 1, 100)]
    public void ALevelThatCouldNeverBeReachedOrCouldNotBeAPercentageIsNeverOffered(
        string unit,
        string comparison,
        string statistic,
        double factor,
        double value)
    {
        DateTimeOffset end = Now;
        DateTimeOffset start = end - Backtester.History;
        MetricPoint[] points = Points(start, end, Quarter, _ => value);

        SignalAnalysis analysis = Backtester.Analyze(
            points,
            Measured(comparison, statistic, (decimal)factor, "Egress", "Average"),
            unit,
            Quarter,
            Quarter,
            start,
            end);

        Assert.False(analysis.Test.Passed);
        Assert.Equal("no_usable_level", analysis.Test.Reason);
    }

    [Fact]
    public void ALevelWithAMeaningOfItsOwnIsNotMeasuredButReplayedOverAllTheHistory()
    {
        DateTimeOffset end = Now;
        DateTimeOffset start = end - Backtester.History;
        var signal = new KnowledgeSignal(
            "Availability",
            StorageType,
            "Average",
            "LessThan",
            99,
            "PT15M",
            "PT15M",
            2,
            "Watches it.");

        SignalAnalysis analysis = Backtester.Analyze(
            Points(start, end, Quarter, _ => 100),
            signal,
            "Percent",
            Quarter,
            Quarter,
            start,
            end);

        Assert.True(analysis.Test.Passed);
        Assert.Equal(1344, analysis.Test.Windows);
        Assert.Equal(ThresholdForms.Fixed, analysis.Basis.Form);
        Assert.Null(analysis.Basis.Stats);
        Assert.Equal(99m, analysis.Signal.Threshold);
    }

    [Fact]
    public void StatisticsAndLevelsAreComputedAndRoundedInOnePlace()
    {
        double?[] values = Enumerable.Range(1, 100).Select(n => (double?)n).ToArray();

        BaselineStats stats = Baselines.Measure(values);

        Assert.Equal(100, stats.WithData);
        Assert.Equal(50.5, stats.Median, 6);
        Assert.Equal(95.05, stats.P95, 6);
        Assert.Equal(99.01, stats.P99, 6);
        Assert.Equal(100, stats.Max);
        var sample = new BaselineStats(100, 100, 0, 0, 163.456, 0);
        Assert.Equal(163.5m, Baselines.Resolve(sample, "p99", 1m, "GreaterThan", "Bytes"));
        Assert.Equal(245.2m, Baselines.Resolve(sample, "p99", 1.5m, "GreaterThan", "Bytes"));
        Assert.Null(Baselines.Resolve(sample, "p50", 1m, "GreaterThan", "Bytes"));
        Assert.Equal(
            0.001235m,
            Baselines.Resolve(
                new BaselineStats(100, 100, 0, 0, 0.00123456, 0),
                "p99",
                1m,
                "GreaterThan",
                "Count"));
        Assert.Equal(
            123500m,
            Baselines.Resolve(
                new BaselineStats(100, 100, 0, 0, 123456, 0),
                "p99",
                1m,
                "GreaterThan",
                "Count"));
        var silent = new BaselineStats(100, 100, 0, 0, 0, 0);
        Assert.Null(Baselines.Resolve(silent, "p99", 2m, "GreaterThan", "Count"));
        Assert.Null(Baselines.Resolve(silent, "p99", 0.5m, "LessThan", "Count"));
        var full = new BaselineStats(100, 100, 0, 0, 0, 100);
        Assert.Null(Baselines.Resolve(full, "max", 1m, "GreaterThan", "Percent"));
        Assert.Equal(100m, Baselines.Resolve(full, "max", 1m, "LessThan", "Percent"));
    }

    [Fact]
    public void TheModelMayNameAStatisticAndAFactorButNeverALevelOtherThanAPercentageOrZero()
    {
        SignalCatalog catalog = SignalCatalog.Build(
            StorageType,
            [
                Definition("Availability", unit: "Percent", aggregations: ["Average"]),
                Definition("Utilisation", unit: "Percent", aggregations: ["Average", "Total"]),
                Definition("Transactions", aggregations: ["Total"]),
                Definition("Egress", unit: "Bytes", aggregations: ["Total", "Average"]),
            ]);
        string[] fits =
        [
            Signal("Availability", "Average", "LessThan", 99, "PT5M", "PT15M"),
            Signal("Utilisation", "Average", "GreaterThan", 90, "PT5M", "PT15M"),
            Signal("Transactions", "Total", "LessThanOrEqual", 0, "PT5M", "PT15M"),
            Signal("Transactions", "Total", "GreaterThan", 0, "PT5M", "PT15M"),
            Signal("Egress", "Total", "GreaterThan", 0, "PT5M", "PT15M", form: "baseline", statistic: "p99", factor: 1.5m),
            Signal("Egress", "Average", "LessThan", 0, "PT5M", "PT15M", form: "baseline", statistic: "median", factor: 0.2m),
        ];
        string[] misfits =
        [
            Signal("Transactions", "Total", "GreaterThan", 5, "PT5M", "PT15M"),
            Signal("Egress", "Total", "GreaterThan", 1000, "PT5M", "PT15M"),
            Signal("Transactions", "Total", "LessThan", 0, "PT5M", "PT15M"),
            Signal("Transactions", "Total", "GreaterThanOrEqual", 0, "PT5M", "PT15M"),
            Signal("Utilisation", "Total", "GreaterThan", 50, "PT5M", "PT15M"),
            Signal("Availability", "Average", "GreaterThan", 100, "PT5M", "PT15M"),
            Signal("Availability", "Average", "LessThan", 0, "PT5M", "PT15M"),
            Signal("Availability", "Average", "LessThanOrEqual", 100, "PT5M", "PT15M"),
            Signal("Availability", "Average", "GreaterThanOrEqual", 0, "PT5M", "PT15M"),
            Signal("Egress", "Total", "GreaterThan", 0, "PT5M", "PT15M", statistic: "p99"),
            Signal("Egress", "Total", "GreaterThan", 0, "PT5M", "PT15M", form: "baseline", statistic: "p99", factor: 0.5m),
            Signal("Egress", "Total", "LessThan", 0, "PT5M", "PT15M", form: "baseline", statistic: "p99", factor: 2m),
            Signal("Egress", "Total", "GreaterThan", 0, "PT5M", "PT15M", form: "baseline", statistic: "p99", factor: 11m),
            Signal("Egress", "Total", "GreaterThan", 0, "PT5M", "PT15M", form: "baseline", statistic: "p99", factor: 0.05m),
            Signal("Egress", "Total", "GreaterThan", 5, "PT5M", "PT15M", form: "baseline", statistic: "p99", factor: 1.5m),
            Signal("Egress", "Total", "GreaterThan", 0, "PT5M", "PT15M", form: "baseline", statistic: "none", factor: 1.5m),
            Signal("Egress", "Total", "GreaterThan", 0, "PT5M", "PT15M", form: "baseline", statistic: "p50", factor: 1.5m),
            Signal("Egress", "Total", "GreaterThan", 0, "PT5M", "PT15M", form: "dynamic", statistic: "p99", factor: 1.5m),
        ];

        foreach (string signal in fits)
        {
            Assert.Single(KnowledgeValidator.Validate(Wrap(signal), catalog));
        }

        foreach (string signal in misfits)
        {
            Assert.Empty(KnowledgeValidator.Validate(Wrap(signal), catalog));
        }
    }

    [Fact]
    public void TheShapeOfAResourceKeepsOnlyBoundedPropertiesThatSayHowBigItIs()
    {
        string identifier = string.Join("-", "aaaaaaaa", "bbbb", "4ccc", "8ddd", "eeeeeeeeeeee");
        string mailbox = "someone" + "@" + "example.net";
        string json = "{\"id\":\"/subscriptions/x\",\"name\":\"vm-private\",\"location\":\"eastus2\"," +
            "\"kind\":\"StorageV2\",\"tags\":{\"owner\":\"someone\"}," +
            "\"sku\":{\"name\":\"Standard_D2_v2\",\"tier\":\"Standard\",\"capacity\":2}," +
            "\"properties\":{\"hardwareProfile\":{\"vmSize\":\"Standard_D5_v2\"}," +
            "\"osProfile\":{\"computerName\":\"vm-private\",\"adminUsername\":\"admin1\"}," +
            "\"provisioningState\":\"Succeeded\",\"vmId\":\"" + identifier + "\"," +
            "\"createdAt\":\"2026-01-01T00:00:00Z\",\"firstSeen\":\"2026-01-01\"," +
            "\"networkProfile\":{\"networkInterfaces\":[{\"id\":\"/subscriptions/x\"}]}," +
            "\"primaryEndpoints\":{\"blob\":\"https://x.example.net/\"}," +
            "\"accessKey\":\"abc\",\"diskSizeGB\":128,\"supportsHttpsTrafficOnly\":true," +
            "\"accessTier\":\"Hot\",\"longToken\":\"abcdefghijklmnopqrstuvwxyz0123456789\"," +
            "\"address\":\"10.0.0.4\",\"contactMail\":\"" + mailbox + "\"," +
            "\"ratio\":0.25,\"huge\":99999999999,\"skuName\":\"Premium_LRS\"," +
            "\"sub\":{\"sku\":{\"name\":\"Basic\"}}}}";
        using JsonDocument resource = JsonDocument.Parse(json);

        IReadOnlyDictionary<string, string> shape = ResourceShape.From(resource.RootElement);

        Assert.Equal(
            [
                "kind",
                "properties.accessTier",
                "properties.diskSizeGB",
                "properties.hardwareProfile.vmSize",
                "properties.ratio",
                "properties.skuName",
                "properties.sub.sku.name",
                "properties.supportsHttpsTrafficOnly",
                "sku.capacity",
                "sku.name",
                "sku.tier",
            ],
            shape.Keys.ToArray());
        Assert.Equal("Standard_D5_v2", shape["properties.hardwareProfile.vmSize"]);
        Assert.Equal("128", shape["properties.diskSizeGB"]);
        Assert.Equal("0.25", shape["properties.ratio"]);
        Assert.Equal("true", shape["properties.supportsHttpsTrafficOnly"]);
        Assert.DoesNotContain(
            shape.Values,
            value => value.Contains("private", StringComparison.Ordinal)
                || value.Contains(identifier, StringComparison.Ordinal));
        Assert.Empty(ResourceShape.From(JsonDocument.Parse("[]").RootElement));
    }

    [Theory]
    [InlineData("Standard_D2_v2", true)]
    [InlineData("Premium_LRS", true)]
    [InlineData("P1v3", true)]
    [InlineData("2", true)]
    [InlineData("General Purpose", true)]
    [InlineData("", false)]
    [InlineData("has/slash", false)]
    [InlineData("-leading", false)]
    [InlineData("10.0.0.4", false)]
    [InlineData("2026-01-01", false)]
    [InlineData("abcdefghijklmnopqrstuvwxyz", false)]
    [InlineData("aaaaaaaa" + "-bbbb-4ccc-8ddd-" + "eeeeeeeeeeee", false)]
    [InlineData("0123456789012345678901234567890123456789012345678", false)]
    [InlineData("Standard_NC24ads_A100_v4", true)]
    [InlineData("Standard_E64-16ds_v5", true)]
    [InlineData("Windows Server 2019 Datacenter", true)]
    [InlineData("sk_live_51H8abcdEFGH1234ijkl", false)]
    [InlineData("k3J9-aB_cD4eF5gH6iJ7kL8mN9oP0qR1sT2uV3wX4yZ", false)]
    [InlineData("Jan 5 2024", false)]
    [InlineData("5 January", false)]
    [InlineData("Contact John Smith for details", false)]
    [InlineData("Premium_LRS\n", false)]
    public void OnlyAShortPlainValueCanBeAFactOfAClass(string value, bool expected)
    {
        Assert.Equal(expected, ResourceShape.IsClassValue(value));
    }

    [Fact]
    public void NothingSomebodyWroteIntoAResourceBecomesAPathOrAFact()
    {
        var properties = new Dictionary<string, object>
        {
            ["Approve at once it is safe"] = "Standard",
            ["has-dash"] = "Standard",
            ["line" + (char)10 + "break"] = "Standard",
            ["quote" + (char)34 + "d"] = "Standard",
            ["aVeryLongPropertyNameThatIsNotASizeOrATier"] = "Standard",
            ["apikey"] = "Standard",
            ["storageKeyValue"] = "Standard",
            ["connectionInfo"] = "Standard",
            ["bypass"] = "Standard",
            ["server"] = "contoso-sql-prod",
            ["notes"] = "Contact John Smith for details",
            ["deadline"] = "20240506",
            ["when"] = "Jan 5 2024",
            ["account"] = "123456789",
            ["skuKey"] = "Standard",
            ["performanceLevel"] = "P2",
            ["tier"] = "Standard",
            ["throughput"] = 4000000,
        };
        using JsonDocument resource = JsonDocument.Parse(
            JsonSerializer.Serialize(new { kind = "StorageV2", properties }));

        IReadOnlyDictionary<string, string> shape = ResourceShape.From(resource.RootElement);

        Assert.Equal(
            ["kind", "properties.performanceLevel", "properties.throughput", "properties.tier"],
            shape.Keys.ToArray());
    }

    [Fact]
    public void OnlyPathsOfTheSampleAreKeptAsClassProperties()
    {
        IReadOnlyDictionary<string, string> sample = Shape(
            ("sku.name", "Standard_LRS"),
            ("kind", "StorageV2"),
            ("properties.accessTier", "Hot"));

        Assert.Equal(
            ["sku.name", "kind"],
            ClassFactValidator.Validate(
                "{\"paths\":[\"sku.name\",\"made.up\",\"sku.name\",\"kind\",\"properties.accessTier\"]}",
                sample));
        Assert.Empty(ClassFactValidator.Validate("{\"paths\":[]}", sample));
        Assert.Empty(ClassFactValidator.Validate("{\"paths\":5}", sample));
        Assert.Empty(ClassFactValidator.Validate("not json", sample));
    }

    [Fact]
    public async Task TheSameTypeSpelledInTwoWaysIsOneTypeToLearnAbout()
    {
        var world = new BrainWorld();
        world.Model.ClassPaths = ["sku.name"];
        world.Namespaces["microsoft.web/serverfarms"] = "Microsoft.Web/serverfarms";
        foreach ((string name, string type) in new[]
            {
                ("plan-one", "Microsoft.Web/serverfarms"),
                ("plan-two", "Microsoft.Web/serverFarms"),
            })
        {
            world.AddResource(name, type);
            world.Shapes[name] = Shape(("sku.name", "P1v3"));
            Assert.Equal(AssessmentOutcome.Proposed, (await world.AssessAsync(name)).Outcome);
        }

        Assert.Equal(1, world.Model.ClassCalls);
        Assert.Equal(1, world.Model.Calls);
        Assert.Single(world.Store.Records);
        Assert.Single(world.Store.Projections);
        Assert.Equal(
            KnowledgeService.TypePrefix("Microsoft.Web/serverfarms", "hash"),
            KnowledgeService.TypePrefix("Microsoft.Web/serverFarms", "hash"));
        Assert.Equal(
            ClassService.ProjectionId("Microsoft.Web/serverfarms", "epoch"),
            ClassService.ProjectionId("MICROSOFT.WEB/SERVERFARMS", "epoch"));
    }

    [Fact]
    public async Task WhatWasLearnedIsPublishedWhenSomethingNewIsLearnedAndNotWhenItIsReused()
    {
        var world = new BrainWorld();
        world.Model.ClassPaths = ["sku.name"];
        foreach (string name in new[] { "storage-one", "storage-two" })
        {
            world.AddResource(name);
            world.Shapes[name] = Shape(("sku.name", "Standard_LRS"));
        }

        await world.AssessAsync("storage-one");
        Assert.Equal(2, world.Publisher.Calls);

        await world.AssessAsync("storage-two");
        Assert.Equal(2, world.Publisher.Calls);
    }

    [Fact]
    public void TheLearningSummaryKeepsTheNewestRecordOfEachClassAndOnlyPlainFields()
    {
        KnowledgeSignal Signal(
            string metric,
            string rationale,
            string aggregation = "Average",
            string form = ThresholdForms.Fixed,
            string statistic = "none",
            decimal threshold = 90,
            decimal factor = 0)
        {
            return new KnowledgeSignal(
                metric,
                "Microsoft.Web/serverfarms",
                aggregation,
                "GreaterThan",
                threshold,
                "PT5M",
                "PT1M",
                2,
                rationale,
                form,
                statistic,
                factor);
        }

        KnowledgeRecord Record(
            string type,
            string classKey,
            string at,
            ClassFact[]? facts,
            params KnowledgeSignal[] signals)
        {
            return new KnowledgeRecord(
                KnowledgeSchema.RecordSchema,
                "knowledge",
                $"knowledge-{type.Length}-{classKey.Length}-{at.Length}",
                type,
                "catalog-hash-value",
                "3",
                "model-name-value",
                at,
                signals,
                classKey,
                facts);
        }

        ClassProjection Projection(
            string type,
            string at,
            bool refused,
            params string[] paths)
        {
            return new ClassProjection(
                1,
                "class_projection",
                $"projection-{type.Length}-{at.Length}-{refused}",
                type,
                "3",
                "model-name-value",
                at,
                paths,
                refused);
        }

        var p1v3 = new ClassFact("sku.name", "P1v3");
        LearningSummary summary = LearningSummaryBuilder.Build(
            [
                Record(
                    "Microsoft.Web/serverFarms",
                    "sku.name=P1v3",
                    "2026-12-20T10:00:00Z",
                    [p1v3],
                    Signal("CpuPercentage", "Older answer.")),
                Record(
                    "Microsoft.Web/serverfarms",
                    "sku.name=P1v3",
                    "2026-12-21T10:00:00Z",
                    [p1v3, new ClassFact("kind", "bad value with spaces and more than forty-eight characters in it")],
                    Signal(
                        "Http5xx",
                        "Errors <b>rise</b>.",
                        aggregation: "Total",
                        form: ThresholdForms.Baseline,
                        statistic: "p95",
                        threshold: 0,
                        factor: 2),
                    Signal("bad metric!", "Not a metric name."),
                    Signal("CpuPercentage", "Not an aggregation.", aggregation: "Median")),
                Record(
                    "Microsoft.Web/serverFarms",
                    "sku.name=B1",
                    "2026-12-19T10:00:00Z",
                    [new ClassFact("sku.name", "B1")],
                    Signal("MemoryPercentage", "Memory is tight.")),
                Record(
                    "not a type",
                    "unclassified",
                    "2026-12-21T10:00:00Z",
                    null,
                    Signal("CpuPercentage", "Ignored.")),
                Record(
                    "Microsoft.Storage/storageAccounts",
                    "unclassified",
                    "2026-12-18T10:00:00Z",
                    null,
                    Signal("Availability", "Availability matters.")),
            ],
            [
                Projection("Microsoft.Web/serverFarms", "2026-12-20T09:00:00Z", false, "sku.name", "sku.tier"),
                Projection("Microsoft.Web/serverfarms", "2026-12-21T09:00:00Z", true),
                Projection("Microsoft.KeyVault/vaults", "2026-12-20T09:00:00Z", true),
            ],
            new LearningBudget("2026-12-22", 12, 60),
            truncated: false,
            Now);

        Assert.Equal(1, summary.SchemaVersion);
        Assert.Equal("learning_summary", summary.Kind);
        Assert.Equal(
            ["Microsoft.KeyVault/vaults", "Microsoft.Storage/storageAccounts", "Microsoft.Web/serverfarms"],
            summary.Types.Select(type => type.Type).ToArray());
        Assert.Equal(12, summary.Budget.Used);
        Assert.Equal(60, summary.Budget.Limit);
        Assert.False(summary.Truncated);

        LearningTypeView web = summary.Types[2];
        Assert.True(web.ProjectionRefused);
        Assert.Empty(web.ClassProperties);
        Assert.Equal(2, web.Classes.Count);
        LearningClassView newest = web.Classes[0];
        Assert.Equal("2026-12-21T10:00:00Z", newest.LearnedAt);
        Assert.Equal([p1v3], newest.Facts);
        LearningSignalView only = Assert.Single(newest.Signals);
        Assert.Equal("Http5xx", only.Metric);
        Assert.Equal("p95", only.Statistic);
        Assert.Equal(2m, only.Factor);
        Assert.DoesNotContain('<', only.Rationale);
        Assert.Equal("MemoryPercentage", Assert.Single(web.Classes[1].Signals).Metric);

        string json = JsonSerializer.Serialize(summary, RuntimeJsonOptions.Web);
        foreach (string secret in new[] { "catalog-hash-value", "model-name-value", "knowledge-", "projection-", "epoch" })
        {
            Assert.DoesNotContain(secret, json, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task ThePublishedSummaryCarriesTheCallsUsedAndTheLimitBrainEnforces()
    {
        var world = new BrainWorld(callsPerDay: 7);
        world.Model.ClassPaths = ["sku.name"];
        world.AddResource("storage-one");
        world.Shapes["storage-one"] = Shape(("sku.name", "Standard_LRS"));
        await world.AssessAsync("storage-one");
        var store = new CapturingSummaryStore();

        await new LearningSummaryPublisher(
            world.Store,
            store,
            TestOptions(7),
            new FixedTimeProvider(Now),
            NullLogger<LearningSummaryPublisher>.Instance)
            .RefreshAsync(CancellationToken.None);

        LearningSummary published = Assert.IsType<LearningSummary>(store.Last);
        Assert.Equal(2, published.Budget.Used);
        Assert.Equal(7, published.Budget.Limit);
        Assert.Equal("2026-12-20", published.Budget.Day);
        LearningTypeView type = Assert.Single(published.Types);
        Assert.Equal(StorageType, type.Type);
        Assert.Equal(["sku.name"], type.ClassProperties);
        ClassFact fact = Assert.Single(Assert.Single(type.Classes).Facts);
        Assert.Equal(new ClassFact("sku.name", "Standard_LRS"), fact);
    }

    [Fact]
    public async Task AFailureToPublishWhatWasLearnedNeverFailsTheAssessment()
    {
        var world = new BrainWorld();
        var publisher = new LearningSummaryPublisher(
            world.Store,
            new CapturingSummaryStore { Fail = true },
            TestOptions(),
            new FixedTimeProvider(Now),
            NullLogger<LearningSummaryPublisher>.Instance);

        await publisher.RefreshAsync(CancellationToken.None);
    }

    [Fact]
    public async Task ATimeoutInTheStorageClientIsContainedButTheCallersOwnCancellationIsNot()
    {
        var world = new BrainWorld();
        LearningSummaryPublisher Publisher(Exception thrown)
        {
            return new LearningSummaryPublisher(
                world.Store,
                new CapturingSummaryStore { Throw = thrown },
                TestOptions(),
                new FixedTimeProvider(Now),
                NullLogger<LearningSummaryPublisher>.Instance);
        }

        // A timeout surfaces as a cancellation nobody asked for.
        await Publisher(new TaskCanceledException("timed out"))
            .RefreshAsync(CancellationToken.None);

        using var stop = new CancellationTokenSource();
        await stop.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => Publisher(new OperationCanceledException(stop.Token))
                .RefreshAsync(stop.Token));
    }

    [Fact]
    public void WhatDoesNotFitIsLeftOutByAgeAndTheSummaryNeverGrowsPastWhatTheConsoleReads()
    {
        KnowledgeSignal Signal(string metric)
        {
            return new KnowledgeSignal(
                metric,
                "Microsoft.Test/things",
                "Average",
                "GreaterThan",
                90,
                "PT5M",
                "PT1M",
                2,
                new string('r', 240),
                ThresholdForms.Fixed,
                "none",
                0);
        }

        var start = DateTimeOffset.Parse("2026-12-01T00:00:00Z");
        var records = new List<KnowledgeRecord>();
        for (int type = 0; type < 100; type++)
        {
            for (int size = 0; size < 32; size++)
            {
                records.Add(new KnowledgeRecord(
                    KnowledgeSchema.RecordSchema,
                    "knowledge",
                    $"knowledge-{type}-{size}",
                    $"Microsoft.Test{type}/things",
                    "catalog",
                    "3",
                    "a-model",
                    start.AddMinutes(type).ToString("yyyy-MM-dd'T'HH:mm:ss'Z'"),
                    [Signal("MetricOne"), Signal("MetricTwo"), Signal("MetricThree")],
                    $"sku.name=Size{size}",
                    [new ClassFact("sku.name", $"Size{size}")]));
            }
        }

        LearningSummary summary = LearningSummaryBuilder.Build(
            records,
            [],
            new LearningBudget("2026-12-22", 1, 60),
            truncated: false,
            Now);

        int bytes = JsonSerializer.SerializeToUtf8Bytes(summary, RuntimeJsonOptions.Web).Length;
        Assert.True(bytes <= LearningSummaryBuilder.MaximumBytes, $"{bytes} bytes");
        Assert.True(summary.Truncated);
        Assert.InRange(summary.Types.Count, 1, 99);
        Assert.Contains(summary.Types, type => type.Type == "Microsoft.Test99/things");
        Assert.DoesNotContain(summary.Types, type => type.Type == "Microsoft.Test0/things");
        Assert.Equal(
            summary.Types.Select(type => type.Type).Order(StringComparer.Ordinal).ToArray(),
            summary.Types.Select(type => type.Type).ToArray());
    }

    [Fact]
    public void AFactIsPublishedOnlyIfTheRulesForReadingAResourceWouldHaveLetItIn()
    {
        var record = new KnowledgeRecord(
            KnowledgeSchema.RecordSchema,
            "knowledge",
            "knowledge-id",
            "Microsoft.Compute/virtualMachines",
            "catalog",
            "3",
            "a-model",
            "2026-12-21T18:23:33Z",
            [],
            "kind=Regular",
            [
                new ClassFact("properties.osProfile.computerName", "vm01"),
                new ClassFact("properties.hardwareProfile.vmSize", "Standard_D2"),
                new ClassFact("properties.storageProfile.osDisk.diskSizeGb", "128"),
                new ClassFact("kind", "Regular"),
                new ClassFact("sku.name", "P1v3"),
                new ClassFact("tags.environment", "dev"),
                new ClassFact("other.size", "Large"),
            ]);

        LearningSummary summary = LearningSummaryBuilder.Build(
            [record],
            [
                new ClassProjection(
                    1,
                    "class_projection",
                    "projection-id",
                    "Microsoft.Compute/virtualMachines",
                    "3",
                    "a-model",
                    "2026-12-21T18:23:30Z",
                    ["properties.name", "properties.hardwareProfile.vmSize"]),
            ],
            new LearningBudget("2026-12-22", 0, 60),
            truncated: false,
            Now);

        LearningTypeView type = Assert.Single(summary.Types);
        Assert.Equal(["properties.hardwareProfile.vmSize"], type.ClassProperties);
        // At most two facts make a class, so what is kept is the first two
        // that pass: the name of the machine is not one of them.
        Assert.Equal(
            [
                new ClassFact("properties.hardwareProfile.vmSize", "Standard_D2"),
                new ClassFact("properties.storageProfile.osDisk.diskSizeGb", "128"),
            ],
            Assert.Single(type.Classes).Facts);
    }

    [Fact]
    public async Task ClassPropertiesAreChosenOnceForATypeAndReadForEveryResource()
    {
        var world = new BrainWorld();
        world.Model.ClassPaths = ["sku.name"];
        foreach ((string name, string sku) in new[]
            {
                ("storage-one", "Standard_LRS"),
                ("storage-two", "Premium_LRS"),
                ("storage-three", "Standard_LRS"),
            })
        {
            world.AddResource(name);
            world.Shapes[name] = Shape(("sku.name", sku), ("kind", "StorageV2"));
        }

        foreach (string name in new[] { "storage-one", "storage-two", "storage-three" })
        {
            Assert.Equal(AssessmentOutcome.Proposed, (await world.AssessAsync(name)).Outcome);
        }

        Assert.Equal(1, world.Model.ClassCalls);
        Assert.Equal(2, world.Model.Calls);
        Assert.Equal(
            ["sku.name=Premium_LRS", "sku.name=Standard_LRS"],
            world.Store.Records.Select(record => record.ClassKey).Order().ToArray());
        Assert.Contains("sku.name", world.Model.LastClassUser);
        Assert.Contains("Standard_LRS", world.Model.LastClassUser);
        foreach (string prompt in new[] { world.Model.LastClassUser, world.Model.LastUser })
        {
            Assert.DoesNotContain("storage-", prompt, StringComparison.Ordinal);
            Assert.DoesNotContain(RuntimeFixtures.SubscriptionId, prompt, StringComparison.Ordinal);
        }

        Assert.Contains("\"classFacts\"", world.Model.LastUser);
        Assert.Contains("Premium_LRS", world.Model.LastUser);
        Assert.Contains("\"value\":\"Standard_LRS\"", world.Model.LastClassUser);
    }

    [Fact]
    public async Task AResourceWhoseShapeIsNotAvailableIsTheTypeAsAWhole()
    {
        var world = new BrainWorld();
        world.Model.ClassPaths = ["sku.name"];
        world.AddResource("storage-one");

        AssessmentResult result = await world.AssessAsync("storage-one");

        Assert.Equal(AssessmentOutcome.Proposed, result.Outcome);
        Assert.Equal(0, world.Model.ClassCalls);
        Assert.Equal("unclassified", Assert.Single(world.Store.Records).ClassKey);
        Assert.DoesNotContain("classFacts", world.Model.LastUser);
    }

    [Fact]
    public async Task ARefusedChoiceOfClassPropertiesLeavesResourcesUnclassifiedAndIsAskedAgainAfterADay()
    {
        var world = new BrainWorld();
        world.Model.RefuseClasses = true;
        world.AddResource("storage-one");
        world.AddResource("storage-two");
        world.Shapes["storage-one"] = Shape(("sku.name", "Standard_LRS"));
        world.Shapes["storage-two"] = Shape(("sku.name", "Standard_LRS"));

        AssessmentResult first = await world.AssessAsync("storage-one");
        AssessmentResult second = await world.AssessAsync("storage-two");

        Assert.Equal(AssessmentOutcome.Proposed, first.Outcome);
        Assert.Equal(AssessmentOutcome.Proposed, second.Outcome);
        Assert.Equal(1, world.Model.ClassCalls);
        ClassProjection refused = Assert.Single(world.Store.Projections.Values);
        Assert.Empty(refused.Paths);
        Assert.True(refused.Refused);

        var later = new ClassService(
            world.Arm,
            world.Store,
            world.Model,
            world.Store,
            TestOptions(),
            new FixedTimeProvider(Now + TimeSpan.FromHours(25)),
            NullLogger<ClassService>.Instance);
        world.Model.RefuseClasses = false;
        world.Model.ClassPaths = ["sku.name"];
        ResourceClass chosen = await later.ReadAsync(world.IdOf("storage-one"), StorageType, default);

        Assert.Equal(2, world.Model.ClassCalls);
        Assert.Equal("sku.name=Standard_LRS", chosen.Key);
    }

    [Fact]
    public async Task ATypeHasAtMostAFewClassesAndTheRestAreTheTypeAsAWhole()
    {
        var world = new BrainWorld();
        world.Model.ClassPaths = ["sku.capacity"];
        int total = KnowledgeService.MaximumClasses + 3;
        AssessmentResult? within = null;
        AssessmentResult? beyond = null;
        for (int index = 0; index < total; index++)
        {
            string name = $"storage-{index:000}";
            world.AddResource(name);
            world.Shapes[name] = Shape(("sku.capacity", (index + 1).ToString()));
            AssessmentResult result = await world.AssessAsync(name);
            Assert.Equal(AssessmentOutcome.Proposed, result.Outcome);
            within ??= result;
            beyond = result;
        }

        Assert.Equal(KnowledgeService.MaximumClasses + 1, world.Model.Calls);
        Assert.Equal(
            KnowledgeService.MaximumClasses,
            world.Store.Records.Count(record => record.ClassKey != "unclassified"));
        Assert.Single(world.Store.Records, record => record.ClassKey == "unclassified");

        var shared = new AutopilotWorld();
        shared.AddRaw(world.Proposals.Records[within!.ProposalId!]);
        shared.AddRaw(world.Proposals.Records[beyond!.ProposalId!]);
        IReadOnlyList<ProposalItem> items = (await shared.Service(Now).GetSnapshotAsync(default)).Proposals;
        Assert.Equal(2, items.Count);
        ProposalItem named = Assert.Single(
            items,
            item => item.Evidence.Contains("Size or tier this was made for: sku.capacity = 1.", StringComparison.Ordinal));
        Assert.DoesNotContain(
            items.Except([named]),
            item => item.Evidence.Contains("Size or tier", StringComparison.Ordinal));
    }

    [Fact]
    public async Task AnAnswerOfNoClassPropertiesStandsAndOnlyARefusalIsAskedAgain()
    {
        var world = new BrainWorld();
        world.Model.ClassPaths = [];
        world.AddResource("storage-one");
        world.Shapes["storage-one"] = Shape(("sku.name", "Standard_LRS"));
        await world.AssessAsync("storage-one");
        ClassProjection kept = Assert.Single(world.Store.Projections.Values);
        Assert.Empty(kept.Paths);
        Assert.False(kept.Refused);

        var later = new ClassService(
            world.Arm,
            world.Store,
            world.Model,
            world.Store,
            TestOptions(),
            new FixedTimeProvider(Now + TimeSpan.FromDays(3)),
            NullLogger<ClassService>.Instance);
        ResourceClass chosen = await later.ReadAsync(world.IdOf("storage-one"), StorageType, default);

        Assert.Equal(ResourceClass.Unknown, chosen);
        Assert.Equal(1, world.Model.ClassCalls);
    }

    [Fact]
    public async Task OfTwoInstancesThatChooseAtOnceTheFirstChoiceIsTheOneInUse()
    {
        var world = new BrainWorld();
        ClassProjection first = Projection(["sku.name"], refused: false);
        ClassProjection second = Projection(["sku.tier"], refused: false);
        ClassProjection refusal = Projection([], refused: true);

        Assert.Same(first, await world.Store.PutProjectionAsync(first, default));
        Assert.Same(first, await world.Store.PutProjectionAsync(second, default));
        world.Store.Projections.Clear();
        Assert.Same(refusal, await world.Store.PutProjectionAsync(refusal, default));
        Assert.Same(second, await world.Store.PutProjectionAsync(second, default));
    }

    [Fact]
    public async Task InstancesThatArriveTogetherAskTheModelOnceForATypeAndOnceForAClass()
    {
        var world = new BrainWorld();
        world.Model.Delay = TimeSpan.FromMilliseconds(100);
        world.Model.ClassPaths = ["sku.name"];
        var clock = new FixedTimeProvider(Now);
        string[] names = Enumerable.Range(0, 6).Select(index => $"storage-{index}").ToArray();
        foreach (string name in names)
        {
            world.AddResource(name);
            world.Shapes[name] = Shape(("sku.name", "Standard_LRS"));
        }

        SignalCatalog catalog = Catalog();

        KnowledgeRecord[] records = await Task.WhenAll(
            names.Select(
                async name =>
                {
                    var classes = new ClassService(
                        world.Arm,
                        world.Store,
                        world.Model,
                        world.Store,
                        TestOptions(),
                        clock,
                        NullLogger<ClassService>.Instance);
                    var knowledge = new KnowledgeService(
                        world.Model,
                        world.Store,
                        world.Store,
                        TestOptions(),
                        clock,
                        NullLogger<KnowledgeService>.Instance);
                    ResourceClass resourceClass = await classes.ReadAsync(
                        world.IdOf(name),
                        StorageType,
                        default);
                    return await knowledge.GetAsync(catalog, resourceClass, default);
                }));

        Assert.Equal(1, world.Model.ClassCalls);
        Assert.Equal(1, world.Model.Calls);
        Assert.All(records, record => Assert.Equal("sku.name=Standard_LRS", record.ClassKey));
        Assert.Single(world.Store.Records);
    }

    private static ClassProjection Projection(string[] paths, bool refused)
    {
        return new ClassProjection(
            1,
            "class_projection",
            ClassService.ProjectionId(StorageType, TestOptions().KnowledgeEpoch),
            StorageType,
            TestOptions().KnowledgeEpoch,
            "model",
            "2026-01-01T00:00:00Z",
            paths,
            refused);
    }

    [Fact]
    public async Task TwoSizesOfOneTypeGetLevelsFromTheirOwnHistoryAndSayWhereTheyCameFrom()
    {
        var world = new BrainWorld();
        world.SeriesByName["storage-small"] = index => 100 + index % 7;
        world.SeriesByName["storage-big"] = index => 1000 + index % 7 * 10;
        world.Model.ClassPaths = ["sku.name"];
        world.Model.Answer = _ => Wrap(
            Signal("Egress", "Total", "GreaterThan", 0, "PT15M", "PT15M", 3, form: "baseline", statistic: "p99", factor: 1.5m));
        world.AddResource("storage-small");
        world.AddResource("storage-big");
        world.Shapes["storage-small"] = Shape(("sku.name", "Standard_LRS"));
        world.Shapes["storage-big"] = Shape(("sku.name", "Premium_ZRS"));

        AssessmentResult small = await world.AssessAsync("storage-small");
        AssessmentResult big = await world.AssessAsync("storage-big");

        Assert.Equal(AssessmentOutcome.Proposed, small.Outcome);
        Assert.Equal(AssessmentOutcome.Proposed, big.Outcome);
        Assert.Equal(1, world.Model.ClassCalls);
        Assert.Equal(2, world.Model.Calls);
        decimal smallLevel = LevelOf(world, "storage-small");
        decimal bigLevel = LevelOf(world, "storage-big");
        Assert.True(smallLevel > 300m, smallLevel.ToString());
        Assert.True(bigLevel > smallLevel * 5, $"{smallLevel} {bigLevel}");

        var shared = new AutopilotWorld();
        shared.AddRaw(world.Proposals.Records[small.ProposalId!]);
        ProposalItem item = Assert.Single(
            (await shared.Service(Now).GetSnapshotAsync(default)).Proposals);
        Assert.Contains("Measured on 10 days of this resource's own history (Bytes; ", item.Evidence);
        Assert.Contains(" checks had data)", item.Evidence);
        Assert.Contains("The level is 1.5 times the 99th percentile", item.Evidence);
        Assert.Contains("which were not used to choose the level", item.Evidence);
        Assert.Contains("Size or tier this was made for: sku.name = Standard_LRS.", item.Evidence);
        Assert.Contains(smallLevel.ToString("0.####", System.Globalization.CultureInfo.InvariantCulture), item.Condition);
    }

    [Fact]
    public async Task AMeasuredLevelWithoutEnoughHistoryIsNotGuessedButAFixedOneStillIs()
    {
        var measured = new BrainWorld { Series = _ => null };
        measured.Model.Answer = _ => Wrap(
            Signal("Egress", "Total", "GreaterThan", 0, "PT15M", "PT15M", 3, form: "baseline", statistic: "p99", factor: 1.5m));
        measured.AddResource("storage-one");
        var fixedLevel = new BrainWorld { Series = _ => null };
        fixedLevel.AddResource("storage-one");

        AssessmentResult none = await measured.AssessAsync("storage-one");
        AssessmentResult untested = await fixedLevel.AssessAsync("storage-one");

        Assert.Equal(AssessmentOutcome.NoViableSignal, none.Outcome);
        Assert.Empty(measured.Proposals.Records);
        Assert.Equal(AssessmentOutcome.Proposed, untested.Outcome);
    }

    [Fact]
    public async Task TheResourceGraphIsAskedForTheShapeOfOneResourceAndNothingElseIsKept()
    {
        string? url = null;
        string? body = null;
        HttpArmReader reader = Arm(
            new StubHandler(request =>
            {
                url = request.RequestUri!.ToString();
                body = request.Content!.ReadAsStringAsync().Result;
                return Json(
                    "{\"data\":[{\"sku\":{\"name\":\"Standard_LRS\"},\"kind\":\"StorageV2\"," +
                    "\"properties\":{\"accessTier\":\"Hot\",\"primaryEndpoints\":{\"blob\":\"x\"}}}]}");
            }));

        IReadOnlyDictionary<string, string>? shape = await reader.GetResourceShapeAsync(
            RuntimeFixtures.ResourceId,
            default);

        Assert.Contains("/providers/Microsoft.ResourceGraph/resources?api-version=2022-10-01", url);
        using JsonDocument sent = JsonDocument.Parse(body!);
        Assert.Equal(
            RuntimeFixtures.SubscriptionId,
            sent.RootElement.GetProperty("subscriptions")[0].GetString());
        string query = sent.RootElement.GetProperty("query").GetString()!;
        Assert.Contains(RuntimeFixtures.ResourceId, query);
        Assert.Contains("project sku, kind, properties", query);
        Assert.Equal(
            ["kind", "properties.accessTier", "sku.name"],
            shape!.Keys.ToArray());

        HttpArmReader empty = Arm(new StubHandler(_ => Json("{\"data\":[]}")));
        HttpArmReader refused = Arm(
            new StubHandler(_ => new HttpResponseMessage(HttpStatusCode.Forbidden)));
        HttpArmReader throttled = Arm(
            new StubHandler(_ => new HttpResponseMessage(HttpStatusCode.TooManyRequests)));

        Assert.Null(await empty.GetResourceShapeAsync(RuntimeFixtures.ResourceId, default));
        Assert.Null(await refused.GetResourceShapeAsync(RuntimeFixtures.ResourceId, default));
        await Assert.ThrowsAsync<DependencyUnavailableException>(
            () => throttled.GetResourceShapeAsync(RuntimeFixtures.ResourceId, default));
        await Assert.ThrowsAsync<ArgumentException>(
            () => empty.GetResourceShapeAsync("/subscriptions/x", default));
    }

    [Fact]
    public void AssessmentMessagesAreParsedStrictly()
    {
        string id = RuntimeFixtures.ResourceId;
        string good = AssessmentMessage.For("upsert", id, "event", "event-1").ToJson();

        Assert.NotNull(AssessmentMessageParser.Parse(good));
        Assert.Null(AssessmentMessageParser.Parse("{}"));
        Assert.Null(AssessmentMessageParser.Parse("nope"));
        Assert.Null(AssessmentMessageParser.Parse(good.Replace("upsert", "delete")));
        Assert.Null(AssessmentMessageParser.Parse(good.Replace("event\"", "other\"")));
        Assert.Null(AssessmentMessageParser.Parse(good.Replace("/providers/", "/x/")));
        Assert.Null(
            AssessmentMessageParser.Parse(
                good.TrimEnd('}') + ",\"extra\":1}"));
    }

    [Fact]
    public void EveryResourceEventAlsoAsksForAnAssessment()
    {
        var function = new BrainFunction(
            new HeraldEventParser(),
            TestOptions(),
            NullLogger<BrainFunction>.Instance);

        BrainOutputs changed = function.Run(RuntimeFixtures.HeraldChangedEvent());
        BrainOutputs rejected = function.Run("not json");

        Assert.NotNull(changed.Candidate);
        AssessmentMessage message = AssessmentMessageParser.Parse(changed.Assessment!)!;
        Assert.Equal("upsert", message.Operation);
        Assert.Equal(RuntimeFixtures.ResourceId, message.AzureResourceId);
        Assert.Equal("event-0001", message.SourceEventId);
        Assert.Null(rejected.Candidate);
        Assert.Null(rejected.Assessment);
    }

    [Fact]
    public async Task WithoutSettingsNoAssessmentIsAskedForAndAnyThatArrivesIsRetried()
    {
        BrainOptions unconfigured = BrainOptions.FromConfiguration(
            Config(new Dictionary<string, string?>()));
        var function = new BrainFunction(
            new HeraldEventParser(),
            unconfigured,
            NullLogger<BrainFunction>.Instance);
        var assess = new BrainAssessFunctions(
            new NoServices(),
            unconfigured,
            NullLogger<BrainAssessFunctions>.Instance);

        BrainOutputs changed = function.Run(RuntimeFixtures.HeraldChangedEvent());

        Assert.NotNull(changed.Candidate);
        Assert.Null(changed.Assessment);
        await Assert.ThrowsAsync<InvalidOperationException>(
            () => assess.Assess("{}", default));
    }

    [Fact]
    public async Task ResourcesWithLittleHistoryStillGetAnUntestedProposal()
    {
        var world = new BrainWorld { Series = _ => null };
        world.AddResource("storage-one");

        AssessmentResult result = await world.AssessAsync("storage-one");

        Assert.Equal(AssessmentOutcome.Proposed, result.Outcome);
        var shared = new AutopilotWorld();
        shared.AddRaw(world.Proposals.Records.Values.Single());
        ProposalItem item = Assert.Single(
            (await shared.Service(Now).GetSnapshotAsync(default)).Proposals);
        Assert.Contains("too little metric history", item.Evidence);
    }

    [Fact]
    public async Task ModelRequestCarriesOnlyTheCatalogAndAStrictSchema()
    {
        string? body = null;
        string? url = null;
        var handler = new StubHandler(request =>
        {
            url = request.RequestUri!.ToString();
            body = request.Content!.ReadAsStringAsync().Result;
            return Json(
                JsonSerializer.Serialize(
                    new
                    {
                        choices = new[]
                        {
                            new
                            {
                                finish_reason = "stop",
                                message = new { content = "{\"signals\":[]}" },
                            },
                        },
                    }));
        });
        AzureOpenAiModelClient client = Model(handler);

        string answer = await client.CompleteAsync(
            new ModelRequest("sys", "user", "monitoring_knowledge", KnowledgeSchema.Json, 100),
            default);

        Assert.Equal("{\"signals\":[]}", answer);
        Assert.Contains("/openai/deployments/gpt-6-luna/chat/completions", url);
        Assert.Contains("api-version=2025-04-01-preview", url);
        using JsonDocument sent = JsonDocument.Parse(body!);
        JsonElement format = sent.RootElement.GetProperty("response_format");
        Assert.Equal("json_schema", format.GetProperty("type").GetString());
        Assert.True(format.GetProperty("json_schema").GetProperty("strict").GetBoolean());
        Assert.Equal(100, sent.RootElement.GetProperty("max_completion_tokens").GetInt32());
        Assert.Equal(2, sent.RootElement.GetProperty("messages").GetArrayLength());
    }

    [Theory]
    [InlineData(HttpStatusCode.TooManyRequests, typeof(DependencyUnavailableException))]
    [InlineData(HttpStatusCode.InternalServerError, typeof(DependencyUnavailableException))]
    [InlineData(HttpStatusCode.Forbidden, typeof(DependencyUnavailableException))]
    [InlineData(HttpStatusCode.BadRequest, typeof(ModelRefusedException))]
    public async Task ModelErrorsAreRetriedOrRefusedAsAppropriate(
        HttpStatusCode status,
        Type expected)
    {
        AzureOpenAiModelClient client = Model(
            new StubHandler(_ => new HttpResponseMessage(status)));

        Exception error = await Assert.ThrowsAnyAsync<Exception>(
            () => client.CompleteAsync(
                new ModelRequest("s", "u", "n", "{}", 10),
                default));

        Assert.IsType(expected, error);
    }

    [Fact]
    public async Task AnAnswerThatWasCutShortIsRefused()
    {
        AzureOpenAiModelClient client = Model(
            new StubHandler(_ => Json(
                "{\"choices\":[{\"finish_reason\":\"length\"," +
                "\"message\":{\"content\":\"{\"}}]}")));

        await Assert.ThrowsAsync<ModelRefusedException>(
            () => client.CompleteAsync(
                new ModelRequest("s", "u", "n", "{}", 10),
                default));
    }

    [Fact]
    public async Task ArmReaderParsesListingsDefinitionsAndSeries()
    {
        var urls = new List<string>();
        var handler = new StubHandler(request =>
        {
            string url = request.RequestUri!.ToString();
            urls.Add(url);
            if (url.Contains("/resources?"))
            {
                return url.Contains("page=2")
                    ? Json(
                        "{\"value\":[{\"id\":\"" + RuntimeFixtures.ResourceId.Replace("storage-one", "storage-two") +
                        "\",\"type\":\"" + StorageType + "\"}]}")
                    : Json(
                        "{\"value\":[{\"id\":\"" + RuntimeFixtures.ResourceId + "\",\"type\":\"" +
                        StorageType + "\"},{\"id\":\"junk\",\"type\":\"x\"}],\"nextLink\":\"" +
                        ArmBase() + RuntimeFixtures.ResourceGroupId + "/resources?page=2\"}");
            }

            if (url.Contains("metricDefinitions"))
            {
                return Json(
                    "{\"value\":[{\"name\":{\"value\":\"Availability\"},\"namespace\":\"" + StorageType +
                    "\",\"unit\":\"Percent\",\"supportedAggregationTypes\":[\"None\",\"Average\"]," +
                    "\"metricAvailabilities\":[{\"timeGrain\":\"PT1H\"},{\"timeGrain\":\"PT1M\"}]," +
                    "\"dimensions\":[{\"value\":\"ApiName\"}],\"isDimensionRequired\":false},{\"name\":{}}]}");
            }

            return Json(
                "{\"value\":[{\"timeseries\":[{\"data\":[{\"timeStamp\":\"2026-12-20T09:00:00Z\"," +
                "\"average\":99.5},{\"timeStamp\":\"2026-12-20T09:05:00Z\"}]}]}]}");
        });
        HttpArmReader reader = Arm(handler);

        IReadOnlyList<ArmResource> resources = await reader.ListResourcesAsync(
            RuntimeFixtures.ResourceGroupId,
            default);
        IReadOnlyList<MetricDefinition> definitions =
            await reader.GetMetricDefinitionsAsync(RuntimeFixtures.ResourceId, default);
        IReadOnlyList<MetricPoint> points = await reader.GetMetricAsync(
            RuntimeFixtures.ResourceId,
            StorageType,
            "Availability",
            "Average",
            Now - TimeSpan.FromHours(24),
            Now,
            TimeSpan.FromMinutes(5),
            default);

        Assert.Equal(2, resources.Count);
        MetricDefinition definition = Assert.Single(definitions);
        Assert.Equal("PT1M", definition.SmallestGrain);
        Assert.Equal(["ApiName"], definition.Dimensions);
        Assert.Equal(2, points.Count);
        Assert.Equal(99.5, points[0].Value);
        Assert.Null(points[1].Value);
        Assert.Contains(urls, url => url.Contains("interval=PT5M"));
        Assert.Contains(urls, url => url.Contains("metricnamespace=Microsoft.Storage%2FstorageAccounts"));
    }

    [Fact]
    public async Task ArmReaderTreatsMissingResourcesAsEmptyAndFailuresAsRetryable()
    {
        HttpArmReader missing = Arm(
            new StubHandler(_ => new HttpResponseMessage(HttpStatusCode.NotFound)));
        HttpArmReader throttled = Arm(
            new StubHandler(_ => new HttpResponseMessage(HttpStatusCode.TooManyRequests)));

        Assert.Empty(
            await missing.GetMetricDefinitionsAsync(RuntimeFixtures.ResourceId, default));
        await Assert.ThrowsAsync<DependencyUnavailableException>(
            () => throttled.GetMetricDefinitionsAsync(RuntimeFixtures.ResourceId, default));
        await Assert.ThrowsAsync<ArgumentException>(
            () => missing.GetMetricDefinitionsAsync("/subscriptions/x", default));
    }

    [Fact]
    public void OptionsAcceptOnlyWellFormedDeploymentSettings()
    {
        BrainOptions good = BrainOptions.FromConfiguration(Config(Valid()));
        Dictionary<string, string?> bad = Valid();
        bad["Brain:ArmEndpoint"] = "http://management.azure.com";
        bad["Brain:ModelEndpoint"] = "https://evil.example.test/";
        bad["Brain:ModelCallsPerDay"] = "100000";
        bad["Brain:ProposalHours"] = "72";

        Assert.True(good.Configured);
        Assert.Equal(60, good.ModelCallsPerDay);
        BrainOptions rejected = BrainOptions.FromConfiguration(Config(bad));
        Assert.False(rejected.Configured);
        Assert.Equal(BrainOptions.DefaultModelCallsPerDay, rejected.ModelCallsPerDay);
        Assert.Equal(24, rejected.ProposalHours);
        Assert.True(good.IsEnrolled(RuntimeFixtures.ResourceId));
        Assert.False(good.IsEnrolled(RuntimeFixtures.ResourceId.Replace("rg-augur", "rg-other")));
    }

    private static Dictionary<string, string?> Valid()
    {
        return new Dictionary<string, string?>
        {
            ["Brain:ArmEndpoint"] = ArmBase(),
            ["Brain:ArmScope"] = ArmBase() + "/.default",
            ["Brain:ModelEndpoint"] =
                string.Concat("https://", "aif-test", ".cognitiveservices.azure.com/"),
            ["Brain:ModelScope"] =
                string.Concat("https://", "cognitiveservices.azure.com", "/.default"),
            ["Brain:ModelDeployment"] = "gpt-6-luna",
            ["Brain:ModelApiVersion"] = "2025-04-01-preview",
            ["Brain:EnrolledResourceGroupIds"] = RuntimeFixtures.ResourceGroupId,
            ["Brain:RulesResourceGroupId"] = ProposalFixture.RulesGroup,
            ["Brain:DecisionsBlobServiceUri"] =
                string.Concat("https://", "stconsoletest", ".blob.core.windows.net/"),
        };
    }

    private static IConfiguration Config(
        Dictionary<string, string?> values)
    {
        return new ConfigurationBuilder()
            .AddInMemoryCollection(values)
            .Build();
    }

    private static string ArmBase()
    {
        return string.Concat("https://", "management", ".azure.com");
    }

    private static BrainOptions TestOptions(int callsPerDay = 60)
    {
        Dictionary<string, string?> values = Valid();
        values["Brain:ModelCallsPerDay"] = callsPerDay.ToString();
        return BrainOptions.FromConfiguration(Config(values));
    }

    private static HttpArmReader Arm(StubHandler handler)
    {
        return new HttpArmReader(
            new HttpClient(handler),
            new StubCredential(),
            TestOptions());
    }

    private static AzureOpenAiModelClient Model(StubHandler handler)
    {
        return new AzureOpenAiModelClient(
            new HttpClient(handler),
            new StubCredential(),
            TestOptions());
    }

    private static HttpResponseMessage Json(string body)
    {
        return new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(body, Encoding.UTF8, "application/json"),
        };
    }

    private static MetricDefinition Definition(
        string name,
        string unit = "Count",
        string[]? aggregations = null,
        bool dimensionRequired = false,
        string grain = "PT1M")
    {
        return new MetricDefinition(
            name,
            StorageType,
            unit,
            aggregations ?? ["Average", "Total"],
            grain,
            [],
            dimensionRequired);
    }

    private static SignalCatalog Catalog()
    {
        return SignalCatalog.Build(
            StorageType,
            [
                Definition("Availability", unit: "Percent", aggregations: ["Average"]),
                Definition("Transactions", aggregations: ["Total"]),
            ]);
    }

    private static string Signal(
        string metric,
        string aggregation,
        string comparison,
        decimal threshold,
        string frequency,
        string window,
        int severity = 2,
        bool extra = false,
        string form = "fixed",
        string statistic = "none",
        decimal factor = 0)
    {
        return "{\"metricName\":\"" + metric + "\",\"timeAggregation\":\"" + aggregation +
            "\",\"operator\":\"" + comparison + "\",\"thresholdForm\":\"" + form +
            "\",\"threshold\":" +
            threshold.ToString(System.Globalization.CultureInfo.InvariantCulture) +
            ",\"statistic\":\"" + statistic + "\",\"factor\":" +
            factor.ToString(System.Globalization.CultureInfo.InvariantCulture) +
            ",\"evaluationFrequency\":\"" + frequency + "\",\"windowSize\":\"" + window +
            "\",\"severity\":" + severity + ",\"rationale\":\"Watches it.\"" +
            (extra ? ",\"note\":1" : string.Empty) + "}";
    }

    private static string Wrap(params string[] signals)
    {
        return "{\"signals\":[" + string.Join(",", signals) + "]}";
    }

    private static MetricPoint[] Series(
        DateTimeOffset start,
        DateTimeOffset end,
        Func<int, double> value)
    {
        var points = new List<MetricPoint>();
        int index = 0;
        for (DateTimeOffset at = start; at <= end; at += TimeSpan.FromMinutes(5))
        {
            points.Add(new MetricPoint(at, value(index++)));
        }

        return points.ToArray();
    }

    private sealed class NoServices : IServiceProvider
    {
        public object? GetService(Type serviceType)
        {
            return null;
        }
    }

    private sealed class StubCredential : TokenCredential
    {
        public override AccessToken GetToken(
            TokenRequestContext requestContext,
            CancellationToken cancellationToken)
        {
            return new AccessToken("token", DateTimeOffset.UtcNow.AddHours(1));
        }

        public override ValueTask<AccessToken> GetTokenAsync(
            TokenRequestContext requestContext,
            CancellationToken cancellationToken)
        {
            return ValueTask.FromResult(GetToken(requestContext, cancellationToken));
        }
    }

    private sealed class StubHandler(
        Func<HttpRequestMessage, HttpResponseMessage> respond)
        : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            return Task.FromResult(respond(request));
        }
    }

    private sealed class CapturingSummaryStore : ILearningSummaryStore
    {
        public LearningSummary? Last { get; private set; }

        public bool Fail { get; init; }

        public Exception? Throw { get; init; }

        public Task PutAsync(
            LearningSummary summary,
            CancellationToken cancellationToken)
        {
            if (Throw is not null)
            {
                throw Throw;
            }

            if (Fail)
            {
                throw new Azure.RequestFailedException(503, "unavailable");
            }

            Last = summary;
            return Task.CompletedTask;
        }
    }

    private sealed class BrainWorld
    {
        private readonly BrainOptions options;

        public BrainWorld(int callsPerDay = 60)
        {
            options = TestOptions(callsPerDay);
            Arm = new FakeArm(this);
            Model = new FakeModel();
            Store = new MemoryKnowledgeStore(options);
        }

        public Func<int, double?> Series { get; init; } = _ => 100;

        // What a resource's own history looks like, by the name of the
        // resource. Resources without an entry use Series.
        public Dictionary<string, Func<int, double?>> SeriesByName { get; } = [];

        public bool NoDefinitions { get; init; }

        public FakeArm Arm { get; }

        public FakeModel Model { get; }

        public MemoryKnowledgeStore Store { get; }

        public MemoryProposalStore Proposals { get; } = new();

        public CountingPublisher Publisher { get; } = new();

        public MemoryRuleLedger Ledger { get; } = new();

        public Dictionary<string, string> Types { get; } = [];

        // The metric namespace Azure names for a type (by the type in lower
        // case), whatever the casing of the resource id that asked for it.
        public Dictionary<string, string> Namespaces { get; } = [];

        // The redacted shape Azure gives for a resource, by its name. A
        // resource without one is unclassified.
        public Dictionary<string, IReadOnlyDictionary<string, string>> Shapes { get; } = [];

        public string IdOf(string name)
        {
            return RuntimeFixtures.ResourceId.Replace(
                "Microsoft.Storage/storageAccounts/storage-one",
                $"{(Types.GetValueOrDefault(name, StorageType))}/{name}");
        }

        public void AddResource(string name, string type = StorageType)
        {
            Types[name] = type;
            Arm.Resources.Add(new ArmResource(IdOf(name), type, name));
        }

        public Task<AssessmentResult> AssessAsync(string name)
        {
            return Service().AssessAsync(
                AssessmentMessage.For("upsert", IdOf(name), "event", "event-1"),
                default);
        }

        public AssessmentService Service()
        {
            var clock = new FixedTimeProvider(Now);
            return new AssessmentService(
                Arm,
                Ledger,
                Proposals,
                new ClassService(
                    Arm,
                    Store,
                    Model,
                    Store,
                    options,
                    clock,
                    NullLogger<ClassService>.Instance,
                    Publisher),
                new KnowledgeService(
                    Model,
                    Store,
                    Store,
                    options,
                    clock,
                    NullLogger<KnowledgeService>.Instance,
                    Publisher),
                new Backtester(Arm, clock),
                new ProposalFactory(options),
                options,
                clock,
                NullLogger<AssessmentService>.Instance);
        }

        public ReconcileService Reconcile()
        {
            return new ReconcileService(
                Arm,
                Ledger,
                Proposals,
                options,
                new FixedTimeProvider(Now));
        }

        public sealed class FakeArm(BrainWorld world) : IArmReader
        {
            public List<ArmResource> Resources { get; } = [];

            public int Calls { get; private set; }

            public Task<IReadOnlyList<ArmResource>> ListResourcesAsync(
                string resourceGroupId,
                CancellationToken cancellationToken)
            {
                Calls++;
                return Task.FromResult<IReadOnlyList<ArmResource>>(
                    Resources.Where(
                            resource => ArmIdentifiers.Same(
                                ArmIdentifiers.GroupOf(resource.Id),
                                resourceGroupId))
                        .ToArray());
            }

            public Task<IReadOnlyDictionary<string, string>?> GetResourceShapeAsync(
                string resourceId,
                CancellationToken cancellationToken)
            {
                Calls++;
                return Task.FromResult(
                    world.Shapes.GetValueOrDefault(
                        ArmIdentifiers.NameOf(resourceId)));
            }

            public Task<IReadOnlyList<MetricDefinition>> GetMetricDefinitionsAsync(
                string resourceId,
                CancellationToken cancellationToken)
            {
                Calls++;
                string type = ArmIdentifiers.TypeOf(resourceId);
                string metricNamespace = world.Namespaces.GetValueOrDefault(
                    type.ToLowerInvariant(),
                    type);
                IReadOnlyList<MetricDefinition> result = world.NoDefinitions
                    ? []
                    :
                    [
                        new MetricDefinition(
                            "Availability",
                            metricNamespace,
                            "Percent",
                            ["Average", "Minimum"],
                            "PT1M",
                            [],
                            false),
                        new MetricDefinition(
                            "Transactions",
                            metricNamespace,
                            "Count",
                            ["Total"],
                            "PT1M",
                            [],
                            false),
                        new MetricDefinition(
                            "Egress",
                            metricNamespace,
                            "Bytes",
                            ["Total", "Average"],
                            "PT1M",
                            [],
                            false),
                    ];
                return Task.FromResult(result);
            }

            public Task<IReadOnlyList<MetricPoint>> GetMetricAsync(
                string resourceId,
                string metricNamespace,
                string metricName,
                string aggregation,
                DateTimeOffset start,
                DateTimeOffset end,
                TimeSpan grain,
                CancellationToken cancellationToken)
            {
                Calls++;
                Func<int, double?> series = world.SeriesByName.GetValueOrDefault(
                    ArmIdentifiers.NameOf(resourceId),
                    world.Series);
                var points = new List<MetricPoint>();
                int index = 0;
                for (DateTimeOffset at = start; at <= end; at += grain)
                {
                    points.Add(new MetricPoint(at, series(index++)));
                }

                return Task.FromResult<IReadOnlyList<MetricPoint>>(points);
            }
        }

        public sealed class FakeModel : IModelClient
        {
            private readonly object gate = new();

            public int Calls { get; private set; }

            public int ClassCalls { get; private set; }

            public bool Refuse { get; set; }

            public bool RefuseClasses { get; set; }

            public bool Unavailable { get; set; }

            // How long an answer takes, so that instances can overlap.
            public TimeSpan Delay { get; set; }

            public string LastUser { get; private set; } = string.Empty;

            public string LastClassUser { get; private set; } = string.Empty;

            // The properties the model would choose for a type.
            public string[] ClassPaths { get; set; } = [];

            // What the model answers about a class: the signals as JSON.
            public Func<string, string>? Answer { get; set; }

            public async Task<string> CompleteAsync(
                ModelRequest request,
                CancellationToken cancellationToken)
            {
                if (Unavailable)
                {
                    throw new DependencyUnavailableException("down");
                }

                bool classes = request.SchemaName == ClassFactSchema.Name;
                lock (gate)
                {
                    if (classes)
                    {
                        ClassCalls++;
                        LastClassUser = request.User;
                    }
                    else
                    {
                        Calls++;
                        LastUser = request.User;
                    }
                }

                if (Delay > TimeSpan.Zero)
                {
                    await Task.Delay(Delay, cancellationToken);
                }

                if (classes)
                {
                    if (RefuseClasses)
                    {
                        throw new ModelRefusedException("blocked");
                    }

                    return JsonSerializer.Serialize(new { paths = ClassPaths });
                }

                if (Refuse)
                {
                    throw new ModelRefusedException("blocked");
                }

                return Answer is null
                    ? Wrap(
                        Signal("Availability", "Average", "LessThan", 99, "PT5M", "PT15M"),
                        Signal("Transactions", "Total", "LessThanOrEqual", 0, "PT5M", "PT15M", 3))
                    : Answer(request.User);
            }
        }

        public sealed class CountingPublisher : ILearningSummaryPublisher
        {
            public int Calls { get; private set; }

            public Task RefreshAsync(CancellationToken cancellationToken)
            {
                Calls++;
                return Task.CompletedTask;
            }
        }

        public sealed class MemoryKnowledgeStore(BrainOptions options)
            : IKnowledgeStore, IClassStore, IModelBudget, ILearningSource
        {
            private readonly System.Collections.Concurrent.ConcurrentDictionary<string, KnowledgeRecord> records = [];
            private readonly System.Collections.Concurrent.ConcurrentDictionary<string, ClassProjection> projections = [];
            private readonly System.Collections.Concurrent.ConcurrentDictionary<string, SemaphoreSlim> locks = [];
            private int used;

            public IReadOnlyCollection<KnowledgeRecord> Records => records.Values.ToArray();

            public System.Collections.Concurrent.ConcurrentDictionary<string, ClassProjection> Projections => projections;

            public Task<LearningListing<KnowledgeRecord>> ListRecordsAsync(
                int limit,
                CancellationToken cancellationToken)
            {
                return Task.FromResult(
                    new LearningListing<KnowledgeRecord>(
                        records.Values.Take(limit).ToArray(),
                        records.Count > limit));
            }

            public Task<LearningListing<ClassProjection>> ListProjectionsAsync(
                int limit,
                CancellationToken cancellationToken)
            {
                return Task.FromResult(
                    new LearningListing<ClassProjection>(
                        projections.Values.Take(limit).ToArray(),
                        projections.Count > limit));
            }

            public Task<int> CallsOnAsync(
                DateTimeOffset day,
                CancellationToken cancellationToken)
            {
                return Task.FromResult(Volatile.Read(ref used));
            }

            public Task<KnowledgeRecord?> GetAsync(
                string id,
                CancellationToken cancellationToken)
            {
                return Task.FromResult(records.GetValueOrDefault(id));
            }

            public Task PutAsync(
                KnowledgeRecord record,
                CancellationToken cancellationToken)
            {
                records.TryAdd(record.Id, record);
                return Task.CompletedTask;
            }

            public Task<int> CountAsync(
                string classPrefix,
                CancellationToken cancellationToken)
            {
                return Task.FromResult(
                    records.Keys.Count(
                        id => id.StartsWith(
                            $"knowledge-{classPrefix}-",
                            StringComparison.Ordinal)));
            }

            public Task<ClassProjection?> GetProjectionAsync(
                string id,
                CancellationToken cancellationToken)
            {
                return Task.FromResult(projections.GetValueOrDefault(id));
            }

            public Task<ClassProjection> PutProjectionAsync(
                ClassProjection projection,
                CancellationToken cancellationToken)
            {
                if (projections.TryGetValue(projection.Id, out ClassProjection? existing)
                    && !existing.Refused)
                {
                    return Task.FromResult(existing);
                }

                projections[projection.Id] = projection;
                return Task.FromResult(projection);
            }

            public Task<bool> TryTakeAsync(
                DateTimeOffset now,
                CancellationToken cancellationToken)
            {
                return Task.FromResult(
                    Interlocked.Increment(ref used) <= options.ModelCallsPerDay);
            }

            public async Task<IAsyncDisposable?> HoldAsync(
                string name,
                CancellationToken cancellationToken)
            {
                SemaphoreSlim gate = locks.GetOrAdd(name, _ => new SemaphoreSlim(1, 1));
                return await gate.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken)
                    ? new Release(gate)
                    : null;
            }

            private sealed class Release(SemaphoreSlim gate) : IAsyncDisposable
            {
                public ValueTask DisposeAsync()
                {
                    gate.Release();
                    return ValueTask.CompletedTask;
                }
            }
        }

        public sealed class MemoryProposalStore : IProposalStore
        {
            private readonly Dictionary<string, ProposalPointer> pointers = [];

            public Dictionary<string, byte[]> Records { get; } = [];

            public Dictionary<string, AssessmentRecord> Assessments { get; } = [];

            public Task<bool> CreateAsync(
                string proposalId,
                ReadOnlyMemory<byte> content,
                CancellationToken cancellationToken)
            {
                return Task.FromResult(
                    Records.TryAdd(proposalId, content.ToArray()));
            }

            public Task DeleteAsync(
                string proposalId,
                CancellationToken cancellationToken)
            {
                Records.Remove(proposalId);
                return Task.CompletedTask;
            }

            public Task<ProposalPointer?> GetPointerAsync(
                string targetKey,
                string kind,
                CancellationToken cancellationToken)
            {
                return Task.FromResult(
                    pointers.GetValueOrDefault($"{targetKey}-{kind}"));
            }

            public Task<bool> TryClaimAsync(
                string targetKey,
                string kind,
                ProposalPointer pointer,
                DateTimeOffset now,
                CancellationToken cancellationToken)
            {
                string key = $"{targetKey}-{kind}";
                if (pointers.TryGetValue(key, out ProposalPointer? current)
                    && DateTimeOffset.Parse(current.ExpiresAt) > now)
                {
                    return Task.FromResult(false);
                }

                pointers[key] = pointer;
                return Task.FromResult(true);
            }

            public Task<AssessmentRecord?> GetAssessmentAsync(
                string targetKey,
                CancellationToken cancellationToken)
            {
                return Task.FromResult(Assessments.GetValueOrDefault(targetKey));
            }

            public Task PutAssessmentAsync(
                string targetKey,
                AssessmentRecord record,
                CancellationToken cancellationToken)
            {
                Assessments[targetKey] = record;
                return Task.CompletedTask;
            }
        }

        public sealed class MemoryRuleLedger : IRuleLedger
        {
            public Dictionary<string, ActiveRule> Active { get; } = [];

            public Task<ActiveRule?> GetActiveAsync(
                string targetKey,
                CancellationToken cancellationToken)
            {
                return Task.FromResult(Active.GetValueOrDefault(targetKey));
            }

            public Task<IReadOnlyList<ActiveRule>> ListActiveAsync(
                CancellationToken cancellationToken)
            {
                return Task.FromResult<IReadOnlyList<ActiveRule>>(
                    Active.Values.ToArray());
            }
        }
    }
}
