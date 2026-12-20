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
                Wrap(Signal("Capacity", "Average", "GreaterThan", 5, "PT5M", "PT15M")),
                catalog));
        Assert.Single(
            KnowledgeValidator.Validate(
                Wrap(Signal("Capacity", "Average", "GreaterThan", 5, "PT1H", "PT1H")),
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
        Assert.Contains("0 times in", item.Evidence);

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
        bool extra = false)
    {
        return "{\"metricName\":\"" + metric + "\",\"timeAggregation\":\"" + aggregation +
            "\",\"operator\":\"" + comparison + "\",\"threshold\":" +
            threshold.ToString(System.Globalization.CultureInfo.InvariantCulture) +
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

        public bool NoDefinitions { get; init; }

        public FakeArm Arm { get; }

        public FakeModel Model { get; }

        public MemoryKnowledgeStore Store { get; }

        public MemoryProposalStore Proposals { get; } = new();

        public MemoryRuleLedger Ledger { get; } = new();

        public Dictionary<string, string> Types { get; } = [];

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
                new KnowledgeService(
                    Model,
                    Store,
                    Store,
                    options,
                    clock,
                    NullLogger<KnowledgeService>.Instance),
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

            public Task<IReadOnlyList<MetricDefinition>> GetMetricDefinitionsAsync(
                string resourceId,
                CancellationToken cancellationToken)
            {
                Calls++;
                string type = ArmIdentifiers.TypeOf(resourceId);
                IReadOnlyList<MetricDefinition> result = world.NoDefinitions
                    ? []
                    :
                    [
                        new MetricDefinition(
                            "Availability",
                            type,
                            "Percent",
                            ["Average", "Minimum"],
                            "PT1M",
                            [],
                            false),
                        new MetricDefinition(
                            "Transactions",
                            type,
                            "Count",
                            ["Total"],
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
                var points = new List<MetricPoint>();
                int index = 0;
                for (DateTimeOffset at = start; at <= end; at += grain)
                {
                    points.Add(new MetricPoint(at, world.Series(index++)));
                }

                return Task.FromResult<IReadOnlyList<MetricPoint>>(points);
            }
        }

        public sealed class FakeModel : IModelClient
        {
            public int Calls { get; private set; }

            public bool Refuse { get; set; }

            public bool Unavailable { get; set; }

            public string LastUser { get; private set; } = string.Empty;

            public Task<string> CompleteAsync(
                ModelRequest request,
                CancellationToken cancellationToken)
            {
                if (Unavailable)
                {
                    throw new DependencyUnavailableException("down");
                }

                Calls++;
                LastUser = request.User;
                if (Refuse)
                {
                    throw new ModelRefusedException("blocked");
                }

                return Task.FromResult(
                    Wrap(
                        Signal("Availability", "Average", "LessThan", 99, "PT5M", "PT15M"),
                        Signal("Transactions", "Total", "LessThan", 1, "PT5M", "PT15M", 3)));
            }
        }

        public sealed class MemoryKnowledgeStore(BrainOptions options)
            : IKnowledgeStore, IModelBudget
        {
            private readonly Dictionary<string, KnowledgeRecord> records = [];
            private int used;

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

            public Task<bool> TryTakeAsync(
                DateTimeOffset now,
                CancellationToken cancellationToken)
            {
                if (used >= options.ModelCallsPerDay)
                {
                    return Task.FromResult(false);
                }

                used++;
                return Task.FromResult(true);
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
