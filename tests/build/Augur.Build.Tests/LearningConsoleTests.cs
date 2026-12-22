using System.Text;
using System.Text.Json;
using Augur.Brain;
using Augur.OperatorConsole;
using Azure;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace Augur.Build.Tests;

public sealed class LearningConsoleTests
{
    private static readonly DateTimeOffset Now =
        DateTimeOffset.Parse("2026-12-22T10:00:00Z");

    [Fact]
    public void ASummaryThatBrainPublishedIsReadByTheConsoleFieldForField()
    {
        var cpu = new KnowledgeSignal(
            "CpuPercentage",
            "Microsoft.Web/serverfarms",
            "Average",
            "GreaterThan",
            90,
            "PT5M",
            "PT1M",
            2,
            "CPU saturation is the clearest sign of a struggling plan.",
            ThresholdForms.Fixed,
            "none",
            0);
        var errors = new KnowledgeSignal(
            "Http5xx",
            "Microsoft.Web/serverfarms",
            "Total",
            "GreaterThan",
            0,
            "PT15M",
            "PT5M",
            1,
            "Errors rise first.",
            ThresholdForms.Baseline,
            "p95",
            2.5m);
        LearningSummary published = LearningSummaryBuilder.Build(
            [
                new KnowledgeRecord(
                    KnowledgeSchema.RecordSchema,
                    "knowledge",
                    "knowledge-id",
                    "Microsoft.Web/serverFarms",
                    "catalog",
                    "3",
                    "a-model",
                    "2026-12-21T18:23:33Z",
                    [cpu, errors],
                    "sku.name=P1v3",
                    [new ClassFact("sku.name", "P1v3")]),
            ],
            [
                new ClassProjection(
                    1,
                    "class_projection",
                    "projection-id",
                    "Microsoft.Web/serverFarms",
                    "3",
                    "a-model",
                    "2026-12-21T18:23:30Z",
                    ["sku.name", "sku.tier"]),
            ],
            new LearningBudget("2026-12-22", 12, 60),
            truncated: false,
            Now);

        LearnedView? read = LearnedViewParser.TryParse(
            JsonSerializer.SerializeToUtf8Bytes(
                published,
                RuntimeJsonOptions.Web));

        Assert.NotNull(read);
        Assert.Equal(Now, read!.AsOf);
        Assert.Equal(new ModelUse("2026-12-22", 12, 60), read.ModelCalls);
        Assert.False(read.Truncated);
        LearnedType type = Assert.Single(read.Types);
        Assert.Equal("Microsoft.Web/serverFarms", type.Type);
        Assert.Equal(["sku.name", "sku.tier"], type.ClassProperties);
        Assert.False(type.ProjectionRefused);
        LearnedClass learned = Assert.Single(type.Classes);
        Assert.Equal(new LearnedFact("sku.name", "P1v3"), Assert.Single(learned.Facts));
        Assert.Equal(DateTimeOffset.Parse("2026-12-21T18:23:33Z"), learned.LearnedAt);
        Assert.Equal(["CpuPercentage", "Http5xx"], learned.Signals.Select(signal => signal.Metric));
        LearnedSignal baseline = learned.Signals[1];
        Assert.Equal("baseline", baseline.Form);
        Assert.Equal("p95", baseline.Statistic);
        Assert.Equal(2.5m, baseline.Factor);
        Assert.Equal("PT15M", baseline.Window);
    }

    [Fact]
    public void AnythingThatIsNotPlainIsDroppedAndAWrongKindOfBlobIsRefused()
    {
        string Blob(string types, string kind = "learning_summary", int version = 1)
        {
            return "{\"schemaVersion\":" + version + ",\"kind\":\"" + kind + "\"," +
                "\"asOf\":\"2026-12-22T09:00:00Z\"," +
                "\"budget\":{\"day\":\"2026-12-22\",\"used\":3,\"limit\":60}," +
                "\"types\":" + types + ",\"truncated\":false}";
        }

        string signal(string metric, string aggregation = "Average", string rationale = "Fine.")
        {
            return "{\"metric\":\"" + metric + "\",\"aggregation\":\"" + aggregation + "\"," +
                "\"operator\":\"GreaterThan\",\"form\":\"fixed\",\"threshold\":90," +
                "\"statistic\":\"none\",\"factor\":0,\"window\":\"PT5M\",\"frequency\":\"PT1M\"," +
                "\"severity\":2,\"rationale\":\"" + rationale + "\"}";
        }

        string hostile = Blob(
            "[{\"type\":\"Microsoft.Web/serverfarms\",\"classProperties\":[\"sku.name\",\"<script>\"]," +
            "\"projectionRefused\":false,\"classes\":[{\"facts\":[{\"path\":\"sku.name\",\"value\":\"P1v3\"}," +
            "{\"path\":\"sku.name\",\"value\":\"<img src=x onerror=alert(1)>\"}]," +
            "\"learnedAt\":\"2026-12-21T18:23:33Z\",\"signals\":[" +
            signal("CpuPercentage", rationale: "Watch <b>CPU</b> & more.") + "," +
            signal("bad metric!") + "," +
            signal("Latency", aggregation: "Median") + "]}," +
            "{},{\"facts\":[]},{\"signals\":[]},42]}," +
            "{\"type\":\"<script>alert(1)</script>\",\"classes\":[]}]");

        LearnedView? read = LearnedViewParser.TryParse(Encoding.UTF8.GetBytes(hostile));

        Assert.NotNull(read);
        LearnedType type = Assert.Single(read!.Types);
        Assert.Equal(["sku.name"], type.ClassProperties);
        // Only the object that carries both lists is a class. An empty one
        // must not read as a class for which the model found nothing to watch.
        LearnedClass learned = Assert.Single(type.Classes);
        Assert.Equal(new LearnedFact("sku.name", "P1v3"), Assert.Single(learned.Facts));
        LearnedSignal only = Assert.Single(learned.Signals);
        Assert.Equal("CpuPercentage", only.Metric);
        Assert.DoesNotContain('<', only.Rationale);
        Assert.DoesNotContain('&', only.Rationale);

        Assert.Null(LearnedViewParser.TryParse(Encoding.UTF8.GetBytes(Blob("[]", kind: "other"))));
        Assert.Null(LearnedViewParser.TryParse(Encoding.UTF8.GetBytes(Blob("[]", version: 2))));
        Assert.Null(LearnedViewParser.TryParse("not json"u8.ToArray()));
        Assert.Null(LearnedViewParser.TryParse(ReadOnlyMemory<byte>.Empty));

        // Valid in every other way, so only the size can be what refuses it.
        byte[] Padded(int length)
        {
            string head = Blob("[]").TrimEnd('}') + ",\"pad\":\"";
            int fill = length - Encoding.UTF8.GetByteCount(head) - 2;
            return Encoding.UTF8.GetBytes(head + new string('x', fill) + "\"}");
        }

        Assert.NotNull(LearnedViewParser.TryParse(Padded(LearnedViewParser.MaximumBytes)));
        Assert.Null(LearnedViewParser.TryParse(Padded(LearnedViewParser.MaximumBytes + 1)));
    }

    [Fact]
    public async Task OnlyAnOperatorMayReadWhatWasLearnedAndAWarmCopyNeverAnswersForAnyoneElse()
    {
        var reader = new FakeReader(Sample());
        LearningService service = Service(reader);

        LearningResult stranger = await service.GetAsync(ProposalFixture.OtherApproverId, default);
        LearningResult nobody = await service.GetAsync(null, default);
        Assert.Equal("forbidden", stranger.Status);
        Assert.Equal("forbidden", nobody.Status);
        Assert.Equal(0, reader.Reads);

        LearningResult owner = await service.GetAsync(ProposalFixture.OwnerId, default);
        Assert.Equal("ok", owner.Status);
        Assert.True(owner.Envelope!.Published);
        Assert.Equal(1, reader.Reads);

        LearningResult again = await service.GetAsync(ProposalFixture.OwnerId, default);
        Assert.Equal("ok", again.Status);
        Assert.Equal(1, reader.Reads);

        LearningResult strangerAfter = await service.GetAsync(ProposalFixture.OtherApproverId, default);
        Assert.Equal("forbidden", strangerAfter.Status);
        Assert.Null(strangerAfter.Envelope);
    }

    [Fact]
    public async Task NothingPublishedYetIsSaidSoAndAFailedReadIsUnavailableNotEmpty()
    {
        var empty = new FakeReader(null);
        LearningResult none = await Service(empty).GetAsync(ProposalFixture.OwnerId, default);
        Assert.Equal("ok", none.Status);
        Assert.False(none.Envelope!.Published);
        Assert.Null(none.Envelope.Learned);

        var broken = new FakeReader(null) { Fail = true };
        LearningResult failed = await Service(broken).GetAsync(ProposalFixture.OwnerId, default);
        Assert.Equal("unavailable", failed.Status);
        Assert.Null(failed.Envelope);

        LearningResult off = await new AutopilotWorld(configured: false)
            .LearningService(new FakeReader(Sample()), Now)
            .GetAsync(ProposalFixture.OwnerId, default);
        Assert.Equal("not_found", off.Status);
    }

    private static LearningService Service(FakeReader reader)
    {
        return new AutopilotWorld().LearningService(reader, Now);
    }

    private static LearnedView Sample()
    {
        return new LearnedView(
            Now,
            new ModelUse("2026-12-22", 1, 60),
            [new LearnedType("Microsoft.Storage/storageAccounts", [], false, [])],
            false);
    }

    private sealed class FakeReader(LearnedView? view) : ILearningReader
    {
        public int Reads { get; private set; }

        public bool Fail { get; init; }

        public Task<LearnedView?> ReadAsync(CancellationToken cancellationToken)
        {
            Reads++;
            return Fail
                ? throw new RequestFailedException(503, "unavailable")
                : Task.FromResult(view);
        }
    }
}
