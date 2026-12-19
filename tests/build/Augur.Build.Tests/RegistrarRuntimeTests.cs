using System.Text.Json;
using Augur.Registrar;
using Xunit;

namespace Augur.Build.Tests;

public sealed class RegistrarRuntimeTests
{
    [Fact]
    public async Task CandidatePersistsAsVersionedAwaitingApprovalDraft()
    {
        var store = new MemoryDraftStore();
        var registrar = new RegistrarService(
            new MonitoringCandidateParser(),
            new ReviewDraftFactory(),
            store);
        var parser = new Augur.Brain.HeraldEventParser();
        string candidateJson = JsonSerializer.Serialize(
            parser.Parse(
                RuntimeFixtures.HeraldChangedEvent()).Candidate,
            new JsonSerializerOptions(JsonSerializerDefaults.Web));

        RegistrarResult result = await registrar.RegisterAsync(
            candidateJson,
            CancellationToken.None);

        Assert.True(result.Accepted);
        Assert.Equal(1, result.Draft!.Version);
        Assert.Equal("awaiting_approval", result.Draft.Status);
        Assert.Equal("upsert", result.Draft.Operation.Operation);
        Assert.Equal(
            1,
            store.Items.Count(item =>
                item.Value.ContentHash ==
                result.Draft.ContentHash));
    }

    [Fact]
    public async Task ReplayReturnsExistingDraftAndKeepsOneIdempotencyKey()
    {
        var store = new MemoryDraftStore();
        var registrar = new RegistrarService(
            new MonitoringCandidateParser(),
            new ReviewDraftFactory(),
            store);
        string candidateJson = JsonSerializer.Serialize(
            new Augur.Brain.HeraldEventParser().Parse(
                RuntimeFixtures.HeraldDeletedEvent()).Candidate,
            new JsonSerializerOptions(JsonSerializerDefaults.Web));

        RegistrarResult first = await registrar.RegisterAsync(
            candidateJson,
            CancellationToken.None);
        RegistrarResult replay = await registrar.RegisterAsync(
            candidateJson,
            CancellationToken.None);

        Assert.Equal(first.Draft!.Id, replay.Draft!.Id);
        Assert.Equal(
            first.Draft.ContentHash,
            replay.Draft.ContentHash);
        Assert.Single(store.Items);
        Assert.Single(store.IdempotencyKeys);
        Assert.Equal("cleanup", replay.Draft.Operation.Operation);
    }

    [Fact]
    public async Task NoncanonicalCandidateIsNotPersisted()
    {
        var store = new MemoryDraftStore();
        var registrar = new RegistrarService(
            new MonitoringCandidateParser(),
            new ReviewDraftFactory(),
            store);

        RegistrarResult result = await registrar.RegisterAsync(
            """{"kind":"monitoring_candidate"}""",
            CancellationToken.None);

        Assert.False(result.Accepted);
        Assert.Empty(store.Items);
    }

    [Fact]
    public void DraftHashesBindExactReviewableContent()
    {
        Augur.Brain.MonitoringCandidate brainCandidate =
            new Augur.Brain.HeraldEventParser().Parse(
                RuntimeFixtures.HeraldChangedEvent()).Candidate!;
        var registrarParser = new MonitoringCandidateParser();
        Assert.True(
            registrarParser.TryParse(
                JsonSerializer.Serialize(
                    brainCandidate,
                    new JsonSerializerOptions(
                        JsonSerializerDefaults.Web)),
                out MonitoringCandidate? candidate));

        ReviewDraft draft = new ReviewDraftFactory()
            .Create(candidate!);
        Assert.Equal(
            draft.ContentHash,
            CanonicalJson.HashObjectWithout(
                draft,
                "contentHash"));
        Assert.Equal(
            draft.Card.ContentHash,
            CanonicalJson.HashObjectWithout(
                draft.Card,
                "contentHash"));
    }

    [Fact]
    public async Task OperatorSmokeCreatesARealSyntheticHeraldEvent()
    {
        var queues = new MemoryQueueService();
        var store = new MemoryDraftStore();
        var registrar = new RegistrarService(
            new MonitoringCandidateParser(),
            new ReviewDraftFactory(),
            store);
        var service = new OperatorService(
            registrar,
            queues,
            new OperatorSmokeEventFactory(),
            new FixedTimeProvider(
                DateTimeOffset.Parse("2026-12-19T17:30:45Z")));

        OperatorSmokeResult result =
            await service.SubmitSmokeEventAsync(
                CancellationToken.None);

        Assert.Equal(
            AzureRuntimeQueueService.HeraldEvents,
            result.Queue);
        Assert.Equal(
            "operator-smoke-202612191730",
            result.EventId);
        Assert.Single(queues.SentMessages);
        Augur.Brain.HeraldParseResult parsed =
            new Augur.Brain.HeraldEventParser()
                .Parse(queues.SentMessages[0]);
        Assert.True(parsed.IsValid, parsed.RejectionReason);
        Assert.NotNull(parsed.Candidate);
        Assert.Equal("upsert", parsed.Candidate.ProposedOperation);
    }

    [Fact]
    public async Task OperatorSnapshotExposesBoundedQueuesAndDrafts()
    {
        var queues = new MemoryQueueService();
        var store = new MemoryDraftStore();
        var registrar = new RegistrarService(
            new MonitoringCandidateParser(),
            new ReviewDraftFactory(),
            store);
        string candidateJson = JsonSerializer.Serialize(
            new Augur.Brain.HeraldEventParser().Parse(
                RuntimeFixtures.HeraldChangedEvent()).Candidate,
            new JsonSerializerOptions(JsonSerializerDefaults.Web));
        await registrar.RegisterAsync(
            candidateJson,
            CancellationToken.None);
        var service = new OperatorService(
            registrar,
            queues,
            new OperatorSmokeEventFactory(),
            new FixedTimeProvider(
                DateTimeOffset.Parse("2026-12-19T17:30:45Z")));

        OperatorSnapshot snapshot =
            await service.GetSnapshotAsync(
                CancellationToken.None);

        Assert.Equal(WorkerIdentity.Name, snapshot.Worker);
        Assert.Equal(2, snapshot.Queues.Count);
        Assert.Single(snapshot.Drafts);
        Assert.Equal("awaiting_approval", snapshot.Drafts[0].Status);
        Assert.DoesNotContain(
            RuntimeFixtures.SubscriptionId,
            JsonSerializer.Serialize(snapshot));
    }

    private sealed class MemoryDraftStore : IReviewDraftStore
    {
        public Dictionary<string, ReviewDraft> Items { get; } = new(
            StringComparer.Ordinal);

        public HashSet<string> IdempotencyKeys { get; } = new(
            StringComparer.Ordinal);

        public Task<ReviewDraft> StoreAsync(
            ReviewDraft draft,
            CancellationToken cancellationToken)
        {
            string key = $"{draft.Id}:{draft.Version}";
            if (!Items.TryGetValue(key, out ReviewDraft? existing))
            {
                existing = draft;
                Items.Add(key, draft);
            }
            else if (existing.ContentHash != draft.ContentHash)
            {
                throw new InvalidOperationException(
                    "Draft identity collision.");
            }

            IdempotencyKeys.Add(
                draft.Operation.IdempotencyKey);
            return Task.FromResult(existing);
        }

        public Task<ReviewDraft?> GetAsync(
            string draftId,
            int version,
            CancellationToken cancellationToken)
        {
            Items.TryGetValue(
                $"{draftId}:{version}",
                out ReviewDraft? value);
            return Task.FromResult(value);
        }

        public Task<IReadOnlyList<StoredReviewDraft>> ListAsync(
            int maximum,
            CancellationToken cancellationToken)
        {
            IReadOnlyList<StoredReviewDraft> values = Items.Values
                .OrderByDescending(item => item.Operation.ObservedAt)
                .Take(maximum)
                .Select(item => new StoredReviewDraft(
                    item,
                    DateTimeOffset.Parse(item.Operation.ObservedAt)))
                .ToArray();
            return Task.FromResult(values);
        }
    }

    private sealed class MemoryQueueService : IRuntimeQueueService
    {
        public List<string> SentMessages { get; } = [];

        public Task<IReadOnlyList<OperatorQueueStatus>>
            GetStatusAsync(CancellationToken cancellationToken)
        {
            IReadOnlyList<OperatorQueueStatus> queues =
            [
                new(AzureRuntimeQueueService.HeraldEvents, 0),
                new(AzureRuntimeQueueService.MonitoringCandidates, 0),
            ];
            return Task.FromResult(queues);
        }

        public Task SendAsync(
            string queueName,
            string message,
            CancellationToken cancellationToken)
        {
            Assert.Equal(
                AzureRuntimeQueueService.HeraldEvents,
                queueName);
            SentMessages.Add(message);
            return Task.CompletedTask;
        }
    }

    private sealed class FixedTimeProvider(DateTimeOffset utcNow)
        : TimeProvider
    {
        public override DateTimeOffset GetUtcNow()
        {
            return utcNow;
        }
    }
}
