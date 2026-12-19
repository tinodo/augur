using System.Globalization;
using System.Text.Json;

namespace Augur.Registrar;

public sealed class OperatorSmokeEventFactory
{
    private static readonly string SyntheticSubscriptionId =
        "00000000" + "-0000-0000-0000-" + "000000000000";

    public string Create(DateTimeOffset now, out string eventId)
    {
        DateTimeOffset minute = new(
            now.Year,
            now.Month,
            now.Day,
            now.Hour,
            now.Minute,
            0,
            TimeSpan.Zero);
        eventId = $"operator-smoke-{minute:yyyyMMddHHmm}";
        string observedAt = minute.ToString(
            "yyyy-MM-dd'T'HH:mm:ss'Z'",
            CultureInfo.InvariantCulture);
        string occurredAt = minute
            .AddSeconds(-1)
            .ToString(
                "yyyy-MM-dd'T'HH:mm:ss'Z'",
                CultureInfo.InvariantCulture);
        string resourceId =
            $"/subscriptions/{SyntheticSubscriptionId}" +
            "/resourceGroups/operator-smoke/providers/" +
            "Microsoft.Storage/storageAccounts/operator-smoke";

        return JsonSerializer.Serialize(
            new
            {
                specversion = "1.0",
                id = eventId,
                source =
                    $"urn:herald:subscription:{SyntheticSubscriptionId}",
                type = "feed.resource.changed.v2",
                subject = resourceId,
                time = observedAt,
                datacontenttype = "application/json",
                data = new
                {
                    subscriptionId = SyntheticSubscriptionId,
                    resourceType = "Microsoft.Storage/storageAccounts",
                    operation = "write",
                    outcome = "Succeeded",
                    occurredAt,
                    observedAt,
                },
            },
            new JsonSerializerOptions(JsonSerializerDefaults.Web));
    }
}

public sealed class OperatorService(
    RegistrarService registrar,
    IRuntimeQueueService queues,
    OperatorSmokeEventFactory smokeEvents,
    TimeProvider timeProvider)
{
    public async Task<OperatorSnapshot> GetSnapshotAsync(
        CancellationToken cancellationToken)
    {
        Task<IReadOnlyList<StoredReviewDraft>> draftsTask =
            registrar.ListAsync(
                BlobReviewDraftStore.MaxDraftList,
                cancellationToken);
        Task<IReadOnlyList<OperatorQueueStatus>> queuesTask =
            queues.GetStatusAsync(cancellationToken);

        await Task.WhenAll(draftsTask, queuesTask);
        IReadOnlyList<OperatorDraftStatus> drafts =
            draftsTask.Result
                .Select(item => new OperatorDraftStatus(
                    item.Draft.Id,
                    item.Draft.Version,
                    item.Draft.Status,
                    item.Draft.Operation.Operation,
                    item.Draft.Operation.Target.ResourceId,
                    item.Draft.CandidateId,
                    item.Draft.Operation.ObservedAt,
                    item.Draft.Operation.ExpiresAt,
                    item.LastModified,
                    item.Draft.ContentHash))
                .ToArray();

        return new OperatorSnapshot(
            timeProvider.GetUtcNow(),
            WorkerIdentity.Name,
            queuesTask.Result,
            drafts);
    }

    public async Task<OperatorSmokeResult> SubmitSmokeEventAsync(
        CancellationToken cancellationToken)
    {
        DateTimeOffset submittedAt = timeProvider.GetUtcNow();
        string message = smokeEvents.Create(
            submittedAt,
            out string eventId);
        await queues.SendAsync(
            AzureRuntimeQueueService.HeraldEvents,
            message,
            cancellationToken);

        return new OperatorSmokeResult(
            eventId,
            AzureRuntimeQueueService.HeraldEvents,
            submittedAt);
    }
}
