using System.Globalization;
using Microsoft.Extensions.Logging;

namespace Augur.OperatorConsole;

public sealed record DraftView(
    string Id,
    int Version,
    string Status,
    string Operation,
    string Target,
    string CandidateId,
    string ObservedAt,
    string ExpiresAt,
    DateTimeOffset LastModified,
    string ContentHash,
    bool Synthetic,
    bool Expired);

public sealed record QueueSection(
    bool Ok,
    IReadOnlyList<QueueDepth> Items);

public sealed record DraftSection(
    bool Ok,
    int Examined,
    bool Truncated,
    int Unreadable,
    IReadOnlyList<DraftView> Items);

public sealed record FeedSection(
    bool Ok,
    int Examined,
    bool Truncated,
    IReadOnlyList<FeedEvent> Items);

public sealed record ConsoleSnapshot(
    DateTimeOffset GeneratedAt,
    QueueSection Queues,
    DraftSection Drafts,
    FeedSection Feed,
    ConsoleLinks Links);

public sealed record SmokeAccepted(
    string EventId,
    string Queue,
    DateTimeOffset SubmittedAt);

public sealed record SmokeOutcome(
    SmokeAccepted? Accepted,
    int RetryAfterSeconds);

public sealed class ConsoleService(
    IDraftReader drafts,
    IFeedReader feed,
    IQueueInspector queues,
    ISmokeSender sender,
    ISmokeThrottle throttle,
    SmokeEventFactory smokeEvents,
    PortalLinks links,
    TimeProvider timeProvider,
    ILogger<ConsoleService> logger)
{
    public const int DraftLimit = 50;
    public const int FeedLimit = 30;

    private static readonly TimeSpan CacheLifetime =
        TimeSpan.FromSeconds(10);

    private readonly SemaphoreSlim gate = new(1, 1);
    private (DateTimeOffset At, ConsoleSnapshot Snapshot)? cache;

    public async Task<ConsoleSnapshot> GetSnapshotAsync(
        CancellationToken cancellationToken)
    {
        if (TryGetCached(out ConsoleSnapshot? hit))
        {
            return hit!;
        }

        await gate.WaitAsync(cancellationToken);
        try
        {
            if (TryGetCached(out hit))
            {
                return hit!;
            }

            DateTimeOffset now = timeProvider.GetUtcNow();
            Task<DraftSection> draftTask =
                ReadDraftsAsync(now, cancellationToken);
            Task<FeedSection> feedTask =
                ReadFeedAsync(now, cancellationToken);
            Task<QueueSection> queueTask =
                ReadQueuesAsync(cancellationToken);
            await Task.WhenAll(draftTask, feedTask, queueTask);
            var snapshot = new ConsoleSnapshot(
                now,
                queueTask.Result,
                draftTask.Result,
                feedTask.Result,
                links.Build());
            cache = (now, snapshot);
            return snapshot;
        }
        finally
        {
            gate.Release();
        }
    }

    public Task<byte[]?> GetDraftAsync(
        string draftId,
        int version,
        CancellationToken cancellationToken)
    {
        return drafts.GetRawAsync(draftId, version, cancellationToken);
    }

    public async Task<SmokeOutcome> SubmitSmokeAsync(
        CancellationToken cancellationToken)
    {
        DateTimeOffset now = timeProvider.GetUtcNow();
        ThrottleDecision decision =
            await throttle.TryAcquireAsync(now, cancellationToken);
        if (!decision.Allowed)
        {
            return new SmokeOutcome(null, decision.RetryAfterSeconds);
        }

        string message = smokeEvents.Create(now, out string eventId);
        await sender.SendAsync(message, cancellationToken);
        cache = null;
        logger.LogInformation(
            "Synthetic test event {EventId} was queued.",
            eventId);
        return new SmokeOutcome(
            new SmokeAccepted(
                eventId,
                ConsoleQueues.HeraldEvents,
                now),
            0);
    }

    private bool TryGetCached(out ConsoleSnapshot? snapshot)
    {
        (DateTimeOffset At, ConsoleSnapshot Snapshot)? current = cache;
        if (current is { } value
            && timeProvider.GetUtcNow() - value.At < CacheLifetime)
        {
            snapshot = value.Snapshot;
            return true;
        }

        snapshot = null;
        return false;
    }

    private async Task<DraftSection> ReadDraftsAsync(
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        try
        {
            DraftListing listing = await drafts.ListAsync(
                DraftLimit,
                cancellationToken);
            return new DraftSection(
                true,
                listing.Examined,
                listing.Truncated,
                listing.Unreadable,
                listing.Items
                    .Select(item => ToView(item, now))
                    .ToArray());
        }
        catch (Exception exception)
            when (exception is not OperationCanceledException)
        {
            logger.LogWarning(exception, "Draft listing failed.");
            return new DraftSection(false, 0, false, 0, []);
        }
    }

    private async Task<FeedSection> ReadFeedAsync(
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        try
        {
            FeedListing listing = await feed.ListAsync(
                FeedLimit,
                now,
                cancellationToken);
            return new FeedSection(
                true,
                listing.Examined,
                listing.Truncated,
                listing.Items
                    .OrderByDescending(item => item.ObservedAt)
                    .ToArray());
        }
        catch (Exception exception)
            when (exception is not OperationCanceledException)
        {
            logger.LogWarning(exception, "Feed listing failed.");
            return new FeedSection(false, 0, false, []);
        }
    }

    private async Task<QueueSection> ReadQueuesAsync(
        CancellationToken cancellationToken)
    {
        try
        {
            return new QueueSection(
                true,
                await queues.GetDepthsAsync(cancellationToken));
        }
        catch (Exception exception)
            when (exception is not OperationCanceledException)
        {
            logger.LogWarning(exception, "Queue inspection failed.");
            return new QueueSection(false, []);
        }
    }

    private static DraftView ToView(
        DraftSummary item,
        DateTimeOffset now)
    {
        bool expired =
            DateTimeOffset.TryParse(
                item.ExpiresAt,
                CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal,
                out DateTimeOffset expires)
            && expires <= now;
        return new DraftView(
            item.Id,
            item.Version,
            item.Status,
            item.Operation,
            item.Target,
            item.CandidateId,
            item.ObservedAt,
            item.ExpiresAt,
            item.LastModified,
            item.ContentHash,
            item.Synthetic,
            expired);
    }
}
