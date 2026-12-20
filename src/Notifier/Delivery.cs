using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;
using Azure;
using Azure.Storage.Blobs;
using Azure.Storage.Blobs.Models;

namespace Augur.Notifier;

public static class DeliveryStatus
{
    // The channel took the message. For mail that means accepted for
    // sending, not delivered, and for Teams that the flow answered.
    public const string Accepted = "accepted";

    // The channel refused or could not be reached.
    public const string Failed = "failed";

    // The call may or may not have reached the channel, so the message is
    // neither claimed as sent nor sent again for the same occurrence.
    public const string Unknown = "unknown";

    // The destination or the channel is not allowed or not set up, so nothing
    // was sent.
    public const string Refused = "refused";

    // A limit kept the message back.
    public const string Skipped = "skipped";

    // An attempt that began and has not reported back.
    public const string Sending = "sending";

    // Only ever kept as the state of a kind of message, never shown as a
    // result: a destination that must pass a test first has not done so, so
    // nothing is sent to it and the next sweep looks again.
    public const string Unverified = "unverified";
}

public sealed record DeliveryRecord(
    string Id,
    DateTimeOffset At,
    string Route,
    string RouteName,
    string Destination,
    string Channel,
    string Kind,
    int Count,
    string Status,
    string Detail);

// What the Notifier remembers about one kind of message to one destination of
// one route: when it last went, what it already told about, and how many it
// has sent today.
public sealed record ChannelState(
    DateTimeOffset? LastSentAt,
    DateTimeOffset? LastAttemptAt,
    string LastStatus,
    IReadOnlyList<string> Covered,
    DateTimeOffset WindowStart,
    int WindowCount)
{
    public static ChannelState Empty { get; } = new(
        null,
        null,
        string.Empty,
        [],
        DateTimeOffset.UnixEpoch,
        0);
}

public sealed record StoredState(ChannelState State, string Version);

// Who the Notifier is, so an operator can let exactly this identity start a
// Workflows flow, and when it last ran.
public sealed record NotifierIdentity(
    string PrincipalId,
    string ClientId,
    string Name,
    DateTimeOffset WrittenAt,
    DateTimeOffset LastSweepAt);

public interface IDeliveryStore
{
    Task<StoredState?> ReadStateAsync(
        string route,
        string destination,
        string kind,
        CancellationToken cancellationToken);

    // Writes only if the state is still the version that was read (or still
    // absent, when version is null). Returns the new version, or null when
    // someone else changed it first.
    Task<string?> WriteStateAsync(
        string route,
        string destination,
        string kind,
        ChannelState state,
        string? version,
        CancellationToken cancellationToken);

    Task AppendAsync(
        DeliveryRecord record,
        CancellationToken cancellationToken);

    Task PruneAsync(
        DateTimeOffset now,
        CancellationToken cancellationToken);

    Task<NotifierIdentity?> ReadIdentityAsync(
        CancellationToken cancellationToken);

    Task WriteIdentityAsync(
        NotifierIdentity identity,
        CancellationToken cancellationToken);
}

public sealed partial class BlobDeliveryStore(BlobContainerClient container)
    : IDeliveryStore
{
    private static readonly TimeSpan Retention = TimeSpan.FromDays(30);

    private static readonly JsonSerializerOptions Json =
        new(JsonSerializerDefaults.Web);

    [GeneratedRegex("^[a-z0-9][a-z0-9-]{0,39}$")]
    private static partial Regex Slug();

    public async Task<StoredState?> ReadStateAsync(
        string route,
        string destination,
        string kind,
        CancellationToken cancellationToken)
    {
        try
        {
            Response<BlobDownloadResult> response = await container
                .GetBlobClient(StateName(route, destination, kind))
                .DownloadContentAsync(cancellationToken);
            ChannelState? state = JsonSerializer.Deserialize<ChannelState>(
                response.Value.Content.ToMemory().Span,
                Json);
            return state is null
                ? null
                : new StoredState(
                    state with { Covered = state.Covered ?? [] },
                    response.Value.Details.ETag.ToString());
        }
        catch (RequestFailedException exception)
            when (exception.Status == 404)
        {
            return null;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    public async Task<string?> WriteStateAsync(
        string route,
        string destination,
        string kind,
        ChannelState state,
        string? version,
        CancellationToken cancellationToken)
    {
        try
        {
            Response<BlobContentInfo> response = await container
                .GetBlobClient(StateName(route, destination, kind))
                .UploadAsync(
                    new BinaryData(
                        JsonSerializer.SerializeToUtf8Bytes(state, Json)),
                    new BlobUploadOptions
                    {
                        Conditions = version is null
                            ? new BlobRequestConditions
                            {
                                IfNoneMatch = ETag.All,
                            }
                            : new BlobRequestConditions
                            {
                                IfMatch = new ETag(version),
                            },
                    },
                    cancellationToken);
            return response.Value.ETag.ToString();
        }
        catch (RequestFailedException exception)
            when (exception.Status is 409 or 412)
        {
            return null;
        }
    }

    public async Task AppendAsync(
        DeliveryRecord record,
        CancellationToken cancellationToken)
    {
        // A name that sorts newest first, so a listing is already in the
        // order a person reads it.
        long inverted = long.MaxValue - record.At.UtcTicks;
        string name = string.Create(
            CultureInfo.InvariantCulture,
            $"deliveries/{inverted:D19}-{record.Id}.json");
        await container.GetBlobClient(name).UploadAsync(
            new BinaryData(JsonSerializer.SerializeToUtf8Bytes(record, Json)),
            overwrite: true,
            cancellationToken);
    }

    public async Task PruneAsync(
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        int removed = 0;
        try
        {
            await foreach (BlobItem item in container.GetBlobsAsync(
                BlobTraits.None,
                BlobStates.None,
                "deliveries/",
                cancellationToken))
            {
                if (item.Properties.CreatedOn is { } created
                    && now - created > Retention)
                {
                    await container.GetBlobClient(item.Name)
                        .DeleteIfExistsAsync(
                            cancellationToken: cancellationToken);
                    if (++removed >= 50)
                    {
                        return;
                    }
                }
            }
        }
        catch (RequestFailedException)
        {
            // Tidying is best effort and never stops a sweep.
        }
    }

    public async Task<NotifierIdentity?> ReadIdentityAsync(
        CancellationToken cancellationToken)
    {
        try
        {
            Response<BlobDownloadResult> response = await container
                .GetBlobClient("identity.json")
                .DownloadContentAsync(cancellationToken);
            return JsonSerializer.Deserialize<NotifierIdentity>(
                response.Value.Content.ToMemory().Span,
                Json);
        }
        catch (RequestFailedException exception)
            when (exception.Status == 404)
        {
            return null;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    public async Task WriteIdentityAsync(
        NotifierIdentity identity,
        CancellationToken cancellationToken)
    {
        await container.GetBlobClient("identity.json").UploadAsync(
            new BinaryData(
                JsonSerializer.SerializeToUtf8Bytes(identity, Json)),
            overwrite: true,
            cancellationToken);
    }

    private static string StateName(
        string route,
        string destination,
        string kind)
    {
        if (!Slug().IsMatch(route)
            || !Slug().IsMatch(destination)
            || !Slug().IsMatch(kind))
        {
            throw new InvalidOperationException(
                "A route, destination or kind is not a valid name.");
        }

        return $"state/{route}/{destination}/{kind}.json";
    }
}
