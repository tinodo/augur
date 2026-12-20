using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Azure;
using Azure.Storage.Blobs;
using Azure.Storage.Blobs.Models;

namespace Augur.OperatorConsole;

public sealed class SmokeEventFactory
{
    private const string SyntheticResourceName = "operator-smoke";

    private static readonly string SyntheticSubscriptionId =
        "00000000" + "-0000-0000-0000-" + "000000000000";

    private static readonly string SyntheticResourceId =
        $"/subscriptions/{SyntheticSubscriptionId}" +
        "/resourceGroups/operator-smoke/providers/" +
        "Microsoft.Storage/storageAccounts/" + SyntheticResourceName;

    // Brain turns every resource into "resource:" + SHA-256 of its Azure ID,
    // so drafts made from the test event can be recognised without storing
    // anything extra.
    public static string SyntheticTargetId { get; } =
        TargetIdFor(SyntheticResourceId);

    public static string TargetIdFor(string azureResourceId)
    {
        return "resource:" + Convert.ToHexString(
            SHA256.HashData(Encoding.UTF8.GetBytes(azureResourceId)))
            .ToLowerInvariant();
    }

    public string Create(DateTimeOffset now, out string eventId)
    {
        DateTimeOffset second = new(
            now.Year,
            now.Month,
            now.Day,
            now.Hour,
            now.Minute,
            now.Second,
            TimeSpan.Zero);
        eventId = $"operator-smoke-{second:yyyyMMddHHmmss}";
        string observedAt = second.ToString(
            "yyyy-MM-dd'T'HH:mm:ss'Z'",
            CultureInfo.InvariantCulture);
        string occurredAt = second
            .AddSeconds(-1)
            .ToString(
                "yyyy-MM-dd'T'HH:mm:ss'Z'",
                CultureInfo.InvariantCulture);
        string resourceId = SyntheticResourceId;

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

public sealed record ThrottleDecision(
    bool Allowed,
    int RetryAfterSeconds);

public sealed record ThrottleRecord(
    DateTimeOffset Last,
    string ETag);

public interface ISmokeThrottle
{
    Task<ThrottleDecision> TryAcquireAsync(
        DateTimeOffset now,
        CancellationToken cancellationToken);
}

public interface IThrottleStore
{
    Task<ThrottleRecord?> ReadAsync(
        CancellationToken cancellationToken);

    // Stores the new timestamp only while the stored record is still the one
    // that was read (null means nothing was stored). False means another
    // instance won the slot.
    Task<bool> TryWriteAsync(
        DateTimeOffset now,
        string? expectedETag,
        CancellationToken cancellationToken);
}

public sealed class SmokeThrottle(
    IThrottleStore store,
    TimeSpan? minimumInterval = null) : ISmokeThrottle
{
    public static readonly TimeSpan Interval = TimeSpan.FromSeconds(30);

    private readonly TimeSpan interval = minimumInterval ?? Interval;

    public async Task<ThrottleDecision> TryAcquireAsync(
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        ThrottleRecord? current =
            await store.ReadAsync(cancellationToken);
        if (current is not null)
        {
            TimeSpan elapsed = now - current.Last;
            if (elapsed >= TimeSpan.Zero && elapsed < interval)
            {
                return Denied(interval - elapsed);
            }
        }

        return await store.TryWriteAsync(
                now,
                current?.ETag,
                cancellationToken)
            ? new ThrottleDecision(true, 0)
            : Denied(interval);
    }

    private static ThrottleDecision Denied(TimeSpan remaining)
    {
        return new ThrottleDecision(
            false,
            Math.Max(1, (int)Math.Ceiling(remaining.TotalSeconds)));
    }
}

// One blob with an ETag precondition gives every instance the same view of
// the last accepted request, so scaling out cannot multiply the allowance.
public sealed class BlobThrottleStore(
    BlobContainerClient container,
    string blobName = "smoke-throttle.json") : IThrottleStore
{
    public async Task<ThrottleRecord?> ReadAsync(
        CancellationToken cancellationToken)
    {
        try
        {
            BlobDownloadResult result = (await container
                .GetBlobClient(blobName)
                .DownloadContentAsync(cancellationToken)).Value;
            return new ThrottleRecord(
                ReadLast(result.Content),
                result.Details.ETag.ToString());
        }
        catch (RequestFailedException exception)
            when (exception.Status == 404)
        {
            return null;
        }
    }

    public async Task<bool> TryWriteAsync(
        DateTimeOffset now,
        string? expectedETag,
        CancellationToken cancellationToken)
    {
        var conditions = new BlobRequestConditions();
        if (expectedETag is null)
        {
            conditions.IfNoneMatch = ETag.All;
        }
        else
        {
            conditions.IfMatch = new ETag(expectedETag);
        }

        try
        {
            await container
                .GetBlobClient(blobName)
                .UploadAsync(
                    BinaryData.FromString(
                        JsonSerializer.Serialize(new { lastUtc = now })),
                    new BlobUploadOptions { Conditions = conditions },
                    cancellationToken);
            return true;
        }
        catch (RequestFailedException exception)
            when (exception.Status is 409 or 412)
        {
            return false;
        }
    }

    private static DateTimeOffset ReadLast(BinaryData content)
    {
        try
        {
            using JsonDocument document =
                JsonDocument.Parse(content.ToMemory());
            return document.RootElement.TryGetProperty(
                    "lastUtc",
                    out JsonElement value)
                && value.TryGetDateTimeOffset(out DateTimeOffset parsed)
                ? parsed
                : DateTimeOffset.MinValue;
        }
        catch (JsonException)
        {
            return DateTimeOffset.MinValue;
        }
    }
}