using System.Globalization;
using System.Text.Json;
using Azure;
using Azure.Storage.Blobs;
using Azure.Storage.Blobs.Models;

namespace Augur.Hands;

public sealed record OutcomeRecord(
    int SchemaVersion,
    string Kind,
    string OperationId,
    string Operation,
    string Status,
    string Reason,
    string? AlertRuleId,
    string? TargetKey,
    string CompletedAt);

// The latest state of the rule Augur manages for one target. Brain reads it
// to know what is already in place; the console reads it to show the rules.
public sealed record TargetState(
    int SchemaVersion,
    string Kind,
    string TargetKey,
    string AzureResourceId,
    string AlertRuleName,
    string? AlertRuleId,
    string? PlanHash,
    string OperationId,
    long CostMicrosUsd,
    string State,
    string UpdatedAt);

public enum ClaimOutcome
{
    Claimed,
    InFlight,
}

public interface IOutcomeLedger
{
    Task<bool> HasOutcomeAsync(
        string operationId,
        CancellationToken cancellationToken);

    // Takes the operation for this attempt. A claim older than the lease was
    // left by a crashed attempt and may be taken over; running the operation
    // again is safe because both operations are idempotent in Azure.
    Task<ClaimOutcome> TryClaimAsync(
        string operationId,
        DateTimeOffset now,
        TimeSpan lease,
        CancellationToken cancellationToken);

    Task WriteTargetStateAsync(
        TargetState state,
        CancellationToken cancellationToken);

    Task WriteOutcomeAsync(
        OutcomeRecord outcome,
        CancellationToken cancellationToken);
}

public sealed class BlobOutcomeLedger(BlobServiceClient service)
    : IOutcomeLedger
{
    public const string ContainerName = "augur-outcomes";

    private static readonly JsonSerializerOptions Json =
        new(JsonSerializerDefaults.Web);

    private BlobContainerClient Container =>
        service.GetBlobContainerClient(ContainerName);

    public async Task<bool> HasOutcomeAsync(
        string operationId,
        CancellationToken cancellationToken)
    {
        return (await Container
            .GetBlobClient($"records/{operationId}.json")
            .ExistsAsync(cancellationToken)).Value;
    }

    public async Task<ClaimOutcome> TryClaimAsync(
        string operationId,
        DateTimeOffset now,
        TimeSpan lease,
        CancellationToken cancellationToken)
    {
        BlobClient blob = Container.GetBlobClient(
            $"claims/{operationId}.json");
        BinaryData body = BinaryData.FromBytes(
            JsonSerializer.SerializeToUtf8Bytes(
                new
                {
                    operationId,
                    claimedAt = Format(now),
                },
                Json));
        try
        {
            await blob.UploadAsync(
                body,
                new BlobUploadOptions
                {
                    Conditions = new BlobRequestConditions
                    {
                        IfNoneMatch = ETag.All,
                    },
                },
                cancellationToken);
            return ClaimOutcome.Claimed;
        }
        catch (RequestFailedException exception)
            when (exception.Status is 409 or 412)
        {
            // Someone claimed it first; decide below whether that claim is
            // still live.
        }

        BlobDownloadResult existing =
            (await blob.DownloadContentAsync(cancellationToken)).Value;
        if (now - ReadClaimedAt(existing.Content) < lease)
        {
            return ClaimOutcome.InFlight;
        }

        try
        {
            await blob.UploadAsync(
                body,
                new BlobUploadOptions
                {
                    Conditions = new BlobRequestConditions
                    {
                        IfMatch = existing.Details.ETag,
                    },
                },
                cancellationToken);
            return ClaimOutcome.Claimed;
        }
        catch (RequestFailedException exception)
            when (exception.Status is 409 or 412)
        {
            return ClaimOutcome.InFlight;
        }
    }

    public Task WriteTargetStateAsync(
        TargetState state,
        CancellationToken cancellationToken)
    {
        return Container
            .GetBlobClient($"targets/{state.TargetKey}.json")
            .UploadAsync(
                BinaryData.FromBytes(
                    JsonSerializer.SerializeToUtf8Bytes(state, Json)),
                overwrite: true,
                cancellationToken);
    }

    public Task WriteOutcomeAsync(
        OutcomeRecord outcome,
        CancellationToken cancellationToken)
    {
        // The summary also goes into blob metadata so the console can list
        // many outcomes without reading each one.
        return Container
            .GetBlobClient($"records/{outcome.OperationId}.json")
            .UploadAsync(
                BinaryData.FromBytes(
                    JsonSerializer.SerializeToUtf8Bytes(outcome, Json)),
                new BlobUploadOptions
                {
                    Metadata = new Dictionary<string, string>
                    {
                        ["status"] = outcome.Status,
                        ["operation"] = outcome.Operation,
                        ["reason"] = outcome.Reason,
                        ["target"] = outcome.TargetKey ?? string.Empty,
                        ["completed"] = outcome.CompletedAt,
                    },
                },
                cancellationToken);
    }

    public static string Format(DateTimeOffset value)
    {
        return value.UtcDateTime.ToString(
            "yyyy-MM-dd'T'HH:mm:ss'Z'",
            CultureInfo.InvariantCulture);
    }

    private static DateTimeOffset ReadClaimedAt(BinaryData content)
    {
        try
        {
            using JsonDocument document =
                JsonDocument.Parse(content.ToMemory());
            return document.RootElement.TryGetProperty(
                    "claimedAt",
                    out JsonElement value)
                && value.ValueKind == JsonValueKind.String
                && DateTimeOffset.TryParse(
                    value.GetString(),
                    CultureInfo.InvariantCulture,
                    DateTimeStyles.AssumeUniversal
                        | DateTimeStyles.AdjustToUniversal,
                    out DateTimeOffset parsed)
                ? parsed
                : DateTimeOffset.MinValue;
        }
        catch (JsonException)
        {
            return DateTimeOffset.MinValue;
        }
    }
}
