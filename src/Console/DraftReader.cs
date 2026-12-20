using System.Text.Json;
using System.Text.RegularExpressions;
using Azure;
using Azure.Storage.Blobs;
using Azure.Storage.Blobs.Models;

namespace Augur.OperatorConsole;

public sealed record DraftSummary(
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
    string SourceKind);

public sealed record DraftListing(
    IReadOnlyList<DraftSummary> Items,
    int Examined,
    bool Truncated,
    int Unreadable);

public interface IDraftReader
{
    Task<DraftListing> ListAsync(
        int maximum,
        CancellationToken cancellationToken);

    Task<byte[]?> GetRawAsync(
        string draftId,
        int version,
        CancellationToken cancellationToken);
}

public static class DraftIds
{
    public static bool IsSafe(string value)
    {
        return value.Length is >= 1 and <= 128
            && Regex.IsMatch(
                value,
                "^[A-Za-z0-9][A-Za-z0-9._:-]*$",
                RegexOptions.CultureInvariant);
    }

    public static bool IsSafeVersion(int version)
    {
        return version is >= 1 and <= 10_000;
    }
}

public static class DraftSummaryParser
{
    private const int MaximumText = 512;

    public static bool TryParse(
        ReadOnlyMemory<byte> json,
        DateTimeOffset lastModified,
        out DraftSummary? summary)
    {
        summary = null;
        try
        {
            using JsonDocument document = JsonDocument.Parse(json);
            JsonElement root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object
                || !TryText(root, "kind", out string kind)
                || kind != "rule_operation_draft"
                || !TryText(root, "id", out string id)
                || !DraftIds.IsSafe(id)
                || !root.TryGetProperty(
                    "version",
                    out JsonElement versionElement)
                || !versionElement.TryGetInt32(out int version)
                || !DraftIds.IsSafeVersion(version)
                || !TryText(root, "status", out string status)
                || !root.TryGetProperty(
                    "operation",
                    out JsonElement operation)
                || operation.ValueKind != JsonValueKind.Object
                || !TryText(operation, "operation", out string kindOf)
                || !operation.TryGetProperty(
                    "target",
                    out JsonElement target)
                || !TryText(target, "resourceId", out string resource)
                || !TryText(operation, "observedAt", out string observed)
                || !TryText(operation, "expiresAt", out string expires))
            {
                return false;
            }

            _ = TryText(root, "candidateId", out string candidate);
            _ = TryText(root, "contentHash", out string hash);
            summary = new DraftSummary(
                id,
                version,
                status,
                kindOf,
                resource,
                candidate,
                observed,
                expires,
                lastModified,
                hash,
                string.Equals(
                    resource,
                    SmokeEventFactory.SyntheticTargetId,
                    StringComparison.Ordinal),
                ReadSourceKind(root));
            return true;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    // The draft card records which kind of feed event the proposal came
    // from; it is the only description of the cause that a draft keeps.
    private static string ReadSourceKind(JsonElement root)
    {
        if (!root.TryGetProperty("card", out JsonElement card)
            || card.ValueKind != JsonValueKind.Object
            || !card.TryGetProperty("dimensions", out JsonElement dimensions)
            || dimensions.ValueKind != JsonValueKind.Array)
        {
            return string.Empty;
        }

        foreach (JsonElement dimension in dimensions.EnumerateArray())
        {
            if (dimension.ValueKind != JsonValueKind.Object
                || !TryText(dimension, "name", out string name)
                || name != "source_kind"
                || !dimension.TryGetProperty("values", out JsonElement values)
                || values.ValueKind != JsonValueKind.Array)
            {
                continue;
            }

            foreach (JsonElement value in values.EnumerateArray())
            {
                if (value.ValueKind == JsonValueKind.String
                    && value.GetString() is { Length: > 0 and <= 128 } kind)
                {
                    return kind;
                }
            }
        }

        return string.Empty;
    }

    private static bool TryText(
        JsonElement element,
        string name,
        out string value)
    {
        value = string.Empty;
        if (element.ValueKind != JsonValueKind.Object
            || !element.TryGetProperty(name, out JsonElement property)
            || property.ValueKind != JsonValueKind.String)
        {
            return false;
        }

        string? text = property.GetString();
        if (string.IsNullOrEmpty(text) || text.Length > MaximumText)
        {
            return false;
        }

        value = text;
        return true;
    }
}

public sealed class BlobDraftReader(BlobContainerClient container)
    : IDraftReader
{
    public const int MaxBlobBytes = 128 * 1024;
    public const int MaxScan = 100_000;
    public const int MaxList = 200;

    private const int Parallelism = 6;

    public async Task<DraftListing> ListAsync(
        int maximum,
        CancellationToken cancellationToken)
    {
        if (maximum is < 1 or > MaxList)
        {
            throw new ArgumentOutOfRangeException(nameof(maximum));
        }

        // Draft names are hashes, not dates, so the whole listing (names and
        // timestamps only) is read and only the newest are downloaded.
        var newest = new NewestBlobs(maximum);
        int examined = 0;
        bool truncated = false;
        await foreach (BlobItem item in container
            .GetBlobsAsync(
                traits: BlobTraits.None,
                states: BlobStates.None,
                prefix: "drafts/",
                cancellationToken: cancellationToken)
            .WithCancellation(cancellationToken))
        {
            if (examined >= MaxScan)
            {
                truncated = true;
                break;
            }

            examined++;
            if (item.Properties.LastModified is DateTimeOffset modified
                && item.Name.EndsWith(".json", StringComparison.Ordinal)
                && item.Properties.ContentLength is > 0 and <= MaxBlobBytes)
            {
                newest.Add(item.Name, modified);
            }
        }

        (string Name, DateTimeOffset Modified)[] selected = newest.Newest();
        var parsed = new DraftSummary?[selected.Length];
        await Parallel.ForEachAsync(
            Enumerable.Range(0, selected.Length),
            new ParallelOptions
            {
                MaxDegreeOfParallelism = Parallelism,
                CancellationToken = cancellationToken,
            },
            async (index, token) =>
            {
                try
                {
                    BlobDownloadResult result = (await container
                        .GetBlobClient(selected[index].Name)
                        .DownloadContentAsync(token)).Value;
                    if (DraftSummaryParser.TryParse(
                        result.Content.ToMemory(),
                        selected[index].Modified,
                        out DraftSummary? summary))
                    {
                        parsed[index] = summary;
                    }
                }
                catch (RequestFailedException)
                {
                    parsed[index] = null;
                }
            });

        DraftSummary[] items = parsed
            .OfType<DraftSummary>()
            .ToArray();
        return new DraftListing(
            items,
            examined,
            truncated,
            selected.Length - items.Length);
    }

    public async Task<byte[]?> GetRawAsync(
        string draftId,
        int version,
        CancellationToken cancellationToken)
    {
        if (!DraftIds.IsSafe(draftId) || !DraftIds.IsSafeVersion(version))
        {
            return null;
        }

        try
        {
            BlobDownloadResult result = (await container
                .GetBlobClient($"drafts/{draftId}/v{version}.json")
                .DownloadContentAsync(cancellationToken)).Value;
            byte[] content = result.Content.ToArray();
            if (content.Length is 0 or > MaxBlobBytes
                || !DraftSummaryParser.TryParse(
                    content,
                    DateTimeOffset.MinValue,
                    out _))
            {
                return null;
            }

            return content;
        }
        catch (RequestFailedException exception)
            when (exception.Status == 404)
        {
            return null;
        }
    }
}
