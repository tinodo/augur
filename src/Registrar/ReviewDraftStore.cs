using System.Net;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using Azure;
using Azure.Storage.Blobs;
using Azure.Storage.Blobs.Models;

namespace Augur.Registrar;

public interface IReviewDraftStore
{
    Task<ReviewDraft> StoreAsync(
        ReviewDraft draft,
        CancellationToken cancellationToken);

    Task<ReviewDraft?> GetAsync(
        string draftId,
        int version,
        CancellationToken cancellationToken);

    Task<IReadOnlyList<StoredReviewDraft>> ListAsync(
        int maximum,
        CancellationToken cancellationToken);
}

public sealed record StoredReviewDraft(
    ReviewDraft Draft,
    DateTimeOffset LastModified);

public sealed class BlobReviewDraftStore(
    BlobContainerClient container) : IReviewDraftStore
{
    public const int MaxDraftBytes = 128 * 1024;
    public const int MaxDraftList = 50;

    private static readonly JsonSerializerOptions ReadOptions =
        new(JsonSerializerDefaults.Web)
        {
            UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        };

    public async Task<ReviewDraft> StoreAsync(
        ReviewDraft draft,
        CancellationToken cancellationToken)
    {
        byte[] draftBytes = CanonicalJson.Serialize(draft);
        if (draftBytes.Length > MaxDraftBytes)
        {
            throw new InvalidOperationException(
                "The review draft exceeds the admitted size.");
        }

        BlobClient draftBlob = container.GetBlobClient(
            DraftPath(draft.Id, draft.Version));
        bool created = await UploadIfAbsentAsync(
            draftBlob,
            draftBytes,
            cancellationToken);
        if (!created)
        {
            ReviewDraft existing = await ReadDraftAsync(
                draftBlob,
                cancellationToken);
            if (existing.ContentHash != draft.ContentHash)
            {
                throw new InvalidOperationException(
                    "Draft identity collision.");
            }
        }

        var idempotency = new DraftIdempotencyRecord(
            1,
            "draft_idempotency",
            draft.Operation.IdempotencyKey,
            draft.Id,
            draft.Version,
            draft.ContentHash,
            draft.Operation.ObservedAt);
        byte[] idempotencyBytes = CanonicalJson.Serialize(idempotency);
        BlobClient idempotencyBlob = container.GetBlobClient(
            IdempotencyPath(draft.Operation.IdempotencyKey));
        created = await UploadIfAbsentAsync(
            idempotencyBlob,
            idempotencyBytes,
            cancellationToken);
        if (created)
        {
            return draft;
        }

        DraftIdempotencyRecord? existingRecord =
            await ReadIdempotencyAsync(
                idempotencyBlob,
                cancellationToken);
        if (existingRecord is null
            || existingRecord.IdempotencyKey
                != draft.Operation.IdempotencyKey)
        {
            throw new InvalidOperationException(
                "Idempotency identity is invalid.");
        }

        ReviewDraft? winner = await GetAsync(
            existingRecord.DraftId,
            existingRecord.Version,
            cancellationToken);
        if (winner is null
            || winner.ContentHash != existingRecord.DraftHash)
        {
            throw new InvalidOperationException(
                "Idempotent draft state is inconsistent.");
        }

        return winner;
    }

    public async Task<ReviewDraft?> GetAsync(
        string draftId,
        int version,
        CancellationToken cancellationToken)
    {
        if (!IsSafeId(draftId)
            || version is < 1 or > 10_000)
        {
            return null;
        }

        BlobClient blob = container.GetBlobClient(
            DraftPath(draftId, version));
        try
        {
            return await ReadDraftAsync(blob, cancellationToken);
        }
        catch (RequestFailedException exception)
            when (exception.Status == 404)
        {
            return null;
        }
    }

    public async Task<IReadOnlyList<StoredReviewDraft>> ListAsync(
        int maximum,
        CancellationToken cancellationToken)
    {
        if (maximum is < 1 or > MaxDraftList)
        {
            throw new ArgumentOutOfRangeException(nameof(maximum));
        }

        var candidates = new List<(string Name, DateTimeOffset Modified)>();
        await foreach (BlobItem item in container
            .GetBlobsAsync(
                traits: BlobTraits.None,
                states: BlobStates.None,
                prefix: "drafts/",
                cancellationToken: cancellationToken)
            .WithCancellation(cancellationToken))
        {
            if (item.Properties.LastModified is DateTimeOffset modified)
            {
                candidates.Add((item.Name, modified));
            }
        }

        var results = new List<StoredReviewDraft>(maximum);
        foreach ((string name, DateTimeOffset modified) in candidates
            .OrderByDescending(value => value.Modified)
            .ThenBy(value => value.Name, StringComparer.Ordinal)
            .Take(maximum))
        {
            ReviewDraft draft = await ReadDraftAsync(
                container.GetBlobClient(name),
                cancellationToken);
            results.Add(new StoredReviewDraft(draft, modified));
        }

        return results;
    }

    private static async Task<bool> UploadIfAbsentAsync(
        BlobClient blob,
        byte[] value,
        CancellationToken cancellationToken)
    {
        try
        {
            await blob.UploadAsync(
                BinaryData.FromBytes(value),
                new BlobUploadOptions
                {
                    Conditions = new BlobRequestConditions
                    {
                        IfNoneMatch = ETag.All,
                    },
                },
                cancellationToken);
            return true;
        }
        catch (RequestFailedException exception)
            when (exception.Status
                is (int)HttpStatusCode.Conflict
                or (int)HttpStatusCode.PreconditionFailed)
        {
            return false;
        }
    }

    private static async Task<ReviewDraft> ReadDraftAsync(
        BlobClient blob,
        CancellationToken cancellationToken)
    {
        BlobProperties properties = await blob.GetPropertiesAsync(
            conditions: null,
            cancellationToken);
        if (properties.ContentLength > MaxDraftBytes)
        {
            throw new InvalidOperationException(
                "Stored draft exceeds the admitted size.");
        }

        ReadOnlyMemory<byte>? document =
            await ReadBoundedAsync(
                blob,
                properties.ETag,
                MaxDraftBytes,
                cancellationToken);
        if (document is null)
        {
            throw new InvalidOperationException(
                "Stored draft exceeds the admitted size.");
        }

        ReviewDraft? draft = JsonSerializer.Deserialize<ReviewDraft>(
            document.Value.Span,
            ReadOptions);
        if (draft is null
            || draft.SchemaVersion != 1
            || draft.Kind != "rule_operation_draft"
            || draft.ContentHash != CanonicalJson.HashObjectWithout(
                draft,
                "contentHash"))
        {
            throw new InvalidOperationException(
                "Stored draft is invalid.");
        }

        return draft;
    }

    private static async Task<DraftIdempotencyRecord?>
        ReadIdempotencyAsync(
            BlobClient blob,
            CancellationToken cancellationToken)
    {
        BlobProperties properties = await blob.GetPropertiesAsync(
            conditions: null,
            cancellationToken);
        if (properties.ContentLength > MaxDraftBytes)
        {
            return null;
        }

        ReadOnlyMemory<byte>? document =
            await ReadBoundedAsync(
                blob,
                properties.ETag,
                MaxDraftBytes,
                cancellationToken);
        if (document is null)
        {
            return null;
        }

        DraftIdempotencyRecord? record =
            JsonSerializer.Deserialize<DraftIdempotencyRecord>(
                document.Value.Span,
                ReadOptions);
        return record is not null
            && record.SchemaVersion == 1
            && record.Kind == "draft_idempotency"
            ? record
            : null;
    }

    private static async Task<ReadOnlyMemory<byte>?> ReadBoundedAsync(
        BlobClient blob,
        ETag etag,
        int maximumBytes,
        CancellationToken cancellationToken)
    {
        await using Stream stream = await blob.OpenReadAsync(
            new BlobOpenReadOptions(false)
            {
                BufferSize = 8 * 1024,
                Conditions = new BlobRequestConditions
                {
                    IfMatch = etag,
                },
            },
            cancellationToken);
        using var buffer = new MemoryStream(maximumBytes);
        byte[] chunk = new byte[8 * 1024];
        int total = 0;
        while (true)
        {
            int read = await stream.ReadAsync(
                chunk,
                cancellationToken);
            if (read == 0)
            {
                return buffer.ToArray();
            }

            total += read;
            if (total > maximumBytes)
            {
                return null;
            }

            await buffer.WriteAsync(
                chunk.AsMemory(0, read),
                cancellationToken);
        }
    }

    private static string DraftPath(string id, int version)
    {
        return $"drafts/{id}/v{version}.json";
    }

    private static string IdempotencyPath(string key)
    {
        return $"idempotency/{CanonicalJson.Hash(key)}.json";
    }

    private static bool IsSafeId(string value)
    {
        return value.Length is >= 1 and <= 128
            && Regex.IsMatch(
                value,
                "^[A-Za-z0-9][A-Za-z0-9._:-]*$",
                RegexOptions.CultureInvariant);
    }
}
