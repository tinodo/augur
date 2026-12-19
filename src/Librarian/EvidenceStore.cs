using Azure;
using Azure.Storage.Blobs;
using Azure.Storage.Blobs.Models;

namespace Augur.Librarian;

public interface IEvidenceRecordStore
{
    Task<ReadOnlyMemory<byte>?> GetAsync(
        string evidenceId,
        CancellationToken cancellationToken);
}

public sealed class BlobEvidenceRecordStore(
    BlobContainerClient container) : IEvidenceRecordStore
{
    public async Task<ReadOnlyMemory<byte>?> GetAsync(
        string evidenceId,
        CancellationToken cancellationToken)
    {
        if (!ProviderEvidenceParser.IsSafeIdentifier(evidenceId))
        {
            return null;
        }

        BlobClient blob = container.GetBlobClient(
            $"records/{evidenceId}.json");
        try
        {
            BlobProperties properties =
                await blob.GetPropertiesAsync(
                    conditions: null,
                    cancellationToken);
            if (properties.ContentLength
                > ProviderEvidenceParser.MaxEvidenceBytes)
            {
                return null;
            }

            return await BlobRead.ReadBoundedAsync(
                blob,
                properties.ETag,
                ProviderEvidenceParser.MaxEvidenceBytes,
                cancellationToken);
        }
        catch (RequestFailedException exception)
            when (exception.Status == 404)
        {
            return null;
        }
    }

    internal static class BlobRead
    {
        public static async Task<ReadOnlyMemory<byte>?> ReadBoundedAsync(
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
    }
}

public sealed class EvidenceBoundaryService(
    IEvidenceRecordStore store,
    ProviderEvidenceParser parser,
    TimeProvider timeProvider)
{
    public async Task<EvidenceLookup> GetCurrentAsync(
        string evidenceId,
        CancellationToken cancellationToken)
    {
        if (!ProviderEvidenceParser.IsSafeIdentifier(evidenceId))
        {
            return EvidenceLookup.Invalid;
        }

        ReadOnlyMemory<byte>? document = await store.GetAsync(
            evidenceId,
            cancellationToken);
        if (document is null)
        {
            return EvidenceLookup.NotFound;
        }

        if (!parser.TryParse(
                document.Value,
                out ProviderEvidence? evidence)
            || evidence is null
            || evidence.Id != evidenceId)
        {
            return EvidenceLookup.Invalid;
        }

        if (DateTimeOffset.Parse(evidence.ExpiresAt) <=
            timeProvider.GetUtcNow())
        {
            return EvidenceLookup.Expired;
        }

        return EvidenceLookup.Found(evidence);
    }
}

public sealed record EvidenceLookup(
    EvidenceLookupStatus Status,
    ProviderEvidence? Evidence)
{
    public static EvidenceLookup Invalid { get; } =
        new(EvidenceLookupStatus.Invalid, null);

    public static EvidenceLookup NotFound { get; } =
        new(EvidenceLookupStatus.NotFound, null);

    public static EvidenceLookup Expired { get; } =
        new(EvidenceLookupStatus.Expired, null);

    public static EvidenceLookup Found(ProviderEvidence evidence)
    {
        return new EvidenceLookup(
            EvidenceLookupStatus.Found,
            evidence);
    }
}

public enum EvidenceLookupStatus
{
    Found,
    NotFound,
    Invalid,
    Expired,
}
