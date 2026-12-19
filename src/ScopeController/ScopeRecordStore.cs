using Azure;
using Azure.Storage.Blobs;
using Azure.Storage.Blobs.Models;

namespace Augur.ScopeController;

public interface IScopeRecordStore
{
    Task<ReadOnlyMemory<byte>?> GetAsync(
        string scopeId,
        CancellationToken cancellationToken);
}

public sealed class BlobScopeRecordStore(
    BlobContainerClient container) : IScopeRecordStore
{
    public async Task<ReadOnlyMemory<byte>?> GetAsync(
        string scopeId,
        CancellationToken cancellationToken)
    {
        if (!ScopeRecordParser.IsSafeIdentifier(scopeId))
        {
            return null;
        }

        BlobClient blob = container.GetBlobClient(
            $"records/{scopeId}.json");
        BlobProperties properties;
        try
        {
            properties = await blob.GetPropertiesAsync(
                conditions: null,
                cancellationToken);
            if (properties.ContentLength
                > ScopeRecordParser.MaxRecordBytes)
            {
                return null;
            }

            return await BlobRead.ReadBoundedAsync(
                blob,
                properties.ETag,
                ScopeRecordParser.MaxRecordBytes,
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

public sealed class ScopeRecordService(
    IScopeRecordStore store,
    ScopeRecordParser parser,
    TimeProvider timeProvider)
{
    public async Task<ScopeLookup> GetCurrentAsync(
        string scopeId,
        CancellationToken cancellationToken)
    {
        if (!ScopeRecordParser.IsSafeIdentifier(scopeId))
        {
            return ScopeLookup.Invalid;
        }

        ReadOnlyMemory<byte>? document = await store.GetAsync(
            scopeId,
            cancellationToken);
        if (document is null)
        {
            return ScopeLookup.NotFound;
        }

        if (!parser.TryParse(document.Value, out ScopeRecord? record)
            || record is null
            || !string.Equals(
                record.Id,
                scopeId,
                StringComparison.Ordinal))
        {
            return ScopeLookup.Invalid;
        }

        if (!record.Enabled
            || DateTimeOffset.Parse(record.ExpiresAt) <=
                timeProvider.GetUtcNow())
        {
            return ScopeLookup.Expired;
        }

        return ScopeLookup.Found(record);
    }
}

public sealed record ScopeLookup(
    ScopeLookupStatus Status,
    ScopeRecord? Record)
{
    public static ScopeLookup Invalid { get; } =
        new(ScopeLookupStatus.Invalid, null);

    public static ScopeLookup NotFound { get; } =
        new(ScopeLookupStatus.NotFound, null);

    public static ScopeLookup Expired { get; } =
        new(ScopeLookupStatus.Expired, null);

    public static ScopeLookup Found(ScopeRecord record)
    {
        return new ScopeLookup(ScopeLookupStatus.Found, record);
    }
}

public enum ScopeLookupStatus
{
    Found,
    NotFound,
    Invalid,
    Expired,
}
