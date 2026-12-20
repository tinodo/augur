using Azure;
using Azure.Storage.Blobs;
using Azure.Storage.Blobs.Models;
using System.Text.RegularExpressions;

namespace Augur.Hands;

public interface IApprovalStore
{
    Task<ReadOnlyMemory<byte>?> GetAsync(
        string approvalId,
        CancellationToken cancellationToken);
}

public interface IExecutionScopeStore
{
    Task<ReadOnlyMemory<byte>?> GetAsync(
        string scopeId,
        CancellationToken cancellationToken);
}

public interface IExecutionRequestStore
{
    Task<ReadOnlyMemory<byte>?> GetAsync(
        string operationId,
        CancellationToken cancellationToken);
}

public sealed class BlobExecutionRequestStore(
    BlobServiceClient service) : IExecutionRequestStore
{
    public Task<ReadOnlyMemory<byte>?> GetAsync(
        string operationId,
        CancellationToken cancellationToken)
    {
        return BlobStateReader.ReadAsync(
            service.GetBlobContainerClient("augur-requests"),
            operationId,
            cancellationToken);
    }
}

public sealed class BlobApprovalStore(
    BlobServiceClient service) : IApprovalStore
{
    public Task<ReadOnlyMemory<byte>?> GetAsync(
        string approvalId,
        CancellationToken cancellationToken)
    {
        return BlobStateReader.ReadAsync(
            service.GetBlobContainerClient("augur-approvals"),
            approvalId,
            cancellationToken);
    }
}

public sealed class BlobExecutionScopeStore(
    BlobServiceClient service) : IExecutionScopeStore
{
    public Task<ReadOnlyMemory<byte>?> GetAsync(
        string scopeId,
        CancellationToken cancellationToken)
    {
        return BlobStateReader.ReadAsync(
            service.GetBlobContainerClient("augur-scopes"),
            scopeId,
            cancellationToken);
    }
}

internal static class BlobStateReader
{
    public static async Task<ReadOnlyMemory<byte>?> ReadAsync(
        BlobContainerClient container,
        string identifier,
        CancellationToken cancellationToken)
    {
        if (identifier.Length is < 1 or > 128
            || !Regex.IsMatch(
                identifier,
                "^[A-Za-z0-9][A-Za-z0-9._:-]*$",
                RegexOptions.CultureInvariant))
        {
            return null;
        }

        BlobClient blob = container.GetBlobClient(
            $"records/{identifier}.json");
        try
        {
            BlobProperties properties =
                await blob.GetPropertiesAsync(
                    conditions: null,
                    cancellationToken);
            if (properties.ContentLength
                > HandsExecutionParser.MaxStateBytes)
            {
                return null;
            }

            return await ReadBoundedAsync(
                blob,
                properties.ETag,
                HandsExecutionParser.MaxStateBytes,
                cancellationToken);
        }
        catch (RequestFailedException exception)
            when (exception.Status == 404)
        {
            return null;
        }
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
}
