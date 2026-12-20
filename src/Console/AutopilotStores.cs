using System.Text.Json;
using System.Text.RegularExpressions;
using Azure;
using Azure.Storage.Blobs;
using Azure.Storage.Blobs.Models;
using Azure.Storage.Queues;

namespace Augur.OperatorConsole;

public static class AutopilotContainers
{
    public const string Proposals = "augur-proposals";
    public const string Requests = "augur-requests";
    public const string Scopes = "augur-scopes";
    public const string Approvals = "augur-approvals";
    public const string Outcomes = "augur-outcomes";
}

public static class AutopilotQueues
{
    public const string ApprovedOperations = "augur-approved-operations";
    public const string Assessments = "augur-reconcile";
}

public sealed record ProposalBlob(
    string Id,
    byte[] Content,
    DateTimeOffset LastModified);

public interface IProposalReader
{
    Task<IReadOnlyList<ProposalBlob>> ListAsync(
        int limit,
        CancellationToken cancellationToken);

    Task<byte[]?> GetRawAsync(
        string proposalId,
        CancellationToken cancellationToken);
}

public sealed class BlobProposalReader(BlobContainerClient container)
    : IProposalReader
{
    private static readonly Regex Id =
        new("^proposal-[0-9a-f]{32}$", RegexOptions.CultureInvariant);

    public async Task<IReadOnlyList<ProposalBlob>> ListAsync(
        int limit,
        CancellationToken cancellationToken)
    {
        var newest = new NewestBlobs(limit);
        await foreach (BlobItem item in container.GetBlobsAsync(
            BlobTraits.None,
            BlobStates.None,
            "records/",
            cancellationToken))
        {
            if (item.Properties.ContentLength is > 0 and <= 64 * 1024)
            {
                newest.Add(
                    item.Name,
                    item.Properties.LastModified
                        ?? DateTimeOffset.MinValue);
            }
        }

        (string Name, DateTimeOffset Modified)[] selected =
            newest.Newest();
        var results = new ProposalBlob?[selected.Length];
        await Parallel.ForEachAsync(
            Enumerable.Range(0, selected.Length),
            new ParallelOptions
            {
                MaxDegreeOfParallelism = 6,
                CancellationToken = cancellationToken,
            },
            async (index, token) =>
            {
                try
                {
                    BlobDownloadResult download = (await container
                        .GetBlobClient(selected[index].Name)
                        .DownloadContentAsync(token)).Value;
                    string name = selected[index].Name;
                    results[index] = new ProposalBlob(
                        name["records/".Length..^".json".Length],
                        download.Content.ToArray(),
                        selected[index].Modified);
                }
                catch (RequestFailedException exception)
                    when (exception.Status == 404)
                {
                    results[index] = null;
                }
            });
        return results.OfType<ProposalBlob>().ToArray();
    }

    public async Task<byte[]?> GetRawAsync(
        string proposalId,
        CancellationToken cancellationToken)
    {
        if (!Id.IsMatch(proposalId))
        {
            return null;
        }

        try
        {
            BlobDownloadResult download = (await container
                .GetBlobClient($"records/{proposalId}.json")
                .DownloadContentAsync(cancellationToken)).Value;
            return download.Content.ToMemory().Length
                <= ProposalValidator.MaximumBytes
                ? download.Content.ToArray()
                : null;
        }
        catch (RequestFailedException exception)
            when (exception.Status == 404)
        {
            return null;
        }
    }
}

public sealed record OutcomeEntry(
    string OperationId,
    string Status,
    string Operation,
    string Reason,
    DateTimeOffset Completed);

public sealed record TargetEntry(
    string TargetKey,
    string AzureResourceId,
    string AlertRuleName,
    string? AlertRuleId,
    string OperationId,
    long CostMicrosUsd,
    string State,
    DateTimeOffset UpdatedAt);

public interface IOutcomeReader
{
    Task<IReadOnlyList<OutcomeEntry>> ListOutcomesAsync(
        CancellationToken cancellationToken);

    Task<OutcomeEntry?> GetOutcomeAsync(
        string operationId,
        CancellationToken cancellationToken);

    Task<IReadOnlyList<TargetEntry>> ListTargetsAsync(
        CancellationToken cancellationToken);
}

// Reads what Hands recorded. The summary of each outcome rides in blob
// metadata, so a long history is listed without opening every blob.
public sealed class BlobOutcomeReader(BlobContainerClient container)
    : IOutcomeReader
{
    private const int MaximumTargets = 200;

    public async Task<OutcomeEntry?> GetOutcomeAsync(
        string operationId,
        CancellationToken cancellationToken)
    {
        try
        {
            BlobProperties properties = (await container
                .GetBlobClient($"records/{operationId}.json")
                .GetPropertiesAsync(cancellationToken: cancellationToken))
                .Value;
            return properties.Metadata.TryGetValue(
                    "status",
                    out string? status)
                && properties.Metadata.TryGetValue(
                    "operation",
                    out string? operation)
                ? new OutcomeEntry(
                    operationId,
                    status,
                    operation,
                    properties.Metadata.TryGetValue(
                        "reason",
                        out string? reason)
                        ? reason
                        : string.Empty,
                    properties.LastModified)
                : null;
        }
        catch (RequestFailedException exception)
            when (exception.Status == 404)
        {
            return null;
        }
    }

    public async Task<IReadOnlyList<OutcomeEntry>> ListOutcomesAsync(
        CancellationToken cancellationToken)
    {
        var entries = new List<OutcomeEntry>();
        await foreach (BlobItem item in container.GetBlobsAsync(
            BlobTraits.Metadata,
            BlobStates.None,
            "records/",
            cancellationToken))
        {
            IDictionary<string, string>? metadata = item.Metadata;
            if (metadata is null
                || !metadata.TryGetValue("status", out string? status)
                || !metadata.TryGetValue("operation", out string? operation))
            {
                continue;
            }

            metadata.TryGetValue("reason", out string? reason);
            string operationId = item.Name["records/".Length..^".json".Length];
            entries.Add(
                new OutcomeEntry(
                    operationId,
                    status,
                    operation,
                    reason ?? string.Empty,
                    item.Properties.LastModified
                        ?? DateTimeOffset.MinValue));
            if (entries.Count >= 1_000)
            {
                break;
            }
        }

        return entries;
    }

    public async Task<IReadOnlyList<TargetEntry>> ListTargetsAsync(
        CancellationToken cancellationToken)
    {
        var names = new List<string>();
        await foreach (BlobItem item in container.GetBlobsAsync(
            BlobTraits.None,
            BlobStates.None,
            "targets/",
            cancellationToken))
        {
            if (item.Properties.ContentLength is > 0 and <= 16 * 1024)
            {
                names.Add(item.Name);
            }

            if (names.Count >= MaximumTargets)
            {
                break;
            }
        }

        var results = new TargetEntry?[names.Count];
        await Parallel.ForEachAsync(
            Enumerable.Range(0, names.Count),
            new ParallelOptions
            {
                MaxDegreeOfParallelism = 6,
                CancellationToken = cancellationToken,
            },
            async (index, token) =>
            {
                try
                {
                    BlobDownloadResult download = (await container
                        .GetBlobClient(names[index])
                        .DownloadContentAsync(token)).Value;
                    results[index] = Parse(download.Content.ToMemory());
                }
                catch (RequestFailedException exception)
                    when (exception.Status == 404)
                {
                    results[index] = null;
                }
            });
        return results.OfType<TargetEntry>().ToArray();
    }

    public static TargetEntry? Parse(ReadOnlyMemory<byte> content)
    {
        try
        {
            using JsonDocument json = JsonDocument.Parse(content);
            JsonElement root = json.RootElement;
            if (root.ValueKind != JsonValueKind.Object
                || Text(root, "kind") != "target_state"
                || Text(root, "targetKey") is not { Length: > 0 } key
                || Text(root, "azureResourceId") is not { } resource
                || !ArmIds.IsResourceId(resource)
                || Text(root, "alertRuleName") is not { Length: > 0 } rule
                || Text(root, "operationId") is not { Length: > 0 } operation
                || Text(root, "state") is not ("active" or "removed")
                || !root.TryGetProperty("costMicrosUsd", out JsonElement cost)
                || !cost.TryGetInt64(out long micros)
                || micros is < 0 or > 100_000_000
                || !DateTimeOffset.TryParse(
                    Text(root, "updatedAt"),
                    System.Globalization.CultureInfo.InvariantCulture,
                    System.Globalization.DateTimeStyles.AssumeUniversal
                        | System.Globalization.DateTimeStyles
                            .AdjustToUniversal,
                    out DateTimeOffset updated))
            {
                return null;
            }

            return new TargetEntry(
                key,
                resource,
                rule,
                Text(root, "alertRuleId"),
                operation,
                micros,
                Text(root, "state")!,
                updated);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static string? Text(JsonElement element, string name)
    {
        return element.TryGetProperty(name, out JsonElement value)
            && value.ValueKind == JsonValueKind.String
            ? value.GetString()
            : null;
    }
}

public sealed class DecisionConflictException(string message)
    : Exception(message);

// The decision store belongs to the console alone. Hands reads it, but
// nothing else can write the approvals, scopes and requests it trusts.
public interface IDecisionStore
{
    Task PutRequestAsync(
        string operationId,
        ReadOnlyMemory<byte> request,
        CancellationToken cancellationToken);

    Task PutScopeAsync(
        string scopeId,
        ReadOnlyMemory<byte> scope,
        CancellationToken cancellationToken);

    Task PutApprovalAsync(
        string approvalId,
        ReadOnlyMemory<byte> approval,
        string operationHash,
        CancellationToken cancellationToken);

    Task PutAuditAsync(
        string approvalId,
        ReadOnlyMemory<byte> audit,
        CancellationToken cancellationToken);

    Task<ISet<string>> ListApprovalIdsAsync(
        CancellationToken cancellationToken);

    // The operation hash of an approval already recorded under this id, or
    // null when none exists.
    Task<string?> GetApprovalOperationHashAsync(
        string approvalId,
        CancellationToken cancellationToken);

    Task<byte[]?> GetRequestAsync(
        string operationId,
        CancellationToken cancellationToken);

    Task DeleteOutcomeAsync(
        string operationId,
        CancellationToken cancellationToken);
}

public sealed class BlobDecisionStore(BlobServiceClient service)
    : IDecisionStore
{
    public async Task<string?> GetApprovalOperationHashAsync(
        string approvalId,
        CancellationToken cancellationToken)
    {
        try
        {
            BlobDownloadResult download = (await Container(
                    AutopilotContainers.Approvals)
                .GetBlobClient($"records/{approvalId}.json")
                .DownloadContentAsync(cancellationToken)).Value;
            using JsonDocument json =
                JsonDocument.Parse(download.Content.ToMemory());
            return json.RootElement.TryGetProperty(
                    "operationHash",
                    out JsonElement hash)
                && hash.ValueKind == JsonValueKind.String
                ? hash.GetString()
                : string.Empty;
        }
        catch (RequestFailedException exception)
            when (exception.Status == 404)
        {
            return null;
        }
        catch (JsonException)
        {
            return string.Empty;
        }
    }

    public async Task<byte[]?> GetRequestAsync(
        string operationId,
        CancellationToken cancellationToken)
    {
        try
        {
            BlobDownloadResult download = (await Container(
                    AutopilotContainers.Requests)
                .GetBlobClient($"records/{operationId}.json")
                .DownloadContentAsync(cancellationToken)).Value;
            return download.Content.ToArray();
        }
        catch (RequestFailedException exception)
            when (exception.Status == 404)
        {
            return null;
        }
    }

    public async Task PutRequestAsync(
        string operationId,
        ReadOnlyMemory<byte> request,
        CancellationToken cancellationToken)
    {
        BlobClient blob = Container(AutopilotContainers.Requests)
            .GetBlobClient($"records/{operationId}.json");
        if (await TryCreateAsync(blob, request, cancellationToken))
        {
            return;
        }

        // The same approved request may be sent again; a different one under
        // the same id never replaces it.
        BlobDownloadResult existing =
            (await blob.DownloadContentAsync(cancellationToken)).Value;
        if (!existing.Content.ToMemory().Span.SequenceEqual(request.Span))
        {
            throw new DecisionConflictException(
                "A different request is already recorded for this operation.");
        }
    }

    public Task PutScopeAsync(
        string scopeId,
        ReadOnlyMemory<byte> scope,
        CancellationToken cancellationToken)
    {
        return Container(AutopilotContainers.Scopes)
            .GetBlobClient($"records/{scopeId}.json")
            .UploadAsync(
                BinaryData.FromBytes(scope),
                overwrite: true,
                cancellationToken);
    }

    public async Task PutApprovalAsync(
        string approvalId,
        ReadOnlyMemory<byte> approval,
        string operationHash,
        CancellationToken cancellationToken)
    {
        BlobClient blob = Container(AutopilotContainers.Approvals)
            .GetBlobClient($"records/{approvalId}.json");
        if (await TryCreateAsync(blob, approval, cancellationToken))
        {
            return;
        }

        // An earlier click already recorded this approval; it must be for
        // the same operation.
        BlobDownloadResult existing =
            (await blob.DownloadContentAsync(cancellationToken)).Value;
        using JsonDocument json =
            JsonDocument.Parse(existing.Content.ToMemory());
        if (!json.RootElement.TryGetProperty(
                "operationHash",
                out JsonElement hash)
            || hash.GetString() != operationHash)
        {
            throw new DecisionConflictException(
                "A different approval is already recorded.");
        }
    }

    public async Task PutAuditAsync(
        string approvalId,
        ReadOnlyMemory<byte> audit,
        CancellationToken cancellationToken)
    {
        // Only called while no approval exists for this id, so anything
        // already here was left by an attempt that never recorded one.
        await Container(AutopilotContainers.Approvals)
            .GetBlobClient($"audit/{approvalId}.json")
            .UploadAsync(
                BinaryData.FromBytes(audit),
                overwrite: true,
                cancellationToken);
    }

    public async Task<ISet<string>> ListApprovalIdsAsync(
        CancellationToken cancellationToken)
    {
        var ids = new HashSet<string>(StringComparer.Ordinal);
        await foreach (BlobItem item in Container(
                AutopilotContainers.Approvals)
            .GetBlobsAsync(
                BlobTraits.None,
                BlobStates.None,
                "records/",
                cancellationToken))
        {
            ids.Add(item.Name["records/".Length..^".json".Length]);
        }

        return ids;
    }

    public async Task DeleteOutcomeAsync(
        string operationId,
        CancellationToken cancellationToken)
    {
        BlobContainerClient outcomes =
            Container(AutopilotContainers.Outcomes);
        await outcomes
            .GetBlobClient($"records/{operationId}.json")
            .DeleteIfExistsAsync(cancellationToken: cancellationToken);
        await outcomes
            .GetBlobClient($"claims/{operationId}.json")
            .DeleteIfExistsAsync(cancellationToken: cancellationToken);
    }

    private BlobContainerClient Container(string name)
    {
        return service.GetBlobContainerClient(name);
    }

    private static async Task<bool> TryCreateAsync(
        BlobClient blob,
        ReadOnlyMemory<byte> content,
        CancellationToken cancellationToken)
    {
        try
        {
            await blob.UploadAsync(
                BinaryData.FromBytes(content),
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
            when (exception.Status is 409 or 412)
        {
            return false;
        }
    }
}

public interface IOperationDispatcher
{
    Task EnqueueOperationAsync(
        string operationId,
        CancellationToken cancellationToken);

    Task EnqueueAssessmentAsync(
        CancellationToken cancellationToken);
}

// The queue message is only a pointer to an approved operation. Everything
// Hands acts on is read from the decision store.
public sealed class QueueOperationDispatcher(QueueServiceClient service)
    : IOperationDispatcher
{
    public Task EnqueueOperationAsync(
        string operationId,
        CancellationToken cancellationToken)
    {
        return service
            .GetQueueClient(AutopilotQueues.ApprovedOperations)
            .SendMessageAsync(operationId, cancellationToken);
    }

    public Task EnqueueAssessmentAsync(
        CancellationToken cancellationToken)
    {
        return service
            .GetQueueClient(AutopilotQueues.Assessments)
            .SendMessageAsync(
                "{\"reason\":\"owner_requested\"}",
                cancellationToken);
    }
}
