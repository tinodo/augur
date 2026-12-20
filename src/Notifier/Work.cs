using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;
using Azure;
using Azure.Storage.Blobs;
using Azure.Storage.Blobs.Models;

namespace Augur.Notifier;

public enum WorkState
{
    Pending,
    Waiting,
    Applied,
    Failed,
    Denied,
    Expired,
}

// What the Notifier needs to know about one proposed change: which resource
// it is for, how old it is and where it stands. Nothing about the change
// itself, because a message is only a pointer to the console.
public sealed record WorkItem(
    string Id,
    string ResourceId,
    DateTimeOffset CreatedAt,
    DateTimeOffset ExpiresAt,
    WorkState State,
    DateTimeOffset? FinishedAt);

public sealed record ProposalFacts(
    string Id,
    string OperationId,
    string ApprovalId,
    string ResourceId,
    DateTimeOffset CreatedAt,
    DateTimeOffset ExpiresAt);

public static class ProposalReader
{
    public const int MaximumBytes = 64 * 1024;

    private static readonly Regex ProposalId =
        new("^proposal-[0-9a-f]{32}$", RegexOptions.CultureInvariant);

    private static readonly Regex OperationId =
        new("^operation-[0-9a-f]{32}$", RegexOptions.CultureInvariant);

    private static readonly Regex ApprovalId =
        new("^approval-[0-9a-f]{32}$", RegexOptions.CultureInvariant);

    // A light read of what the Brain wrote. The console checks the whole
    // proposal before anyone can approve it; here only the few fields that
    // say which resource it is about and how long it lives are taken, and a
    // proposal that does not have them is left out.
    public static ProposalFacts? TryRead(ReadOnlySpan<byte> content)
    {
        if (content.Length is 0 or > MaximumBytes)
        {
            return null;
        }

        try
        {
            using JsonDocument document = JsonDocument.Parse(
                content.ToArray(),
                new JsonDocumentOptions { MaxDepth = 32 });
            JsonElement root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object
                || Text(root, "kind") != "proposal"
                || !root.TryGetProperty("schemaVersion", out JsonElement schema)
                || schema.ValueKind != JsonValueKind.Number
                || !schema.TryGetInt32(out int version)
                || version != 1
                || Text(root, "id") is not { } id
                || !ProposalId.IsMatch(id)
                || !Time(root, "createdAt", out DateTimeOffset created)
                || !Time(root, "expiresAt", out DateTimeOffset expires)
                || Child(root, "request", "operation") is not { } operation
                || Text(operation, "id") is not { } operationId
                || !OperationId.IsMatch(operationId)
                || Text(operation, "approvalRef") is not { } approvalId
                || !ApprovalId.IsMatch(approvalId)
                || Child(root, "scope", "target") is not { } target
                || Text(target, "azureResourceId") is not { } resource
                || resource.Length > 1_024
                || !resource.StartsWith(
                    "/subscriptions/",
                    StringComparison.OrdinalIgnoreCase)
                || resource.Any(char.IsControl))
            {
                return null;
            }

            return new ProposalFacts(
                id,
                operationId,
                approvalId,
                resource,
                created,
                expires);
        }
        catch (Exception exception)
            when (exception is JsonException or InvalidOperationException)
        {
            return null;
        }
    }

    private static JsonElement? Child(
        JsonElement root,
        string first,
        string second)
    {
        return root.TryGetProperty(first, out JsonElement a)
            && a.ValueKind == JsonValueKind.Object
            && a.TryGetProperty(second, out JsonElement b)
            && b.ValueKind == JsonValueKind.Object
                ? b
                : null;
    }

    private static string? Text(JsonElement element, string name)
    {
        return element.TryGetProperty(name, out JsonElement value)
            && value.ValueKind == JsonValueKind.String
                ? value.GetString()
                : null;
    }

    private static bool Time(
        JsonElement element,
        string name,
        out DateTimeOffset value)
    {
        value = default;
        return Text(element, name) is { } text
            && DateTimeOffset.TryParse(
                text,
                CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal
                    | DateTimeStyles.AdjustToUniversal,
                out value);
    }
}

public interface IWorkSource
{
    Task<IReadOnlyList<WorkItem>> LoadAsync(
        DateTimeOffset now,
        CancellationToken cancellationToken);
}

// Reads the proposals Augur wrote and what became of them. Nothing here is
// written: the Notifier can read these containers and no more.
public sealed class BlobWorkSource(
    BlobContainerClient proposals,
    BlobContainerClient approvals,
    BlobContainerClient outcomes) : IWorkSource
{
    public async Task<IReadOnlyList<WorkItem>> LoadAsync(
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        Task<IReadOnlyList<ProposalFacts>> proposalTask =
            ReadProposalsAsync(now, cancellationToken);
        Task<HashSet<string>> approvalTask =
            ListApprovalsAsync(cancellationToken);
        Task<Dictionary<string, (string Status, DateTimeOffset At)>> outcomeTask =
            ListOutcomesAsync(cancellationToken);
        await Task.WhenAll(proposalTask, approvalTask, outcomeTask);

        HashSet<string> approved = approvalTask.Result;
        var items = new List<WorkItem>();
        foreach (ProposalFacts facts in proposalTask.Result)
        {
            WorkState state;
            DateTimeOffset? finished = null;
            if (outcomeTask.Result.TryGetValue(
                facts.OperationId,
                out (string Status, DateTimeOffset At) outcome))
            {
                finished = outcome.At;
                state = outcome.Status switch
                {
                    "applied" => WorkState.Applied,
                    "failed" => WorkState.Failed,
                    _ => WorkState.Denied,
                };
            }
            else if (approved.Contains(facts.ApprovalId))
            {
                state = WorkState.Waiting;
            }
            else
            {
                state = now >= facts.ExpiresAt
                    ? WorkState.Expired
                    : WorkState.Pending;
            }

            items.Add(
                new WorkItem(
                    facts.Id,
                    facts.ResourceId,
                    facts.CreatedAt,
                    facts.ExpiresAt,
                    state,
                    finished));
        }

        return items;
    }

    private async Task<IReadOnlyList<ProposalFacts>> ReadProposalsAsync(
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        var candidates = new List<(string Name, DateTimeOffset Modified)>();
        DateTimeOffset oldest = now
            - NotifierLimits.Lookback
            - TimeSpan.FromDays(1);
        await foreach (BlobItem item in proposals.GetBlobsAsync(
            BlobTraits.None,
            BlobStates.None,
            "records/",
            cancellationToken))
        {
            DateTimeOffset modified = item.Properties.LastModified
                ?? DateTimeOffset.MinValue;
            if (item.Properties.ContentLength is > 0 and <= ProposalReader.MaximumBytes
                && modified >= oldest)
            {
                candidates.Add((item.Name, modified));
            }
        }

        string[] names = candidates
            .OrderByDescending(item => item.Modified)
            .Take(NotifierLimits.ProposalLimit)
            .Select(item => item.Name)
            .ToArray();
        var facts = new ProposalFacts?[names.Length];
        await Parallel.ForEachAsync(
            Enumerable.Range(0, names.Length),
            new ParallelOptions
            {
                MaxDegreeOfParallelism = 6,
                CancellationToken = cancellationToken,
            },
            async (index, token) =>
            {
                try
                {
                    Response<BlobDownloadResult> download = await proposals
                        .GetBlobClient(names[index])
                        .DownloadContentAsync(token);
                    facts[index] = ProposalReader.TryRead(
                        download.Value.Content.ToMemory().Span);
                }
                catch (RequestFailedException exception)
                    when (exception.Status == 404)
                {
                    facts[index] = null;
                }
            });
        return facts.OfType<ProposalFacts>().ToArray();
    }

    private async Task<HashSet<string>> ListApprovalsAsync(
        CancellationToken cancellationToken)
    {
        var ids = new HashSet<string>(StringComparer.Ordinal);
        await foreach (BlobItem item in approvals.GetBlobsAsync(
            BlobTraits.None,
            BlobStates.None,
            "records/",
            cancellationToken))
        {
            if (item.Name.EndsWith(".json", StringComparison.Ordinal))
            {
                ids.Add(item.Name["records/".Length..^".json".Length]);
            }
        }

        return ids;
    }

    private async Task<Dictionary<string, (string Status, DateTimeOffset At)>>
        ListOutcomesAsync(CancellationToken cancellationToken)
    {
        var results = new Dictionary<string, (string, DateTimeOffset)>(
            StringComparer.Ordinal);
        await foreach (BlobItem item in outcomes.GetBlobsAsync(
            BlobTraits.Metadata,
            BlobStates.None,
            "records/",
            cancellationToken))
        {
            if (item.Metadata is { } metadata
                && metadata.TryGetValue("status", out string? status)
                && item.Name.EndsWith(".json", StringComparison.Ordinal))
            {
                results[item.Name["records/".Length..^".json".Length]] = (
                    status,
                    item.Properties.LastModified
                        ?? DateTimeOffset.MinValue);
            }

            if (results.Count >= 2_000)
            {
                break;
            }
        }

        return results;
    }
}
