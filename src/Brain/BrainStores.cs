using System.Globalization;
using System.Text.Json;
using Azure;
using Azure.Storage.Blobs;
using Azure.Storage.Blobs.Models;
using Azure.Storage.Blobs.Specialized;

namespace Augur.Brain;

public static class BrainContainers
{
    public const string Proposals = "augur-proposals";
    public const string Knowledge = "augur-knowledge";
    public const string Outcomes = "augur-outcomes";
}

public sealed record ProposalPointer(
    string ProposalId,
    string ExpiresAt,
    string ContentHash);

public sealed record AssessmentRecord(
    string Outcome,
    string At,
    string Until);

public interface IProposalStore
{
    // Writes a proposal once. False means the same proposal already exists.
    Task<bool> CreateAsync(
        string proposalId,
        ReadOnlyMemory<byte> content,
        CancellationToken cancellationToken);

    Task DeleteAsync(
        string proposalId,
        CancellationToken cancellationToken);

    Task<ProposalPointer?> GetPointerAsync(
        string targetKey,
        string kind,
        CancellationToken cancellationToken);

    // Claims the one open-proposal slot for a target. False means another
    // proposal for it is still open.
    Task<bool> TryClaimAsync(
        string targetKey,
        string kind,
        ProposalPointer pointer,
        DateTimeOffset now,
        CancellationToken cancellationToken);

    Task<AssessmentRecord?> GetAssessmentAsync(
        string targetKey,
        CancellationToken cancellationToken);

    Task PutAssessmentAsync(
        string targetKey,
        AssessmentRecord record,
        CancellationToken cancellationToken);
}

public sealed record ActiveRule(
    string TargetKey,
    string AzureResourceId,
    string AlertRuleName,
    string OperationId,
    string EvidenceHash);

// What the executor recorded about the rules it manages. Brain only reads it,
// to know which resources already have a rule.
public interface IRuleLedger
{
    Task<ActiveRule?> GetActiveAsync(
        string targetKey,
        CancellationToken cancellationToken);

    Task<IReadOnlyList<ActiveRule>> ListActiveAsync(
        CancellationToken cancellationToken);
}

public sealed class BlobProposalStore(BlobContainerClient container)
    : IProposalStore
{
    public async Task<bool> CreateAsync(
        string proposalId,
        ReadOnlyMemory<byte> content,
        CancellationToken cancellationToken)
    {
        try
        {
            await container
                .GetBlobClient($"records/{proposalId}.json")
                .UploadAsync(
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

    public async Task DeleteAsync(
        string proposalId,
        CancellationToken cancellationToken)
    {
        await container
            .GetBlobClient($"records/{proposalId}.json")
            .DeleteIfExistsAsync(cancellationToken: cancellationToken);
    }

    public async Task<ProposalPointer?> GetPointerAsync(
        string targetKey,
        string kind,
        CancellationToken cancellationToken)
    {
        (ProposalPointer? pointer, _) = await ReadPointerAsync(
            targetKey,
            kind,
            cancellationToken);
        return pointer;
    }

    public async Task<bool> TryClaimAsync(
        string targetKey,
        string kind,
        ProposalPointer pointer,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        (ProposalPointer? current, ETag? etag) = await ReadPointerAsync(
            targetKey,
            kind,
            cancellationToken);
        if (current is not null
            && TryTime(current.ExpiresAt, out DateTimeOffset expires)
            && expires > now)
        {
            return false;
        }

        var conditions = new BlobRequestConditions();
        if (etag is { } existing)
        {
            conditions.IfMatch = existing;
        }
        else
        {
            conditions.IfNoneMatch = ETag.All;
        }

        try
        {
            await container
                .GetBlobClient(PointerName(targetKey, kind))
                .UploadAsync(
                    BinaryData.FromBytes(
                        JsonSerializer.SerializeToUtf8Bytes(
                            pointer,
                            RuntimeJsonOptions.Web)),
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

    public async Task<AssessmentRecord?> GetAssessmentAsync(
        string targetKey,
        CancellationToken cancellationToken)
    {
        try
        {
            BlobDownloadResult download = (await container
                .GetBlobClient($"assessments/{targetKey}.json")
                .DownloadContentAsync(cancellationToken)).Value;
            return JsonSerializer.Deserialize<AssessmentRecord>(
                download.Content.ToMemory().Span,
                RuntimeJsonOptions.Web);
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

    public Task PutAssessmentAsync(
        string targetKey,
        AssessmentRecord record,
        CancellationToken cancellationToken)
    {
        return container
            .GetBlobClient($"assessments/{targetKey}.json")
            .UploadAsync(
                BinaryData.FromBytes(
                    JsonSerializer.SerializeToUtf8Bytes(
                        record,
                        RuntimeJsonOptions.Web)),
                overwrite: true,
                cancellationToken);
    }

    private async Task<(ProposalPointer? Pointer, ETag? ETag)> ReadPointerAsync(
        string targetKey,
        string kind,
        CancellationToken cancellationToken)
    {
        try
        {
            BlobDownloadResult download = (await container
                .GetBlobClient(PointerName(targetKey, kind))
                .DownloadContentAsync(cancellationToken)).Value;
            ProposalPointer? pointer = null;
            try
            {
                pointer = JsonSerializer.Deserialize<ProposalPointer>(
                    download.Content.ToMemory().Span,
                    RuntimeJsonOptions.Web);
            }
            catch (JsonException)
            {
                // A damaged pointer is replaced by the next claim.
            }

            return (pointer, download.Details.ETag);
        }
        catch (RequestFailedException exception)
            when (exception.Status == 404)
        {
            return (null, null);
        }
    }

    private static string PointerName(string targetKey, string kind)
    {
        return $"by-target/{targetKey}-{kind}.json";
    }

    private static bool TryTime(string value, out DateTimeOffset result)
    {
        return DateTimeOffset.TryParseExact(
            value,
            "yyyy-MM-dd'T'HH:mm:ss'Z'",
            CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal
                | DateTimeStyles.AdjustToUniversal,
            out result);
    }
}

public sealed class BlobKnowledgeStore(
    BlobContainerClient container,
    BrainOptions options)
    : IKnowledgeStore, IClassStore, IModelBudget, ILearningSource
{
    private const int Attempts = 5;
    private const int MaximumRecordBytes = 32 * 1024;

    // A lock is leased for a minute, which is longer than a model call is
    // allowed to take, and an instance that wants it waits this long for it.
    private static readonly TimeSpan LockLease = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan LockWait = TimeSpan.FromSeconds(40);
    private static readonly TimeSpan LockPoll = TimeSpan.FromSeconds(1);

    public async Task<LearningListing<KnowledgeRecord>> ListRecordsAsync(
        int limit,
        CancellationToken cancellationToken)
    {
        return await ListAsync<KnowledgeRecord>(
            "records/",
            limit,
            cancellationToken);
    }

    public async Task<LearningListing<ClassProjection>> ListProjectionsAsync(
        int limit,
        CancellationToken cancellationToken)
    {
        return await ListAsync<ClassProjection>(
            "projections/",
            limit,
            cancellationToken);
    }

    // Calls reserved on one UTC day. A day with no blob has had none. A ledger
    // that cannot be read counts as used up, because that is how the Brain
    // reserves a call: it takes none until the ledger can be read.
    public async Task<int> CallsOnAsync(
        DateTimeOffset day,
        CancellationToken cancellationToken)
    {
        try
        {
            BlobDownloadResult download = (await container
                .GetBlobClient($"budget/{day.UtcDateTime:yyyyMMdd}.json")
                .DownloadContentAsync(cancellationToken)).Value;
            using JsonDocument json =
                JsonDocument.Parse(download.Content.ToMemory());
            return json.RootElement.TryGetProperty(
                    "calls",
                    out JsonElement calls)
                && calls.TryGetInt32(out int parsed)
                ? Math.Max(parsed, 0)
                : options.ModelCallsPerDay;
        }
        catch (RequestFailedException exception)
            when (exception.Status == 404)
        {
            return 0;
        }
        catch (JsonException)
        {
            return options.ModelCallsPerDay;
        }
    }

    // Reads one kind of kept record, up to a limit. A listing comes in name
    // order, which is by hash and says nothing about age, so a listing cut
    // short at the limit is reported as such and never as complete. So is one
    // in which a record was missing, too large or could not be read.
    private async Task<LearningListing<T>> ListAsync<T>(
        string prefix,
        int limit,
        CancellationToken cancellationToken)
    {
        var names = new List<(string Name, ETag? Tag)>();
        bool truncated = false;
        await foreach (BlobItem item in container.GetBlobsAsync(
            BlobTraits.None,
            BlobStates.None,
            prefix,
            cancellationToken))
        {
            if (names.Count >= limit)
            {
                truncated = true;
                break;
            }

            if (item.Properties.ContentLength is > 0 and <= MaximumRecordBytes)
            {
                names.Add((item.Name, item.Properties.ETag));
            }
            else
            {
                truncated = true;
            }
        }

        var results = new T?[names.Count];
        int unreadable = 0;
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
                    // The size was checked on the listing. Asking for that
                    // very version keeps a blob that was replaced since then
                    // from getting past the check.
                    var conditions = new BlobRequestConditions
                    {
                        IfMatch = names[index].Tag,
                    };
                    BlobDownloadResult download = (await container
                        .GetBlobClient(names[index].Name)
                        .DownloadContentAsync(
                            new BlobDownloadOptions { Conditions = conditions },
                            token)).Value;
                    results[index] = JsonSerializer.Deserialize<T>(
                        download.Content.ToMemory().Span,
                        RuntimeJsonOptions.Web);
                }
                catch (Exception exception)
                    when (exception is JsonException
                        or RequestFailedException)
                {
                    results[index] = default;
                }

                if (results[index] is null)
                {
                    Interlocked.Increment(ref unreadable);
                }
            });
        return new LearningListing<T>(
            results.OfType<T>().ToArray(),
            truncated || unreadable > 0);
    }

    public async Task<int> CountAsync(
        string classPrefix,
        CancellationToken cancellationToken)
    {
        int count = 0;
        await foreach (BlobItem item in container.GetBlobsAsync(
            BlobTraits.None,
            BlobStates.None,
            $"records/knowledge-{classPrefix}-",
            cancellationToken))
        {
            _ = item;
            count++;
            if (count >= KnowledgeService.MaximumClasses)
            {
                break;
            }
        }

        return count;
    }

    public async Task<ClassProjection?> GetProjectionAsync(
        string id,
        CancellationToken cancellationToken)
    {
        try
        {
            BlobDownloadResult download = (await container
                .GetBlobClient($"projections/{id}.json")
                .DownloadContentAsync(cancellationToken)).Value;
            return JsonSerializer.Deserialize<ClassProjection>(
                download.Content.ToMemory().Span,
                RuntimeJsonOptions.Web);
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

    // The first answer for an id is kept: a later one is written only over a
    // refusal, and only if nobody changed the blob since it was read, so an
    // instance that chose a moment later keeps the properties that are
    // already in use.
    public async Task<ClassProjection> PutProjectionAsync(
        ClassProjection projection,
        CancellationToken cancellationToken)
    {
        BlobClient blob = container.GetBlobClient(
            $"projections/{projection.Id}.json");
        BinaryData content = BinaryData.FromBytes(
            JsonSerializer.SerializeToUtf8Bytes(
                projection,
                RuntimeJsonOptions.Web));
        for (int attempt = 0; attempt < Attempts; attempt++)
        {
            var conditions = new BlobRequestConditions();
            try
            {
                BlobDownloadResult download =
                    (await blob.DownloadContentAsync(cancellationToken)).Value;
                ClassProjection? existing = null;
                try
                {
                    existing = JsonSerializer.Deserialize<ClassProjection>(
                        download.Content.ToMemory().Span,
                        RuntimeJsonOptions.Web);
                }
                catch (JsonException)
                {
                    // A damaged projection is replaced.
                }

                if (existing is { Refused: false })
                {
                    return existing;
                }

                conditions.IfMatch = download.Details.ETag;
            }
            catch (RequestFailedException exception)
                when (exception.Status == 404)
            {
                conditions.IfNoneMatch = ETag.All;
            }

            try
            {
                await blob.UploadAsync(
                    content,
                    new BlobUploadOptions { Conditions = conditions },
                    cancellationToken);
                return projection;
            }
            catch (RequestFailedException exception)
                when (exception.Status is 409 or 412)
            {
                // Another instance wrote first; read what it wrote.
            }
        }

        return projection;
    }

    public async Task<KnowledgeRecord?> GetAsync(
        string id,
        CancellationToken cancellationToken)
    {
        try
        {
            BlobDownloadResult download = (await container
                .GetBlobClient($"records/{id}.json")
                .DownloadContentAsync(cancellationToken)).Value;
            return JsonSerializer.Deserialize<KnowledgeRecord>(
                download.Content.ToMemory().Span,
                RuntimeJsonOptions.Web);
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

    public async Task PutAsync(
        KnowledgeRecord record,
        CancellationToken cancellationToken)
    {
        try
        {
            await container
                .GetBlobClient($"records/{record.Id}.json")
                .UploadAsync(
                    BinaryData.FromBytes(
                        JsonSerializer.SerializeToUtf8Bytes(
                            record,
                            RuntimeJsonOptions.Web)),
                    new BlobUploadOptions
                    {
                        Conditions = new BlobRequestConditions
                        {
                            IfNoneMatch = ETag.All,
                        },
                    },
                    cancellationToken);
        }
        catch (RequestFailedException exception)
            when (exception.Status is 409 or 412)
        {
            // Another instance learned the same thing first; keep its copy.
        }
    }

    // One lock per thing asked of the model, kept as a lease on a small blob
    // so that it falls away by itself if the instance holding it is lost.
    public async Task<IAsyncDisposable?> HoldAsync(
        string name,
        CancellationToken cancellationToken)
    {
        BlobClient blob = container.GetBlobClient($"locks/{name}.lock");
        try
        {
            await blob.UploadAsync(
                BinaryData.FromString("lock"),
                new BlobUploadOptions
                {
                    Conditions = new BlobRequestConditions
                    {
                        IfNoneMatch = ETag.All,
                    },
                },
                cancellationToken);
        }
        catch (RequestFailedException exception)
            when (exception.Status is 409 or 412)
        {
            // The lock blob is there already.
        }

        var lease = new BlobLeaseClient(blob);
        var waited = System.Diagnostics.Stopwatch.StartNew();
        while (true)
        {
            try
            {
                await lease.AcquireAsync(LockLease, null, cancellationToken);
                return new Held(lease);
            }
            catch (RequestFailedException exception)
                when (exception.Status == 409)
            {
                if (waited.Elapsed >= LockWait)
                {
                    return null;
                }

                await Task.Delay(LockPoll, cancellationToken);
            }
        }
    }

    private sealed class Held(BlobLeaseClient lease) : IAsyncDisposable
    {
        public async ValueTask DisposeAsync()
        {
            try
            {
                await lease.ReleaseAsync();
            }
            catch (RequestFailedException)
            {
                // The lease runs out on its own.
            }
        }
    }

    public async Task<bool> TryTakeAsync(
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        BlobClient blob = container.GetBlobClient(
            $"budget/{now.UtcDateTime:yyyyMMdd}.json");
        for (int attempt = 0; attempt < Attempts; attempt++)
        {
            int used = 0;
            var conditions = new BlobRequestConditions();
            try
            {
                BlobDownloadResult download =
                    (await blob.DownloadContentAsync(cancellationToken)).Value;
                using JsonDocument json =
                    JsonDocument.Parse(download.Content.ToMemory());
                used = json.RootElement.TryGetProperty(
                        "calls",
                        out JsonElement calls)
                    && calls.TryGetInt32(out int parsed)
                    ? parsed
                    : options.ModelCallsPerDay;
                conditions.IfMatch = download.Details.ETag;
            }
            catch (RequestFailedException exception)
                when (exception.Status == 404)
            {
                conditions.IfNoneMatch = ETag.All;
            }
            catch (JsonException)
            {
                used = options.ModelCallsPerDay;
                conditions.IfNoneMatch = ETag.All;
            }

            if (used >= options.ModelCallsPerDay)
            {
                return false;
            }

            try
            {
                await blob.UploadAsync(
                    BinaryData.FromString($"{{\"calls\":{used + 1}}}"),
                    new BlobUploadOptions { Conditions = conditions },
                    cancellationToken);
                return true;
            }
            catch (RequestFailedException exception)
                when (exception.Status is 409 or 412)
            {
                // Another instance took a call at the same moment; read again.
            }
        }

        return false;
    }
}

public sealed class BlobRuleLedger(BlobContainerClient container) : IRuleLedger
{
    private const int MaximumTargets = 200;

    public async Task<ActiveRule?> GetActiveAsync(
        string targetKey,
        CancellationToken cancellationToken)
    {
        try
        {
            BlobDownloadResult download = (await container
                .GetBlobClient($"targets/{targetKey}.json")
                .DownloadContentAsync(cancellationToken)).Value;
            return Parse(download.Content.ToString());
        }
        catch (RequestFailedException exception)
            when (exception.Status == 404)
        {
            return null;
        }
    }

    public async Task<IReadOnlyList<ActiveRule>> ListActiveAsync(
        CancellationToken cancellationToken)
    {
        var names = new List<string>();
        await foreach (BlobItem item in container.GetBlobsAsync(
            BlobTraits.None,
            BlobStates.None,
            "targets/",
            cancellationToken))
        {
            names.Add(item.Name);
            if (names.Count >= MaximumTargets)
            {
                break;
            }
        }

        var rules = new ActiveRule?[names.Count];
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
                    rules[index] = Parse(download.Content.ToString());
                }
                catch (RequestFailedException exception)
                    when (exception.Status == 404)
                {
                    rules[index] = null;
                }
            });
        return rules.OfType<ActiveRule>().ToArray();
    }

    public static ActiveRule? Parse(string json)
    {
        try
        {
            using JsonDocument document = JsonDocument.Parse(json);
            JsonElement root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object
                || Text(root, "kind") != "target_state"
                || Text(root, "state") != "active"
                || Text(root, "targetKey") is not { Length: > 0 } key
                || Text(root, "azureResourceId") is not { } resource
                || !ArmIdentifiers.IsResourceId(resource)
                || Text(root, "alertRuleName") is not { Length: > 0 } rule
                || Text(root, "operationId") is not { Length: > 0 } operation)
            {
                return null;
            }

            return new ActiveRule(
                key,
                resource,
                rule,
                operation,
                CanonicalJson.Hash(json));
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
