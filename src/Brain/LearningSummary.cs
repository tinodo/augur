using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;
using Azure;
using Azure.Storage.Blobs;
using Azure.Storage.Blobs.Models;
using Microsoft.Extensions.Logging;

namespace Augur.Brain;

// What the console may show about what Augur has learned. It is built from the
// records Brain keeps, field by field, so nothing else can reach the console:
// no resource name and no identifier, only a resource type, the bounded facts
// that told one size or tier from another, and what the model chose to watch.
public sealed record LearningSignalView(
    string Metric,
    string Aggregation,
    string Operator,
    string Form,
    decimal Threshold,
    string Statistic,
    decimal Factor,
    string Window,
    string Frequency,
    int Severity,
    string Rationale);

public sealed record LearningClassView(
    IReadOnlyList<ClassFact> Facts,
    string LearnedAt,
    IReadOnlyList<LearningSignalView> Signals);

public sealed record LearningTypeView(
    string Type,
    IReadOnlyList<string> ClassProperties,
    bool ProjectionRefused,
    IReadOnlyList<LearningClassView> Classes);

// Calls reserved on one UTC day, including those that gave no answer, against
// the limit Brain enforces. The limit is Brain's own setting, never a guess.
public sealed record LearningBudget(string Day, int Used, int Limit);

public sealed record LearningSummary(
    int SchemaVersion,
    string Kind,
    string AsOf,
    LearningBudget Budget,
    IReadOnlyList<LearningTypeView> Types,
    bool Truncated);

public sealed record LearningListing<T>(
    IReadOnlyList<T> Items,
    bool Truncated);

public interface ILearningSource
{
    Task<LearningListing<KnowledgeRecord>> ListRecordsAsync(
        int limit,
        CancellationToken cancellationToken);

    Task<LearningListing<ClassProjection>> ListProjectionsAsync(
        int limit,
        CancellationToken cancellationToken);

    Task<int> CallsOnAsync(
        DateTimeOffset day,
        CancellationToken cancellationToken);
}

public interface ILearningSummaryStore
{
    Task PutAsync(
        LearningSummary summary,
        CancellationToken cancellationToken);
}

// Publishes the summary again whenever something new was learned, and with
// each reconcile pass. A failure to publish never fails an assessment.
public interface ILearningSummaryPublisher
{
    Task RefreshAsync(CancellationToken cancellationToken);
}

public static partial class LearningSummaryBuilder
{
    public const int SchemaVersion = 1;
    public const string Kind = "learning_summary";
    public const int MaximumTypes = 100;
    public const int MaximumSignals = KnowledgeValidator.MaximumSignals;

    // The console refuses a summary over 256 KiB, so the writer stops well
    // short of it. When what was learned does not fit, the newest types stay
    // and the summary says it is incomplete.
    public const int MaximumBytes = 192 * 1024;

    private const int EnvelopeBytes = 2048;

    private static readonly string[] Aggregations =
        ["Average", "Minimum", "Maximum", "Total", "Count"];

    private static readonly string[] Operators =
        ["GreaterThan", "GreaterThanOrEqual", "LessThan", "LessThanOrEqual"];

    private static readonly string[] Forms =
        [ThresholdForms.Fixed, ThresholdForms.Baseline];

    private static readonly string[] Statistics =
        ["none", "median", "p95", "p99", "max"];

    private static readonly string[] Durations =
        ["PT1M", "PT5M", "PT15M", "PT30M", "PT1H", "PT6H", "PT12H", "P1D"];

    [GeneratedRegex("^[A-Za-z0-9]+(\\.[A-Za-z0-9]+)*/[A-Za-z0-9._/-]{1,100}$")]
    private static partial Regex PlainType();

    [GeneratedRegex("^[A-Za-z][A-Za-z0-9]*(\\.[A-Za-z][A-Za-z0-9]*)*$")]
    private static partial Regex PlainPath();

    [GeneratedRegex("^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")]
    private static partial Regex PlainMetric();

    public static LearningSummary Build(
        IEnumerable<KnowledgeRecord> records,
        IEnumerable<ClassProjection> projections,
        LearningBudget budget,
        bool truncated,
        DateTimeOffset now)
    {
        var types = new SortedDictionary<string, TypeAccumulator>(
            StringComparer.Ordinal);
        foreach (KnowledgeRecord record in records)
        {
            if (IsPlainType(record.ResourceType))
            {
                Of(types, record.ResourceType).Add(record);
            }
        }

        foreach (ClassProjection projection in projections)
        {
            if (IsPlainType(projection.ResourceType))
            {
                Of(types, projection.ResourceType).Add(projection);
            }
        }

        // What fits is chosen by age: when there is too much to publish, the
        // newest types are kept. The output stays in name order either way.
        bool overflow = false;
        int total = EnvelopeBytes;
        var kept = new List<(string Key, LearningTypeView View)>();
        foreach (var candidate in types
            .Select(pair => (
                Key: pair.Key,
                Newest: pair.Value.Newest,
                View: pair.Value.ToView()))
            .OrderByDescending(candidate => candidate.Newest)
            .ThenBy(candidate => candidate.Key, StringComparer.Ordinal))
        {
            int bytes = JsonSerializer.SerializeToUtf8Bytes(
                candidate.View,
                RuntimeJsonOptions.Web).Length + 1;
            if (kept.Count >= MaximumTypes || total + bytes > MaximumBytes)
            {
                overflow = true;
                continue;
            }

            total += bytes;
            kept.Add((candidate.Key, candidate.View));
        }

        return new LearningSummary(
            SchemaVersion,
            Kind,
            now.UtcDateTime.ToString(
                "yyyy-MM-dd'T'HH:mm:ss'Z'",
                CultureInfo.InvariantCulture),
            budget,
            kept
                .OrderBy(entry => entry.Key, StringComparer.Ordinal)
                .Select(entry => entry.View)
                .ToArray(),
            truncated || overflow);
    }

    private static bool IsPlainType(string? value)
    {
        return value is not null && PlainType().IsMatch(value);
    }

    // A fact may be published only if the rules that decide what is read from
    // a resource would have let it in: every name in its path passes them. A
    // record written by an older or damaged version cannot put a name or an
    // address on the page by spelling it like a size.
    private static bool IsPublishablePath(string? value)
    {
        if (value is not { Length: <= 120 } || !PlainPath().IsMatch(value))
        {
            return false;
        }

        string[] names = value.Split('.');
        if (names.Length == 1)
        {
            return names[0] == "kind";
        }

        bool insideSku = names[0] == "sku";
        if (!insideSku && names[0] != "properties")
        {
            return false;
        }

        foreach (string name in names.Skip(1))
        {
            if (!ResourceShape.AllowedKey(name, insideSku))
            {
                return false;
            }

            insideSku |= string.Equals(
                name,
                "sku",
                StringComparison.OrdinalIgnoreCase);
        }

        return true;
    }

    private static TypeAccumulator Of(
        SortedDictionary<string, TypeAccumulator> types,
        string resourceType)
    {
        string key = KnowledgeService.TypeKey(resourceType);
        if (!types.TryGetValue(key, out TypeAccumulator? found))
        {
            found = new TypeAccumulator(resourceType);
            types[key] = found;
        }

        return found;
    }

    private static DateTimeOffset Moment(string? value)
    {
        return DateTimeOffset.TryParse(
            value,
            CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal,
            out DateTimeOffset parsed)
            ? parsed
            : DateTimeOffset.MinValue;
    }

    private static string Stamp(string? value)
    {
        DateTimeOffset moment = Moment(value);
        return moment == DateTimeOffset.MinValue
            ? string.Empty
            : moment.UtcDateTime.ToString(
                "yyyy-MM-dd'T'HH:mm:ss'Z'",
                CultureInfo.InvariantCulture);
    }

    private static IReadOnlyList<ClassFact> Facts(
        IReadOnlyList<ClassFact>? facts)
    {
        return (facts ?? [])
            .Where(
                fact => fact is not null
                    && IsPublishablePath(fact.Path)
                    && fact.Value is not null
                    && ResourceShape.IsClassValue(fact.Value))
            .Take(ResourceClass.MaximumFacts)
            .ToArray();
    }

    private static LearningSignalView? Signal(KnowledgeSignal? signal)
    {
        if (signal is null
            || signal.Metric is null
            || !PlainMetric().IsMatch(signal.Metric)
            || !Aggregations.Contains(signal.Aggregation, StringComparer.Ordinal)
            || !Operators.Contains(signal.Operator, StringComparer.Ordinal)
            || !Forms.Contains(signal.Form, StringComparer.Ordinal)
            || !Statistics.Contains(signal.Statistic, StringComparer.Ordinal)
            || !Durations.Contains(signal.WindowSize, StringComparer.Ordinal)
            || !Durations.Contains(
                signal.EvaluationFrequency,
                StringComparer.Ordinal)
            || signal.Severity is < 0 or > 4
            || signal.Threshold < 0
            || signal.Factor < 0)
        {
            return null;
        }

        return new LearningSignalView(
            signal.Metric,
            signal.Aggregation,
            signal.Operator,
            signal.Form,
            signal.Threshold,
            signal.Statistic,
            signal.Factor,
            signal.WindowSize,
            signal.EvaluationFrequency,
            signal.Severity,
            KnowledgeValidator.CleanRationale(signal.Rationale ?? string.Empty));
    }

    // Collects, for one resource type, the newest record of each class and
    // the newest choice of which properties make a class.
    private sealed class TypeAccumulator(string spelling)
    {
        private readonly Dictionary<string, KnowledgeRecord> classes =
            new(StringComparer.Ordinal);

        private ClassProjection? projection;
        private DateTimeOffset newest = DateTimeOffset.MinValue;

        private string display = spelling;

        public DateTimeOffset Newest => newest;

        public void Add(KnowledgeRecord record)
        {
            DateTimeOffset at = Moment(record.CreatedAt);
            if (at >= newest)
            {
                newest = at;
                display = record.ResourceType;
            }

            string key = record.ClassKey ?? "unclassified";
            if (!classes.TryGetValue(key, out KnowledgeRecord? kept)
                || at >= Moment(kept.CreatedAt))
            {
                classes[key] = record;
            }
        }

        public void Add(ClassProjection candidate)
        {
            if (projection is null
                || Moment(candidate.CreatedAt) >= Moment(projection.CreatedAt))
            {
                projection = candidate;
            }
        }

        public LearningTypeView ToView()
        {
            LearningClassView[] views = classes.Values
                .OrderByDescending(record => Moment(record.CreatedAt))
                .ThenBy(
                    record => record.ClassKey ?? string.Empty,
                    StringComparer.Ordinal)
                .Take(KnowledgeService.MaximumClasses)
                .Select(record => new LearningClassView(
                    Facts(record.Facts),
                    Stamp(record.CreatedAt),
                    (record.Signals ?? [])
                        .Select(Signal)
                        .OfType<LearningSignalView>()
                        .Take(MaximumSignals)
                        .ToArray()))
                .ToArray();
            return new LearningTypeView(
                display,
                (projection?.Paths ?? [])
                    .Where(IsPublishablePath)
                    .Take(ResourceClass.MaximumFacts)
                    .ToArray()!,
                projection?.Refused ?? false,
                views);
        }
    }
}

public sealed class LearningSummaryPublisher(
    ILearningSource source,
    ILearningSummaryStore store,
    BrainOptions options,
    TimeProvider timeProvider,
    ILogger<LearningSummaryPublisher> logger)
    : ILearningSummaryPublisher
{
    public const int RecordLimit = 600;
    public const int ProjectionLimit = 200;

    // Publishing is a courtesy to the console. It gets this long, whatever
    // the storage service is doing, and then the assessment goes on.
    private static readonly TimeSpan Deadline = TimeSpan.FromSeconds(30);

    public async Task RefreshAsync(CancellationToken cancellationToken)
    {
        using CancellationTokenSource deadline =
            CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(Deadline);
        try
        {
            DateTimeOffset now = timeProvider.GetUtcNow();
            LearningListing<KnowledgeRecord> records =
                await source.ListRecordsAsync(RecordLimit, deadline.Token);
            LearningListing<ClassProjection> projections =
                await source.ListProjectionsAsync(
                    ProjectionLimit,
                    deadline.Token);
            int used = await source.CallsOnAsync(now, deadline.Token);
            await store.PutAsync(
                LearningSummaryBuilder.Build(
                    records.Items,
                    projections.Items,
                    new LearningBudget(
                        now.UtcDateTime.ToString(
                            "yyyy-MM-dd",
                            CultureInfo.InvariantCulture),
                        used,
                        options.ModelCallsPerDay),
                    records.Truncated || projections.Truncated,
                    now),
                deadline.Token);
        }
        catch (Exception exception)
            when (exception is RequestFailedException
                or JsonException
                or InvalidOperationException)
        {
            logger.LogWarning(
                exception,
                "The summary of what Augur learned could not be published.");
        }
        catch (OperationCanceledException)
            when (!cancellationToken.IsCancellationRequested)
        {
            // A timeout in the storage client looks like a cancellation. Only
            // the caller's own cancellation is allowed to stop the work.
            logger.LogWarning(
                "The summary of what Augur learned took too long to publish.");
        }
    }
}

public sealed class BlobLearningSummaryStore(BlobContainerClient container)
    : ILearningSummaryStore
{
    public const string BlobName = "learning/summary.json";

    public async Task PutAsync(
        LearningSummary summary,
        CancellationToken cancellationToken)
    {
        await container
            .GetBlobClient(BlobName)
            .UploadAsync(
                BinaryData.FromBytes(
                    JsonSerializer.SerializeToUtf8Bytes(
                        summary,
                        RuntimeJsonOptions.Web)),
                new BlobUploadOptions
                {
                    HttpHeaders = new BlobHttpHeaders
                    {
                        ContentType = "application/json",
                    },
                },
                cancellationToken);
    }
}
