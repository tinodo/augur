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

        bool overflow = types.Count > MaximumTypes;
        return new LearningSummary(
            SchemaVersion,
            Kind,
            now.UtcDateTime.ToString(
                "yyyy-MM-dd'T'HH:mm:ss'Z'",
                CultureInfo.InvariantCulture),
            budget,
            types.Values
                .Take(MaximumTypes)
                .Select(type => type.ToView())
                .ToArray(),
            truncated || overflow);
    }

    private static bool IsPlainType(string? value)
    {
        return value is not null && PlainType().IsMatch(value);
    }

    private static bool IsPlainPath(string? value)
    {
        return value is { Length: <= 120 } && PlainPath().IsMatch(value);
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
                    && IsPlainPath(fact.Path)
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
                    .Where(IsPlainPath)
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

    public async Task RefreshAsync(CancellationToken cancellationToken)
    {
        try
        {
            DateTimeOffset now = timeProvider.GetUtcNow();
            LearningListing<KnowledgeRecord> records =
                await source.ListRecordsAsync(RecordLimit, cancellationToken);
            LearningListing<ClassProjection> projections =
                await source.ListProjectionsAsync(
                    ProjectionLimit,
                    cancellationToken);
            int used = await source.CallsOnAsync(now, cancellationToken);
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
                cancellationToken);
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
