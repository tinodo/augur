using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;
using Azure;
using Azure.Storage.Blobs;
using Azure.Storage.Blobs.Models;

namespace Augur.OperatorConsole;

// What Augur has learned, as the console shows it. Brain publishes a summary
// with only these fields. The console reads it as untrusted data all the same:
// every field is checked against a short list or a plain pattern, and anything
// else is dropped, so a damaged or hostile blob cannot put text on the page.
public sealed record LearnedFact(string Path, string Value);

public sealed record LearnedSignal(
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

public sealed record LearnedClass(
    IReadOnlyList<LearnedFact> Facts,
    DateTimeOffset? LearnedAt,
    IReadOnlyList<LearnedSignal> Signals);

public sealed record LearnedType(
    string Type,
    IReadOnlyList<string> ClassProperties,
    bool ProjectionRefused,
    IReadOnlyList<LearnedClass> Classes);

public sealed record ModelUse(string Day, int Used, int Limit);

public sealed record LearnedView(
    DateTimeOffset AsOf,
    ModelUse ModelCalls,
    IReadOnlyList<LearnedType> Types,
    bool Truncated);

public interface ILearningReader
{
    // Null says nothing has been published yet, or that it cannot be trusted.
    Task<LearnedView?> ReadAsync(CancellationToken cancellationToken);
}

public static partial class LearnedViewParser
{
    public const int MaximumBytes = 256 * 1024;
    public const int MaximumTypes = 100;
    public const int MaximumClasses = 32;
    public const int MaximumSignals = 3;
    public const int MaximumFacts = 2;

    private static readonly string[] Aggregations =
        ["Average", "Minimum", "Maximum", "Total", "Count"];

    private static readonly string[] Operators =
        ["GreaterThan", "GreaterThanOrEqual", "LessThan", "LessThanOrEqual"];

    private static readonly string[] Forms = ["fixed", "baseline"];

    private static readonly string[] Statistics =
        ["none", "median", "p95", "p99", "max"];

    private static readonly string[] Durations =
        ["PT1M", "PT5M", "PT15M", "PT30M", "PT1H", "PT6H", "PT12H", "P1D"];

    [GeneratedRegex("^[A-Za-z0-9]+(\\.[A-Za-z0-9]+)*/[A-Za-z0-9._/-]{1,100}$")]
    private static partial Regex PlainType();

    [GeneratedRegex("^[A-Za-z][A-Za-z0-9]*(\\.[A-Za-z][A-Za-z0-9]*)*$")]
    private static partial Regex PlainPath();

    [GeneratedRegex("^[A-Za-z0-9][A-Za-z0-9 ._:+/()-]{0,47}$")]
    private static partial Regex PlainValue();

    [GeneratedRegex("^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")]
    private static partial Regex PlainMetric();

    [GeneratedRegex("^\\d{4}-\\d{2}-\\d{2}$")]
    private static partial Regex PlainDay();

    [GeneratedRegex("[^A-Za-z0-9 .,;:()%/'+-]")]
    private static partial Regex NotPlainText();

    public static LearnedView? TryParse(ReadOnlyMemory<byte> json)
    {
        if (json.Length is 0 or > MaximumBytes)
        {
            return null;
        }

        try
        {
            using JsonDocument document = JsonDocument.Parse(
                json,
                new JsonDocumentOptions { MaxDepth = 16 });
            JsonElement root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object
                || Integer(root, "schemaVersion") != 1
                || Text(root, "kind") != "learning_summary"
                || Moment(root, "asOf") is not { } asOf
                || !root.TryGetProperty("budget", out JsonElement budget)
                || ReadBudget(budget) is not { } modelCalls
                || !root.TryGetProperty("types", out JsonElement list)
                || list.ValueKind != JsonValueKind.Array)
            {
                return null;
            }

            var types = new List<LearnedType>();
            foreach (JsonElement item in list.EnumerateArray())
            {
                if (types.Count >= MaximumTypes)
                {
                    break;
                }

                if (ReadType(item) is { } type)
                {
                    types.Add(type);
                }
            }

            return new LearnedView(
                asOf,
                modelCalls,
                types,
                Flag(root, "truncated") || list.GetArrayLength() > MaximumTypes);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static ModelUse? ReadBudget(JsonElement budget)
    {
        return budget.ValueKind == JsonValueKind.Object
            && Text(budget, "day") is { } day
            && PlainDay().IsMatch(day)
            && Integer(budget, "used") is { } used and >= 0 and <= 1_000_000
            && Integer(budget, "limit") is { } limit and >= 0 and <= 1_000_000
                ? new ModelUse(day, used, limit)
                : null;
    }

    private static LearnedType? ReadType(JsonElement item)
    {
        if (item.ValueKind != JsonValueKind.Object
            || Text(item, "type") is not { } type
            || !PlainType().IsMatch(type))
        {
            return null;
        }

        var properties = new List<string>();
        if (item.TryGetProperty("classProperties", out JsonElement paths)
            && paths.ValueKind == JsonValueKind.Array)
        {
            foreach (JsonElement path in paths.EnumerateArray())
            {
                if (properties.Count < MaximumFacts
                    && path.ValueKind == JsonValueKind.String
                    && path.GetString() is { Length: <= 120 } text
                    && PlainPath().IsMatch(text))
                {
                    properties.Add(text);
                }
            }
        }

        var classes = new List<LearnedClass>();
        if (item.TryGetProperty("classes", out JsonElement list)
            && list.ValueKind == JsonValueKind.Array)
        {
            foreach (JsonElement entry in list.EnumerateArray())
            {
                if (classes.Count < MaximumClasses
                    && ReadClass(entry) is { } learned)
                {
                    classes.Add(learned);
                }
            }
        }

        return new LearnedType(
            type,
            properties,
            Flag(item, "projectionRefused"),
            classes);
    }

    private static LearnedClass? ReadClass(JsonElement item)
    {
        // A class always carries both lists, even when they are empty. An
        // object without them is not a class Brain wrote.
        if (item.ValueKind != JsonValueKind.Object
            || !item.TryGetProperty("facts", out JsonElement list)
            || list.ValueKind != JsonValueKind.Array
            || !item.TryGetProperty("signals", out JsonElement entries)
            || entries.ValueKind != JsonValueKind.Array)
        {
            return null;
        }

        var facts = new List<LearnedFact>();
        foreach (JsonElement fact in list.EnumerateArray())
        {
            if (facts.Count < MaximumFacts
                && fact.ValueKind == JsonValueKind.Object
                && Text(fact, "path") is { Length: <= 120 } path
                && PlainPath().IsMatch(path)
                && Text(fact, "value") is { } value
                && PlainValue().IsMatch(value))
            {
                facts.Add(new LearnedFact(path, value));
            }
        }

        var signals = new List<LearnedSignal>();
        foreach (JsonElement entry in entries.EnumerateArray())
        {
            if (signals.Count < MaximumSignals
                && ReadSignal(entry) is { } signal)
            {
                signals.Add(signal);
            }
        }

        return new LearnedClass(facts, Moment(item, "learnedAt"), signals);
    }

    private static LearnedSignal? ReadSignal(JsonElement item)
    {
        if (item.ValueKind != JsonValueKind.Object
            || Text(item, "metric") is not { } metric
            || !PlainMetric().IsMatch(metric)
            || Listed(item, "aggregation", Aggregations) is not { } aggregation
            || Listed(item, "operator", Operators) is not { } comparison
            || Listed(item, "form", Forms) is not { } form
            || Listed(item, "statistic", Statistics) is not { } statistic
            || Listed(item, "window", Durations) is not { } window
            || Listed(item, "frequency", Durations) is not { } frequency
            || Integer(item, "severity") is not { } severity
            || severity is < 0 or > 4
            || Number(item, "threshold") is not { } threshold
            || Number(item, "factor") is not { } factor
            || threshold is < 0 or > 1_000_000_000_000m
            || factor is < 0 or > 1000)
        {
            return null;
        }

        string why = NotPlainText().Replace(Text(item, "rationale") ?? string.Empty, string.Empty).Trim();
        return new LearnedSignal(
            metric,
            aggregation,
            comparison,
            form,
            threshold,
            statistic,
            factor,
            window,
            frequency,
            severity,
            why.Length <= 240 ? why : why[..240]);
    }

    private static string? Listed(
        JsonElement item,
        string name,
        string[] allowed)
    {
        return Text(item, name) is { } value
            && allowed.Contains(value, StringComparer.Ordinal)
                ? value
                : null;
    }

    private static string? Text(JsonElement item, string name)
    {
        return item.TryGetProperty(name, out JsonElement value)
            && value.ValueKind == JsonValueKind.String
                ? value.GetString()
                : null;
    }

    private static int? Integer(JsonElement item, string name)
    {
        return item.TryGetProperty(name, out JsonElement value)
            && value.ValueKind == JsonValueKind.Number
            && value.TryGetInt32(out int number)
                ? number
                : null;
    }

    private static decimal? Number(JsonElement item, string name)
    {
        return item.TryGetProperty(name, out JsonElement value)
            && value.ValueKind == JsonValueKind.Number
            && value.TryGetDecimal(out decimal number)
                ? number
                : null;
    }

    private static bool Flag(JsonElement item, string name)
    {
        return item.TryGetProperty(name, out JsonElement value)
            && value.ValueKind == JsonValueKind.True;
    }

    private static DateTimeOffset? Moment(JsonElement item, string name)
    {
        return Text(item, name) is { Length: <= 40 } text
            && DateTimeOffset.TryParse(
                text,
                CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal,
                out DateTimeOffset parsed)
                ? parsed
                : null;
    }
}

public sealed class BlobLearningReader(BlobContainerClient container)
    : ILearningReader
{
    public const string BlobName = "learning/summary.json";

    public async Task<LearnedView?> ReadAsync(
        CancellationToken cancellationToken)
    {
        try
        {
            BlobClient blob = container.GetBlobClient(BlobName);
            BlobProperties properties =
                (await blob.GetPropertiesAsync(
                    cancellationToken: cancellationToken)).Value;
            if (properties.ContentLength is <= 0 or > LearnedViewParser.MaximumBytes)
            {
                return null;
            }

            // The size was checked on those properties. Asking for that very
            // version keeps a blob replaced since then from getting past it.
            BlobDownloadResult download =
                (await blob.DownloadContentAsync(
                    new BlobDownloadOptions
                    {
                        Conditions = new BlobRequestConditions
                        {
                            IfMatch = properties.ETag,
                        },
                    },
                    cancellationToken)).Value;
            return LearnedViewParser.TryParse(download.Content.ToMemory());
        }
        catch (RequestFailedException exception)
            when (exception.Status is 404 or 412)
        {
            return null;
        }
    }
}

// Stands in while approvals are not enabled, which is also when nothing is
// learned: there is nothing to show.
internal sealed class NoLearning : ILearningReader
{
    public Task<LearnedView?> ReadAsync(CancellationToken cancellationToken)
    {
        return Task.FromResult<LearnedView?>(null);
    }
}
