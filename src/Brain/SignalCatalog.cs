using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml;

namespace Augur.Brain;

public sealed record CatalogEntry(
    string Name,
    string Namespace,
    string Unit,
    IReadOnlyList<string> Aggregations,
    string SmallestGrain);

// The factual, platform-published list of metrics a resource type offers.
// It is the only thing the model is shown about a resource: no names, ids or
// tenant data, so one answer can serve every resource of that type.
public sealed class SignalCatalog
{
    public const int MaximumEntries = 80;

    private static readonly string[] AllowedAggregations =
    [
        "Average", "Minimum", "Maximum", "Total", "Count",
    ];

    private static readonly Regex MetricName =
        new(
            "^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$",
            RegexOptions.CultureInvariant);

    private static readonly Regex MetricNamespace =
        new(
            "^[A-Za-z0-9][A-Za-z0-9._/-]{0,255}$",
            RegexOptions.CultureInvariant);

    private SignalCatalog(
        string resourceType,
        IReadOnlyList<CatalogEntry> entries,
        string hash)
    {
        ResourceType = resourceType;
        Entries = entries;
        Hash = hash;
    }

    public string ResourceType { get; }

    public IReadOnlyList<CatalogEntry> Entries { get; }

    public string Hash { get; }

    public bool IsEmpty => Entries.Count == 0;

    // Metrics that only exist per dimension value, with unusable names, or
    // without a plain aggregation cannot be turned into a single-resource
    // alert rule, so they never reach the model.
    public static SignalCatalog Build(
        string resourceType,
        IEnumerable<MetricDefinition> definitions)
    {
        CatalogEntry[] entries = definitions
            .Where(definition => !definition.DimensionRequired)
            .Where(definition => MetricName.IsMatch(definition.Name))
            .Where(
                definition => MetricNamespace.IsMatch(definition.Namespace)
                    && !definition.Namespace.Contains(
                        "..",
                        StringComparison.Ordinal))
            .Select(ToEntry)
            .OfType<CatalogEntry>()
            .GroupBy(entry => entry.Name, StringComparer.Ordinal)
            .Select(group => group.First())
            .OrderBy(entry => entry.Name, StringComparer.Ordinal)
            .Take(MaximumEntries)
            .ToArray();
        return new SignalCatalog(resourceType, entries, HashOf(entries));
    }

    public CatalogEntry? Find(string metric)
    {
        return Entries.FirstOrDefault(
            entry => string.Equals(
                entry.Name,
                metric,
                StringComparison.Ordinal));
    }

    public TimeSpan GrainOf(CatalogEntry entry)
    {
        return Duration(entry.SmallestGrain) ?? TimeSpan.FromMinutes(1);
    }

    public string ToPromptJson()
    {
        return ToPromptJson(ResourceClass.Unknown);
    }

    // What the model is shown: the metrics Azure publishes for the type and,
    // when the resource's class is known, the bounded facts that make it up.
    // Never a name, an identifier or a measured value.
    public string ToPromptJson(ResourceClass resourceClass)
    {
        var prompt = new Dictionary<string, object>
        {
            ["resourceType"] = ResourceType,
        };
        if (resourceClass.IsKnown)
        {
            prompt["classFacts"] = resourceClass.Facts.Select(
                fact => new { property = fact.Path, value = fact.Value });
        }

        prompt["metrics"] = Entries.Select(entry => new
        {
            name = entry.Name,
            unit = entry.Unit,
            aggregations = entry.Aggregations,
            smallestTimeGrain = entry.SmallestGrain,
        });
        return JsonSerializer.Serialize(
            prompt,
            new JsonSerializerOptions(JsonSerializerDefaults.Web));
    }

    private static CatalogEntry? ToEntry(MetricDefinition definition)
    {
        string[] aggregations = definition.Aggregations
            .Where(
                aggregation => AllowedAggregations.Contains(
                    aggregation,
                    StringComparer.Ordinal))
            .Distinct(StringComparer.Ordinal)
            .OrderBy(aggregation => aggregation, StringComparer.Ordinal)
            .ToArray();
        if (aggregations.Length == 0)
        {
            return null;
        }

        return new CatalogEntry(
            definition.Name,
            definition.Namespace,
            definition.Unit,
            aggregations,
            definition.SmallestGrain);
    }

    private static string HashOf(IReadOnlyList<CatalogEntry> entries)
    {
        string canonical = JsonSerializer.Serialize(
            entries.Select(entry => new
            {
                a = entry.Aggregations,
                g = entry.SmallestGrain,
                n = entry.Name,
                s = entry.Namespace,
                u = entry.Unit,
            }));
        return CanonicalJson.Hash(canonical);
    }

    internal static TimeSpan? Duration(string value)
    {
        try
        {
            TimeSpan span = XmlConvert.ToTimeSpan(value);
            return span > TimeSpan.Zero ? span : null;
        }
        catch (FormatException)
        {
            return null;
        }
    }
}
