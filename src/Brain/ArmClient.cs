using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Xml;
using Azure.Core;

namespace Augur.Brain;

public sealed record ArmResource(string Id, string Type, string Name);

public sealed record MetricDefinition(
    string Name,
    string Namespace,
    string Unit,
    IReadOnlyList<string> Aggregations,
    string SmallestGrain,
    IReadOnlyList<string> Dimensions,
    bool DimensionRequired);

public sealed record MetricPoint(DateTimeOffset Time, double? Value);

// A dependency that is not answering (throttled, failing, or not yet allowed
// to read). The queue retries the message, so nothing is decided from it.
public sealed class DependencyUnavailableException(string message)
    : Exception(message);

public interface IArmReader
{
    Task<IReadOnlyList<ArmResource>> ListResourcesAsync(
        string resourceGroupId,
        CancellationToken cancellationToken);

    Task<IReadOnlyList<MetricDefinition>> GetMetricDefinitionsAsync(
        string resourceId,
        CancellationToken cancellationToken);

    // The redacted shape of one resource (see ResourceShape), or null when
    // Azure does not give it. It is read through Azure Resource Graph, so no
    // API version per resource type is needed and nothing is written in code
    // about any type.
    Task<IReadOnlyDictionary<string, string>?> GetResourceShapeAsync(
        string resourceId,
        CancellationToken cancellationToken);

    Task<IReadOnlyList<MetricPoint>> GetMetricAsync(
        string resourceId,
        string metricNamespace,
        string metricName,
        string aggregation,
        DateTimeOffset start,
        DateTimeOffset end,
        TimeSpan grain,
        CancellationToken cancellationToken);
}

// Reads Azure Resource Manager over REST with the worker's own identity. It
// only reads: the identity holds no write role on the monitored resources.
public sealed class HttpArmReader(
    HttpClient http,
    TokenCredential credential,
    BrainOptions options) : IArmReader
{
    private const string ResourcesApi = "2021-04-01";
    private const string DefinitionsApi = "2018-01-01";
    private const string MetricsApi = "2018-01-01";
    private const string GraphApi = "2022-10-01";
    private const int MaximumPages = 20;

    public async Task<IReadOnlyList<ArmResource>> ListResourcesAsync(
        string resourceGroupId,
        CancellationToken cancellationToken)
    {
        if (!ArmIdentifiers.IsResourceGroupId(resourceGroupId))
        {
            throw new ArgumentException(
                "A resource group id is required.",
                nameof(resourceGroupId));
        }

        var resources = new List<ArmResource>();
        string? url =
            $"{options.ArmEndpoint}{resourceGroupId.Trim()}/resources" +
            $"?api-version={ResourcesApi}";
        for (int page = 0; url is not null && page < MaximumPages; page++)
        {
            using JsonDocument? body = await GetAsync(
                url,
                cancellationToken);
            if (body is null
                || !body.RootElement.TryGetProperty(
                    "value",
                    out JsonElement items)
                || items.ValueKind != JsonValueKind.Array)
            {
                break;
            }

            foreach (JsonElement item in items.EnumerateArray())
            {
                string? id = Text(item, "id");
                string? type = Text(item, "type");
                if (id is not null
                    && type is not null
                    && ArmIdentifiers.IsResourceId(id))
                {
                    resources.Add(
                        new ArmResource(id, type, ArmIdentifiers.NameOf(id)));
                }
            }

            url = NextLink(body.RootElement);
        }

        return resources;
    }

    public async Task<IReadOnlyDictionary<string, string>?> GetResourceShapeAsync(
        string resourceId,
        CancellationToken cancellationToken)
    {
        RequireResource(resourceId);
        // The id has passed ArmIdentifiers, which allows no quote, so it
        // cannot leave the string it is placed in.
        string query = "Resources | where id =~ '" + resourceId.Trim() +
            "' | project sku, kind, properties | take 1";
        string request = JsonSerializer.Serialize(
            new
            {
                subscriptions = new[] { resourceId.Split('/')[2] },
                query,
                options = new { resultFormat = "objectArray" },
            });
        using JsonDocument? body = await SendAsync(
            HttpMethod.Post,
            $"{options.ArmEndpoint}/providers/Microsoft.ResourceGraph/" +
            $"resources?api-version={GraphApi}",
            request,
            true,
            cancellationToken);
        if (body is null
            || !body.RootElement.TryGetProperty("data", out JsonElement rows)
            || rows.ValueKind != JsonValueKind.Array
            || rows.GetArrayLength() == 0
            || rows[0].ValueKind != JsonValueKind.Object)
        {
            return null;
        }

        return ResourceShape.From(rows[0]);
    }

    public async Task<IReadOnlyList<MetricDefinition>> GetMetricDefinitionsAsync(
        string resourceId,
        CancellationToken cancellationToken)
    {
        RequireResource(resourceId);
        using JsonDocument? body = await GetAsync(
            $"{options.ArmEndpoint}{resourceId}/providers/" +
            $"Microsoft.Insights/metricDefinitions" +
            $"?api-version={DefinitionsApi}",
            cancellationToken);
        if (body is null
            || !body.RootElement.TryGetProperty(
                "value",
                out JsonElement items)
            || items.ValueKind != JsonValueKind.Array)
        {
            return [];
        }

        var definitions = new List<MetricDefinition>();
        foreach (JsonElement item in items.EnumerateArray())
        {
            MetricDefinition? definition = ParseDefinition(item);
            if (definition is not null)
            {
                definitions.Add(definition);
            }
        }

        return definitions;
    }

    public async Task<IReadOnlyList<MetricPoint>> GetMetricAsync(
        string resourceId,
        string metricNamespace,
        string metricName,
        string aggregation,
        DateTimeOffset start,
        DateTimeOffset end,
        TimeSpan grain,
        CancellationToken cancellationToken)
    {
        RequireResource(resourceId);
        string key = aggregation.ToLowerInvariant();
        string timespan =
            $"{Time(start)}/{Time(end)}";
        using JsonDocument? body = await GetAsync(
            $"{options.ArmEndpoint}{resourceId}/providers/" +
            $"Microsoft.Insights/metrics?api-version={MetricsApi}" +
            $"&metricnames={Uri.EscapeDataString(metricName)}" +
            $"&metricnamespace={Uri.EscapeDataString(metricNamespace)}" +
            $"&aggregation={Uri.EscapeDataString(aggregation)}" +
            $"&interval={XmlConvert.ToString(grain)}" +
            $"&timespan={Uri.EscapeDataString(timespan)}",
            cancellationToken);
        var points = new List<MetricPoint>();
        if (body is null
            || !body.RootElement.TryGetProperty(
                "value",
                out JsonElement metrics)
            || metrics.ValueKind != JsonValueKind.Array)
        {
            return points;
        }

        foreach (JsonElement metric in metrics.EnumerateArray())
        {
            if (!metric.TryGetProperty(
                    "timeseries",
                    out JsonElement series)
                || series.ValueKind != JsonValueKind.Array)
            {
                continue;
            }

            foreach (JsonElement one in series.EnumerateArray())
            {
                if (!one.TryGetProperty("data", out JsonElement data)
                    || data.ValueKind != JsonValueKind.Array)
                {
                    continue;
                }

                foreach (JsonElement point in data.EnumerateArray())
                {
                    if (!point.TryGetProperty(
                            "timeStamp",
                            out JsonElement stamp)
                        || !stamp.TryGetDateTimeOffset(
                            out DateTimeOffset when))
                    {
                        continue;
                    }

                    double? value =
                        point.TryGetProperty(key, out JsonElement number)
                        && number.ValueKind == JsonValueKind.Number
                        && number.TryGetDouble(out double parsed)
                        && double.IsFinite(parsed)
                            ? parsed
                            : null;
                    points.Add(new MetricPoint(when, value));
                }

                return points;
            }
        }

        return points;
    }

    private async Task<JsonDocument?> GetAsync(
        string url,
        CancellationToken cancellationToken)
    {
        return await SendAsync(
            HttpMethod.Get,
            url,
            null,
            false,
            cancellationToken);
    }

    // A refusal to read (401 or 403) is something the queue retries for a
    // metric read, because a role can take a while to apply, and is "not
    // available" for the resource graph, which only adds context.
    private async Task<JsonDocument?> SendAsync(
        HttpMethod method,
        string url,
        string? content,
        bool refusalMeansAbsent,
        CancellationToken cancellationToken)
    {
        AccessToken token = await credential.GetTokenAsync(
            new TokenRequestContext([options.ArmScope]),
            cancellationToken);
        using var request = new HttpRequestMessage(method, url);
        if (content is not null)
        {
            request.Content = new StringContent(
                content,
                Encoding.UTF8,
                "application/json");
        }

        request.Headers.Authorization = new AuthenticationHeaderValue(
            "Bearer",
            token.Token);
        HttpResponseMessage response;
        try
        {
            response = await http.SendAsync(request, cancellationToken);
        }
        catch (Exception exception)
            when (exception is HttpRequestException or TaskCanceledException
                && !cancellationToken.IsCancellationRequested)
        {
            throw new DependencyUnavailableException(
                "Azure Resource Manager did not answer.");
        }

        using (response)
        {
            if (response.StatusCode is HttpStatusCode.NotFound
                or HttpStatusCode.BadRequest
                or HttpStatusCode.Conflict
                || refusalMeansAbsent
                    && response.StatusCode is HttpStatusCode.Unauthorized
                        or HttpStatusCode.Forbidden)
            {
                return null;
            }

            if (!response.IsSuccessStatusCode)
            {
                throw new DependencyUnavailableException(
                    $"Azure Resource Manager answered {(int)response.StatusCode}.");
            }

            await using Stream stream = await response.Content
                .ReadAsStreamAsync(cancellationToken);
            return await JsonDocument.ParseAsync(
                stream,
                new JsonDocumentOptions { MaxDepth = 32 },
                cancellationToken);
        }
    }

    private string? NextLink(JsonElement root)
    {
        string? link = Text(root, "nextLink");
        return link is not null
            && link.StartsWith(
                options.ArmEndpoint + "/",
                StringComparison.OrdinalIgnoreCase)
            ? link
            : null;
    }

    private static MetricDefinition? ParseDefinition(JsonElement item)
    {
        if (!item.TryGetProperty("name", out JsonElement name)
            || Text(name, "value") is not { } metric
            || Text(item, "namespace") is not { } space
            || Text(item, "unit") is not { } unit)
        {
            return null;
        }

        var aggregations = new List<string>();
        if (item.TryGetProperty(
                "supportedAggregationTypes",
                out JsonElement supported)
            && supported.ValueKind == JsonValueKind.Array)
        {
            aggregations.AddRange(
                supported.EnumerateArray()
                    .Where(entry => entry.ValueKind == JsonValueKind.String)
                    .Select(entry => entry.GetString()!));
        }

        TimeSpan? smallest = null;
        if (item.TryGetProperty(
                "metricAvailabilities",
                out JsonElement availabilities)
            && availabilities.ValueKind == JsonValueKind.Array)
        {
            foreach (JsonElement availability in availabilities.EnumerateArray())
            {
                if (Text(availability, "timeGrain") is { } grain
                    && TryDuration(grain, out TimeSpan span)
                    && (smallest is null || span < smallest))
                {
                    smallest = span;
                }
            }
        }

        var dimensions = new List<string>();
        if (item.TryGetProperty("dimensions", out JsonElement dims)
            && dims.ValueKind == JsonValueKind.Array)
        {
            dimensions.AddRange(
                dims.EnumerateArray()
                    .Select(entry => Text(entry, "value"))
                    .OfType<string>());
        }

        bool required = item.TryGetProperty(
                "isDimensionRequired",
                out JsonElement flag)
            && flag.ValueKind == JsonValueKind.True;
        return new MetricDefinition(
            metric,
            space,
            unit,
            aggregations,
            smallest is { } value ? XmlConvert.ToString(value) : string.Empty,
            dimensions,
            required);
    }

    private static bool TryDuration(string value, out TimeSpan span)
    {
        try
        {
            span = XmlConvert.ToTimeSpan(value);
            return span > TimeSpan.Zero;
        }
        catch (FormatException)
        {
            span = default;
            return false;
        }
    }

    private static string? Text(JsonElement element, string name)
    {
        return element.ValueKind == JsonValueKind.Object
            && element.TryGetProperty(name, out JsonElement value)
            && value.ValueKind == JsonValueKind.String
            ? value.GetString()
            : null;
    }

    private static string Time(DateTimeOffset value)
    {
        return value.UtcDateTime.ToString(
            "yyyy-MM-dd'T'HH:mm:ss'Z'",
            CultureInfo.InvariantCulture);
    }

    private static void RequireResource(string resourceId)
    {
        if (!ArmIdentifiers.IsResourceId(resourceId))
        {
            throw new ArgumentException(
                "A resource id is required.",
                nameof(resourceId));
        }
    }
}
