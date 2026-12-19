using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Augur.Librarian;

public sealed class ProviderEvidenceParser
{
    public const int MaxEvidenceBytes = 64 * 1024;

    private static readonly Regex Symbol =
        new(
            "^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$",
            RegexOptions.CultureInvariant);

    private static readonly Regex Hash =
        new(
            "^[0-9a-f]{64}$",
            RegexOptions.CultureInvariant);

    private static readonly Regex ResourceTypePattern =
        new(
            "^[A-Za-z][A-Za-z0-9]*(?:-[A-Za-z0-9]+)*" +
            "(?:\\.[A-Za-z][A-Za-z0-9]*(?:-[A-Za-z0-9]+)*)+" +
            "/[A-Za-z][A-Za-z0-9]*(?:-[A-Za-z0-9]+)*" +
            "(?:/[A-Za-z][A-Za-z0-9]*(?:-[A-Za-z0-9]+)*)*$",
            RegexOptions.CultureInvariant);

    private static readonly string[] RootProperties =
    [
        "schemaVersion",
        "kind",
        "id",
        "provider",
        "resourceType",
        "signals",
        "provenance",
        "sourceReference",
        "limitations",
        "collectedAt",
        "expiresAt",
        "contentHash",
    ];

    private static readonly string[] SignalProperties =
    [
        "name",
        "namespace",
        "unit",
        "dimensions",
    ];

    private static readonly string[] DimensionProperties =
    [
        "name",
        "values",
    ];

    public bool TryParse(
        ReadOnlyMemory<byte> document,
        out ProviderEvidence? evidence)
    {
        evidence = null;
        if (document.Length is 0 or > MaxEvidenceBytes)
        {
            return false;
        }

        try
        {
            using JsonDocument json = JsonDocument.Parse(
                document,
                new JsonDocumentOptions
                {
                    MaxDepth = 32,
                });
            JsonElement root = json.RootElement;
            if (!HasExactKeys(root, RootProperties)
                || !root.TryGetProperty(
                    "schemaVersion",
                    out JsonElement schemaValue)
                || schemaValue.ValueKind != JsonValueKind.Number
                || !schemaValue.TryGetInt32(out int schemaVersion)
                || schemaVersion != 1
                || !TryString(root, "kind", out string kind)
                || kind != "provider_evidence"
                || !TryString(root, "id", out string id)
                || !Symbol.IsMatch(id)
                || !TryString(root, "provider", out string provider)
                || !Symbol.IsMatch(provider)
                || !TryString(
                    root,
                    "resourceType",
                    out string resourceType)
                || resourceType.Length is < 3 or > 160
                || !ResourceTypePattern.IsMatch(resourceType)
                || !TrySignals(
                    root.GetProperty("signals"),
                    out FactualSignal[]? signals)
                || !TryString(
                    root,
                    "provenance",
                    out string provenance)
                || provenance
                    is not "provider_metadata"
                    and not "microsoft_documentation"
                    and not "repository_contract"
                || !TryString(
                    root,
                    "sourceReference",
                    out string sourceReference)
                || !Symbol.IsMatch(sourceReference)
                || !TrySymbolArray(
                    root.GetProperty("limitations"),
                    minimum: 1,
                    out string[]? limitations)
                || !TryTime(root, "collectedAt", out string collectedAt)
                || !TryTime(root, "expiresAt", out string expiresAt)
                || DateTimeOffset.Parse(
                    expiresAt,
                    CultureInfo.InvariantCulture) <=
                    DateTimeOffset.Parse(
                        collectedAt,
                        CultureInfo.InvariantCulture)
                || !TryString(root, "contentHash", out string contentHash)
                || !Hash.IsMatch(contentHash))
            {
                return false;
            }

            string computedHash = CanonicalJson.Hash(
                RemoveProperty(root, "contentHash"));
            if (!string.Equals(
                    contentHash,
                    computedHash,
                    StringComparison.Ordinal))
            {
                return false;
            }

            evidence = new ProviderEvidence(
                schemaVersion,
                kind,
                id,
                provider,
                resourceType,
                signals!,
                provenance,
                sourceReference,
                limitations!,
                collectedAt,
                expiresAt,
                contentHash);
            return true;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    public static bool IsSafeIdentifier(string value)
    {
        return value.Length is >= 1 and <= 128
            && Symbol.IsMatch(value);
    }

    private static bool TrySignals(
        JsonElement value,
        out FactualSignal[]? signals)
    {
        signals = null;
        if (value.ValueKind != JsonValueKind.Array
            || value.GetArrayLength() is < 1 or > 25)
        {
            return false;
        }

        var parsed = new List<FactualSignal>();
        var names = new HashSet<string>(StringComparer.Ordinal);
        foreach (JsonElement item in value.EnumerateArray())
        {
            if (!HasExactKeys(item, SignalProperties)
                || !TryString(item, "name", out string name)
                || !Symbol.IsMatch(name)
                || !names.Add(name)
                || !TryString(item, "namespace", out string signalNamespace)
                || !Symbol.IsMatch(signalNamespace)
                || !TryString(item, "unit", out string unit)
                || !Symbol.IsMatch(unit)
                || !TryDimensions(
                    item.GetProperty("dimensions"),
                    out FactualDimension[]? dimensions))
            {
                return false;
            }

            parsed.Add(
                new FactualSignal(
                    name,
                    signalNamespace,
                    unit,
                    dimensions!));
        }

        signals = [.. parsed];
        return true;
    }

    private static bool TryDimensions(
        JsonElement value,
        out FactualDimension[]? dimensions)
    {
        dimensions = null;
        if (value.ValueKind != JsonValueKind.Array
            || value.GetArrayLength() > 8)
        {
            return false;
        }

        var parsed = new List<FactualDimension>();
        var names = new HashSet<string>(StringComparer.Ordinal);
        foreach (JsonElement item in value.EnumerateArray())
        {
            if (!HasExactKeys(item, DimensionProperties)
                || !TryString(item, "name", out string name)
                || !Symbol.IsMatch(name)
                || !names.Add(name)
                || !TrySymbolArray(
                    item.GetProperty("values"),
                    minimum: 1,
                    out string[]? values))
            {
                return false;
            }

            parsed.Add(new FactualDimension(name, values!));
        }

        dimensions = [.. parsed];
        return true;
    }

    private static bool TrySymbolArray(
        JsonElement value,
        int minimum,
        out string[]? result)
    {
        result = null;
        if (value.ValueKind != JsonValueKind.Array
            || value.GetArrayLength() < minimum
            || value.GetArrayLength() > 25)
        {
            return false;
        }

        var parsed = new List<string>();
        var unique = new HashSet<string>(StringComparer.Ordinal);
        foreach (JsonElement item in value.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.String
                || item.GetString() is not { } text
                || !Symbol.IsMatch(text)
                || !unique.Add(text))
            {
                return false;
            }

            parsed.Add(text);
        }

        result = [.. parsed];
        return true;
    }

    private static JsonElement RemoveProperty(
        JsonElement value,
        string omitted)
    {
        using var stream = new MemoryStream();
        using (var writer = new Utf8JsonWriter(stream))
        {
            writer.WriteStartObject();
            foreach (JsonProperty property in value.EnumerateObject())
            {
                if (property.Name != omitted)
                {
                    property.WriteTo(writer);
                }
            }
            writer.WriteEndObject();
        }

        return JsonDocument.Parse(stream.ToArray()).RootElement.Clone();
    }

    private static bool HasExactKeys(
        JsonElement value,
        IReadOnlyCollection<string> expected)
    {
        if (value.ValueKind != JsonValueKind.Object)
        {
            return false;
        }

        var actual = new HashSet<string>(StringComparer.Ordinal);
        foreach (JsonProperty property in value.EnumerateObject())
        {
            if (!actual.Add(property.Name))
            {
                return false;
            }
        }

        return actual.SetEquals(expected);
    }

    private static bool TryString(
        JsonElement value,
        string name,
        out string result)
    {
        result = string.Empty;
        if (!value.TryGetProperty(name, out JsonElement property)
            || property.ValueKind != JsonValueKind.String
            || property.GetString() is not { } parsed)
        {
            return false;
        }

        result = parsed;
        return true;
    }

    private static bool TryTime(
        JsonElement value,
        string name,
        out string result)
    {
        if (!TryString(value, name, out result)
            || !Regex.IsMatch(
                result,
                "^[0-9]{4}-[0-9]{2}-[0-9]{2}T" +
                "[0-9]{2}:[0-9]{2}:[0-9]{2}Z$",
                RegexOptions.CultureInvariant))
        {
            return false;
        }

        return DateTimeOffset.TryParseExact(
            result,
            "yyyy-MM-dd'T'HH:mm:ss'Z'",
            CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal
                | DateTimeStyles.AdjustToUniversal,
            out _);
    }
}
