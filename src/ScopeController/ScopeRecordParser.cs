using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Augur.ScopeController;

public sealed class ScopeRecordParser
{
    public const int MaxRecordBytes = 32 * 1024;

    private static readonly Regex Symbol =
        new(
            "^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$",
            RegexOptions.CultureInvariant);

    private static readonly Regex ExactTime =
        new(
            "^[0-9]{4}-[0-9]{2}-[0-9]{2}T" +
            "[0-9]{2}:[0-9]{2}:[0-9]{2}Z$",
            RegexOptions.CultureInvariant);

    private static readonly string[] RootProperties =
    [
        "schemaVersion",
        "kind",
        "id",
        "generation",
        "scopeClass",
        "enabled",
        "target",
        "alertResourceGroupId",
        "alertLocation",
        "allowedOperations",
        "expiresAt",
    ];

    private static readonly string[] TargetProperties =
    [
        "resourceId",
        "incarnation",
        "azureResourceId",
    ];

    public bool TryParse(
        ReadOnlyMemory<byte> document,
        out ScopeRecord? record)
    {
        record = null;
        if (document.Length is 0 or > MaxRecordBytes)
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
                    out JsonElement schemaVersion)
                || schemaVersion.ValueKind != JsonValueKind.Number
                || !schemaVersion.TryGetInt32(out int schema)
                || schema != 1
                || !TryString(root, "kind", out string kind)
                || kind != "scope"
                || !TryString(root, "id", out string id)
                || !Symbol.IsMatch(id)
                || !root.TryGetProperty(
                    "generation",
                    out JsonElement generationValue)
                || generationValue.ValueKind != JsonValueKind.Number
                || !generationValue.TryGetInt64(out long generation)
                || generation is < 1 or > 9_007_199_254_740_991
                || !TryString(root, "scopeClass", out string scopeClass)
                || scopeClass != "resource"
                || !root.TryGetProperty(
                    "enabled",
                    out JsonElement enabledValue)
                || enabledValue.ValueKind
                    is not (JsonValueKind.True or JsonValueKind.False)
                || !TryString(
                    root,
                    "alertResourceGroupId",
                    out string alertResourceGroupId)
                || !IsResourceGroupId(alertResourceGroupId)
                || !TryString(
                    root,
                    "alertLocation",
                    out string alertLocation)
                || alertLocation != "global"
                || !TryString(root, "expiresAt", out string expiresAt)
                || !IsTime(expiresAt)
                || !TryTarget(
                    root.GetProperty("target"),
                    out ScopeTarget? target)
                || !TryOperations(
                    root.GetProperty("allowedOperations"),
                    out string[]? operations))
            {
                return false;
            }

            record = new ScopeRecord(
                schema,
                kind,
                id,
                generation,
                scopeClass,
                enabledValue.GetBoolean(),
                target!,
                alertResourceGroupId,
                alertLocation,
                operations!,
                expiresAt);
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

    private static bool TryTarget(
        JsonElement value,
        out ScopeTarget? target)
    {
        target = null;
        if (!HasExactKeys(value, TargetProperties)
            || !TryString(
                value,
                "resourceId",
                out string resourceId)
            || !Symbol.IsMatch(resourceId)
            || !TryString(
                value,
                "incarnation",
                out string incarnation)
            || !Symbol.IsMatch(incarnation)
            || !TryString(
                value,
                "azureResourceId",
                out string resourceScope)
            || !IsResourceId(resourceScope))
        {
            return false;
        }

        target = new ScopeTarget(
            resourceId,
            incarnation,
            resourceScope);
        return true;
    }

    private static bool TryOperations(
        JsonElement value,
        out string[]? operations)
    {
        operations = null;
        if (value.ValueKind != JsonValueKind.Array
            || value.GetArrayLength() is < 1 or > 2)
        {
            return false;
        }

        var items = new List<string>();
        foreach (JsonElement item in value.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.String
                || item.GetString() is not "upsert" and not "cleanup")
            {
                return false;
            }

            string operation = item.GetString()!;
            if (items.Contains(
                    operation,
                    StringComparer.Ordinal))
            {
                return false;
            }

            items.Add(operation);
        }

        if (items.Count != value.GetArrayLength())
        {
            return false;
        }

        operations = [.. items];
        return true;
    }

    private static bool IsResourceGroupId(string value)
    {
        string[] segments = SplitResourcePath(value);
        return segments.Length == 4
            && segments[0].Equals(
                "subscriptions",
                StringComparison.OrdinalIgnoreCase)
            && Guid.TryParseExact(
                segments[1],
                "D",
                out _)
            && segments[2].Equals(
                "resourceGroups",
                StringComparison.OrdinalIgnoreCase)
            && IsSafePathSegment(segments[3]);
    }

    private static bool IsResourceId(string value)
    {
        string[] segments = SplitResourcePath(value);
        if (segments.Length < 8
            || !segments[0].Equals(
                "subscriptions",
                StringComparison.OrdinalIgnoreCase)
            || !Guid.TryParseExact(
                segments[1],
                "D",
                out _)
            || !segments[2].Equals(
                "resourceGroups",
                StringComparison.OrdinalIgnoreCase)
            || !IsSafePathSegment(segments[3])
            || !segments[4].Equals(
                "providers",
                StringComparison.OrdinalIgnoreCase)
            || !IsSafePathSegment(segments[5])
            || (segments.Length - 6) % 2 != 0)
        {
            return false;
        }

        return segments.Skip(6).All(IsSafePathSegment);
    }

    private static string[] SplitResourcePath(string value)
    {
        if (value.Length is 0 or > 2_048
            || !value.StartsWith("/", StringComparison.Ordinal)
            || value.EndsWith("/", StringComparison.Ordinal)
            || value.Contains("//", StringComparison.Ordinal)
            || value.Any(char.IsControl))
        {
            return [];
        }

        return value[1..].Split('/');
    }

    private static bool IsSafePathSegment(string value)
    {
        return value.Length is >= 1 and <= 180
            && value.All(
                character => char.IsLetterOrDigit(character)
                    || character is '.'
                    or '_'
                    or '-'
                    or '('
                    or ')');
    }

    private static bool IsTime(string value)
    {
        return ExactTime.IsMatch(value)
            && DateTimeOffset.TryParseExact(
                value,
                "yyyy-MM-dd'T'HH:mm:ss'Z'",
                CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal
                    | DateTimeStyles.AdjustToUniversal,
                out _);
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
        string propertyName,
        out string result)
    {
        result = string.Empty;
        if (!value.TryGetProperty(
                propertyName,
                out JsonElement property)
            || property.ValueKind != JsonValueKind.String
            || property.GetString() is not { } parsed)
        {
            return false;
        }

        result = parsed;
        return true;
    }
}
