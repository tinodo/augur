using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Augur.Registrar;

public sealed class MonitoringCandidateParser
{
    public const int MaxCandidateBytes = 64 * 1024;

    private static readonly Regex Symbol =
        new(
            "^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$",
            RegexOptions.CultureInvariant);

    private static readonly Regex Hash =
        new(
            "^[0-9a-f]{64}$",
            RegexOptions.CultureInvariant);

    private static readonly Regex EventId =
        new(
            "^[A-Za-z0-9][A-Za-z0-9._:-]{0,199}$",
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
        "scopeId",
        "target",
        "azureResourceId",
        "subscriptionId",
        "resourceType",
        "proposedOperation",
        "sourceEventId",
        "sourceEventType",
        "evidenceHash",
        "occurredAt",
        "observedAt",
        "idempotencyKey",
    ];

    private static readonly string[] TargetProperties =
    [
        "resourceId",
        "incarnation",
    ];

    public bool TryParse(
        string json,
        out MonitoringCandidate? candidate)
    {
        candidate = null;
        if (string.IsNullOrWhiteSpace(json)
            || System.Text.Encoding.UTF8.GetByteCount(json)
                > MaxCandidateBytes)
        {
            return false;
        }

        try
        {
            using JsonDocument document = JsonDocument.Parse(
                json,
                new JsonDocumentOptions
                {
                    MaxDepth = 24,
                });
            JsonElement root = document.RootElement;
            if (!HasExactKeys(root, RootProperties)
                || !root.TryGetProperty(
                    "schemaVersion",
                    out JsonElement schemaValue)
                || schemaValue.ValueKind != JsonValueKind.Number
                || !schemaValue.TryGetInt32(out int schemaVersion)
                || schemaVersion != 1
                || !TryString(root, "kind", out string kind)
                || kind != "monitoring_candidate"
                || !TryString(root, "id", out string id)
                || !Symbol.IsMatch(id)
                || !TryString(root, "scopeId", out string scopeId)
                || !Symbol.IsMatch(scopeId)
                || !TryTarget(
                    root.GetProperty("target"),
                    out CandidateTarget? target)
                || !TryString(
                    root,
                    "azureResourceId",
                    out string azureResourceId)
                || !IsResourceId(azureResourceId)
                || !TryString(
                    root,
                    "subscriptionId",
                    out string subscriptionId)
                || !Guid.TryParseExact(subscriptionId, "D", out _)
                || GetSubscriptionId(azureResourceId) != subscriptionId
                || !TryString(
                    root,
                    "resourceType",
                    out string resourceType)
                || resourceType.Length is < 3 or > 160
                || !ResourceTypePattern.IsMatch(resourceType)
                || GetResourceType(azureResourceId) != resourceType
                || !TryString(
                    root,
                    "proposedOperation",
                    out string proposedOperation)
                || proposedOperation is not "upsert" and not "cleanup"
                || !TryString(
                    root,
                    "sourceEventId",
                    out string sourceEventId)
                || sourceEventId.Length is < 1 or > 200
                || !EventId.IsMatch(sourceEventId)
                || !TryString(
                    root,
                    "sourceEventType",
                    out string sourceEventType)
                || !OperationMatchesEvent(
                    proposedOperation,
                    sourceEventType)
                || !TryString(
                    root,
                    "evidenceHash",
                    out string evidenceHash)
                || !Hash.IsMatch(evidenceHash)
                || !TryTime(root, "occurredAt", out string occurredAt)
                || !TryTime(root, "observedAt", out string observedAt)
                || ParseTime(occurredAt) > ParseTime(observedAt)
                || !TryString(
                    root,
                    "idempotencyKey",
                    out string idempotencyKey)
                || !Symbol.IsMatch(idempotencyKey)
                || id != $"candidate:{evidenceHash[..48]}"
                || idempotencyKey
                    != $"candidate:{evidenceHash}"
                || scopeId
                    != $"scope:{CanonicalJson.Hash(
                        azureResourceId)[..32]}"
                || target!.ResourceId
                    != $"resource:{CanonicalJson.Hash(
                        azureResourceId)}"
                || target!.Incarnation
                    != $"incarnation:{CanonicalJson.Hash(
                        azureResourceId)}")
            {
                return false;
            }

            candidate = new MonitoringCandidate(
                schemaVersion,
                kind,
                id,
                scopeId,
                target!,
                azureResourceId,
                subscriptionId,
                resourceType,
                proposedOperation,
                sourceEventId,
                sourceEventType,
                evidenceHash,
                occurredAt,
                observedAt,
                idempotencyKey);
            return true;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    private static bool OperationMatchesEvent(
        string operation,
        string eventType)
    {
        return operation == "upsert"
            ? eventType == "feed.resource.changed.v2"
            : eventType == "feed.resource.deleted.v2";
    }

    private static bool TryTarget(
        JsonElement value,
        out CandidateTarget? target)
    {
        target = null;
        if (!HasExactKeys(value, TargetProperties)
            || !TryString(
                value,
                "resourceId",
                out string resourceId)
            || resourceId.Length > 128
            || !Symbol.IsMatch(resourceId)
            || !TryString(
                value,
                "incarnation",
                out string incarnation)
            || incarnation.Length > 128
            || !Symbol.IsMatch(incarnation))
        {
            return false;
        }

        target = new CandidateTarget(resourceId, incarnation);
        return true;
    }

    private static bool IsResourceId(string value)
    {
        if (value.Length is 0 or > 2_048
            || !value.StartsWith("/", StringComparison.Ordinal)
            || value.EndsWith("/", StringComparison.Ordinal)
            || value.Contains("//", StringComparison.Ordinal)
            || value.Any(char.IsControl))
        {
            return false;
        }

        string[] segments = value[1..].Split('/');
        return segments.Length >= 8
            && segments[0].Equals(
                "subscriptions",
                StringComparison.OrdinalIgnoreCase)
            && Guid.TryParseExact(segments[1], "D", out _)
            && segments[2].Equals(
                "resourceGroups",
                StringComparison.OrdinalIgnoreCase)
            && segments[4].Equals(
                "providers",
                StringComparison.OrdinalIgnoreCase)
            && (segments.Length - 6) % 2 == 0
            && segments.Skip(3).All(IsSafePathSegment);
    }

    private static string GetSubscriptionId(string resourceId)
    {
        string[] segments = resourceId[1..].Split('/');
        return segments.Length > 1 ? segments[1] : string.Empty;
    }

    private static string GetResourceType(string resourceId)
    {
        string[] segments = resourceId[1..].Split('/');
        if (segments.Length < 8)
        {
            return string.Empty;
        }

        var types = new List<string>();
        for (int index = 6; index < segments.Length; index += 2)
        {
            types.Add(segments[index]);
        }

        return $"{segments[5]}/{string.Join("/", types)}";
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

    private static DateTimeOffset ParseTime(string value)
    {
        return DateTimeOffset.ParseExact(
            value,
            "yyyy-MM-dd'T'HH:mm:ss'Z'",
            CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal
                | DateTimeStyles.AdjustToUniversal);
    }
}
