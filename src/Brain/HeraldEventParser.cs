using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Augur.Brain;

public sealed class HeraldEventParser
{
    public const int MaxEventBytes = 64 * 1024;

    private const string ChangedType = "feed.resource.changed.v2";
    private const string DeletedType = "feed.resource.deleted.v2";
    private const string ConnectedType =
        "feed.subscription.connected.v2";

    private static readonly Regex EventId =
        new(
            "^[A-Za-z0-9][A-Za-z0-9._:-]{0,199}$",
            RegexOptions.CultureInvariant);

    private static readonly Regex Guid =
        new(
            "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-" +
            "[0-9a-f]{4}-[0-9a-f]{12}$",
            RegexOptions.CultureInvariant);

    private static readonly Regex ResourceSubject =
        new(
            "^/subscriptions/(?<subscription>" +
            "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-" +
            "[0-9a-f]{4}-[0-9a-f]{12})" +
            "/resourceGroups/[A-Za-z0-9][A-Za-z0-9._()-]{0,79}" +
            "/providers/[A-Za-z][A-Za-z0-9]*(?:-[A-Za-z0-9]+)*" +
            "(?:\\.[A-Za-z][A-Za-z0-9]*(?:-[A-Za-z0-9]+)*)+" +
            "(?:/(?![Pp][Rr][Oo][Vv][Ii][Dd][Ee][Rr][Ss]/)" +
            "[A-Za-z][A-Za-z0-9]*(?:-[A-Za-z0-9]+)*/" +
            "[A-Za-z0-9][A-Za-z0-9._()-]*)+$",
            RegexOptions.CultureInvariant);

    private static readonly Regex ResourceType =
        new(
            "^[A-Za-z][A-Za-z0-9]*(?:-[A-Za-z0-9]+)*" +
            "(?:\\.[A-Za-z][A-Za-z0-9]*(?:-[A-Za-z0-9]+)*)+" +
            "/(?![Pp][Rr][Oo][Vv][Ii][Dd][Ee][Rr][Ss](?:/|$))" +
            "[A-Za-z][A-Za-z0-9]*(?:-[A-Za-z0-9]+)*" +
            "(?:/(?!(?:[Pp][Rr][Oo][Vv][Ii][Dd][Ee][Rr][Ss])(?:/|$))" +
            "[A-Za-z][A-Za-z0-9]*(?:-[A-Za-z0-9]+)*)*$",
            RegexOptions.CultureInvariant);

    private static readonly string[] ResourceEnvelopeKeys =
    [
        "specversion",
        "id",
        "source",
        "type",
        "subject",
        "time",
        "datacontenttype",
        "data",
    ];

    private static readonly string[] ConnectedEnvelopeKeys =
    [
        "specversion",
        "id",
        "source",
        "type",
        "time",
        "datacontenttype",
        "data",
    ];

    private static readonly string[] ResourceDataKeys =
    [
        "subscriptionId",
        "resourceType",
        "operation",
        "outcome",
        "occurredAt",
        "observedAt",
    ];

    private static readonly string[] ConnectedDataKeys =
    [
        "subscriptionId",
        "connectionGeneration",
        "connectedAt",
    ];

    public HeraldParseResult Parse(string message)
    {
        if (string.IsNullOrWhiteSpace(message)
            || System.Text.Encoding.UTF8.GetByteCount(message)
                > MaxEventBytes)
        {
            return Reject("event payload is missing or too large");
        }

        JsonDocument document;
        try
        {
            document = JsonDocument.Parse(
                message,
                new JsonDocumentOptions
                {
                    MaxDepth = 64,
                });
        }
        catch (JsonException)
        {
            return Reject("event payload is not valid JSON");
        }

        using (document)
        {
            JsonElement root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object
                || !TryString(root, "type", out string? eventType))
            {
                return Reject("event envelope type is invalid");
            }

            return eventType switch
            {
                ChangedType or DeletedType =>
                    ParseResourceEvent(root, eventType),
                ConnectedType => ParseConnectedEvent(root),
                _ => Reject("event type is not admitted"),
            };
        }
    }

    private static HeraldParseResult ParseResourceEvent(
        JsonElement root,
        string eventType)
    {
        if (!HasExactKeys(root, ResourceEnvelopeKeys)
            || !TryConst(root, "specversion", "1.0")
            || !TryString(root, "id", out string? eventId)
            || !EventId.IsMatch(eventId)
            || !TryString(root, "datacontenttype", out string? contentType)
            || contentType != "application/json"
            || !TryString(root, "source", out string? source)
            || !TryTime(root, "time", out string eventTime)
            || !TryString(root, "subject", out string? subject)
            || subject.Length > 1024
            || !TryResourceSubject(
                subject,
                out string subjectSubscription,
                out string subjectResourceType))
        {
            return Reject("resource event envelope is not canonical");
        }

        Match sourceMatch = Regex.Match(
            source,
            "^urn:herald:subscription:" +
            "(?<subscription>[0-9a-f-]{36})$",
            RegexOptions.CultureInvariant);
        if (!sourceMatch.Success
            || !Guid.IsMatch(
                sourceMatch.Groups["subscription"].Value)
            || !string.Equals(
                sourceMatch.Groups["subscription"].Value,
                subjectSubscription,
                StringComparison.Ordinal))
        {
            return Reject("resource event source is not exact");
        }

        JsonElement data = root.GetProperty("data");
        if (!HasExactKeys(data, ResourceDataKeys)
            || !TryString(
                data,
                "subscriptionId",
                out string? subscriptionId)
            || !Guid.IsMatch(subscriptionId)
            || subscriptionId != subjectSubscription
            || !TryString(
                data,
                "resourceType",
                out string? resourceType)
            || resourceType.Length is < 3 or > 160
            || !ResourceType.IsMatch(resourceType)
            || resourceType != subjectResourceType
            || !TryString(data, "operation", out string? operation)
            || !TryConst(data, "outcome", "Succeeded")
            || !TryTime(data, "occurredAt", out string? occurredAt)
            || !TryTime(data, "observedAt", out string? observedAt))
        {
            return Reject("resource event data is not canonical");
        }

        string requiredOperation =
            eventType == ChangedType ? "write|action" : "delete";
        bool operationMatches = eventType == ChangedType
            ? operation is "write" or "action"
            : operation == "delete";
        if (!operationMatches)
        {
            return Reject(
                "resource event operation does not match its type: " +
                requiredOperation);
        }

        DateTimeOffset occurred = ParseTime(occurredAt);
        DateTimeOffset observed = ParseTime(observedAt);
        DateTimeOffset eventObserved = ParseTime(eventTime);
        if (occurred > observed || eventObserved != observed)
        {
            return Reject(
                "resource event times are not causally canonical");
        }

        string eventHash = CanonicalJson.Hash(root);
        string subjectHash = CanonicalJson.Hash(subject);
        string proposedOperation =
            eventType == ChangedType ? "upsert" : "cleanup";
        string targetId = $"resource:{subjectHash}";
        string incarnation = $"incarnation:{subjectHash}";
        string scopeId = $"scope:{subjectHash[..32]}";
        string candidateId = $"candidate:{eventHash[..48]}";

        var candidate = new MonitoringCandidate(
            SchemaVersion: 1,
            Kind: "monitoring_candidate",
            Id: candidateId,
            ScopeId: scopeId,
            Target: new CandidateTarget(targetId, incarnation),
            AzureResourceId: subject,
            SubscriptionId: subscriptionId,
            ResourceType: resourceType,
            ProposedOperation: proposedOperation,
            SourceEventId: eventId,
            SourceEventType: eventType,
            EvidenceHash: eventHash,
            OccurredAt: occurredAt,
            ObservedAt: observedAt,
            IdempotencyKey: $"candidate:{eventHash}");

        return new HeraldParseResult(true, candidate, null);
    }

    private static HeraldParseResult ParseConnectedEvent(
        JsonElement root)
    {
        if (!HasExactKeys(root, ConnectedEnvelopeKeys)
            || !TryConst(root, "specversion", "1.0")
            || !TryString(root, "datacontenttype", out string? contentType)
            || contentType != "application/json"
            || !TryString(root, "id", out string? eventId)
            || !Regex.IsMatch(
                eventId,
                "^subscription-[0-9a-f]{32}$",
                RegexOptions.CultureInvariant)
            || !TryString(root, "source", out string? source)
            || !TryTime(root, "time", out string eventTime))
        {
            return Reject("subscription event envelope is not canonical");
        }

        Match sourceMatch = Regex.Match(
            source,
            "^urn:herald:subscription:" +
            "(?<subscription>[0-9a-f-]{36})$",
            RegexOptions.CultureInvariant);
        JsonElement data = root.GetProperty("data");
        if (!sourceMatch.Success
            || !Guid.IsMatch(
                sourceMatch.Groups["subscription"].Value)
            || !HasExactKeys(data, ConnectedDataKeys)
            || !TryString(
                data,
                "subscriptionId",
                out string? subscriptionId)
            || subscriptionId
                != sourceMatch.Groups["subscription"].Value
            || data.GetProperty("connectionGeneration").ValueKind
                != JsonValueKind.Number
            || !data.GetProperty("connectionGeneration").TryGetInt64(
                out long generation)
            || generation < 1
            || generation > 9_007_199_254_740_991
            || !TryTime(
                data,
                "connectedAt",
                out string connectedAt))
        {
            return Reject("subscription event data is not canonical");
        }

        string expectedEventId =
            "subscription-" +
            CanonicalJson.Hash(
                $"{subscriptionId}|{generation}|{connectedAt}")[..32];
        if (eventTime != connectedAt || eventId != expectedEventId)
        {
            return Reject(
                "subscription event identity or time is not canonical");
        }

        return new HeraldParseResult(true, null, null);
    }

    private static bool TryResourceSubject(
        string value,
        out string subscription,
        out string resourceType)
    {
        Match match = ResourceSubject.Match(value);
        subscription = match.Success
            ? match.Groups["subscription"].Value
            : string.Empty;
        resourceType = string.Empty;
        if (!match.Success)
        {
            return false;
        }

        string[] segments = value[1..].Split('/');
        var types = new List<string>();
        for (int index = 6; index < segments.Length; index += 2)
        {
            types.Add(segments[index]);
        }

        resourceType = $"{segments[5]}/{string.Join("/", types)}";
        return true;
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

    private static bool TryString(
        JsonElement source,
        string propertyName,
        out string value)
    {
        value = string.Empty;
        if (!source.TryGetProperty(propertyName, out JsonElement property)
            || property.ValueKind != JsonValueKind.String)
        {
            return false;
        }

        string? parsed = property.GetString();
        if (parsed is null)
        {
            return false;
        }

        value = parsed;
        return true;
    }

    private static bool TryConst(
        JsonElement source,
        string propertyName,
        string expected)
    {
        return TryString(source, propertyName, out string? value)
            && value == expected;
    }

    private static bool TryTime(
        JsonElement source,
        string propertyName,
        out string value)
    {
        if (!TryString(source, propertyName, out value)
            || value is null
            || !Regex.IsMatch(
                value,
                "^[0-9]{4}-[0-9]{2}-[0-9]{2}T" +
                "[0-9]{2}:[0-9]{2}:[0-9]{2}Z$",
                RegexOptions.CultureInvariant))
        {
            return false;
        }

        return DateTimeOffset.TryParseExact(
            value,
            "yyyy-MM-dd'T'HH:mm:ss'Z'",
            CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal
                | DateTimeStyles.AdjustToUniversal,
            out _);
    }

    private static bool HasExactKeys(
        JsonElement source,
        IReadOnlyCollection<string> expected)
    {
        if (source.ValueKind != JsonValueKind.Object)
        {
            return false;
        }

        var actual = new HashSet<string>(StringComparer.Ordinal);
        foreach (JsonProperty property in source.EnumerateObject())
        {
            if (!actual.Add(property.Name))
            {
                return false;
            }
        }

        return actual.SetEquals(expected);
    }

    private static HeraldParseResult Reject(string reason)
    {
        return new HeraldParseResult(false, null, reason);
    }
}
