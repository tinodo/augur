using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml;

namespace Augur.Hands;

public sealed class HandsExecutionParser
{
    public const int MaxRequestBytes = 128 * 1024;
    public const int MaxStateBytes = 64 * 1024;

    private static readonly Regex Symbol =
        new(
            "^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$",
            RegexOptions.CultureInvariant);

    private static readonly Regex CardId =
        new(
            "^[A-Za-z0-9][A-Za-z0-9._-]{0,111}$",
            RegexOptions.CultureInvariant);

    private static readonly Regex Hash =
        new(
            "^[0-9a-f]{64}$",
            RegexOptions.CultureInvariant);

    private static readonly string[] UpsertProperties =
    [
        "schemaVersion",
        "kind",
        "operation",
        "id",
        "generation",
        "scopeId",
        "target",
        "modelRef",
        "cardRef",
        "routeKey",
        "expectedRuleHashes",
        "proposedCostMicrosUsd",
        "approvalRef",
        "observedAt",
        "expiresAt",
        "idempotencyKey",
    ];

    private static readonly string[] CleanupProperties =
    [
        "schemaVersion",
        "kind",
        "operation",
        "id",
        "generation",
        "scopeId",
        "target",
        "ownershipEvidenceHash",
        "absenceEvidenceHash",
        "reason",
        "approvalRef",
        "observedAt",
        "expiresAt",
        "idempotencyKey",
    ];

    private static readonly string[] TargetProperties =
    [
        "resourceId",
        "incarnation",
    ];

    private static readonly string[] ApprovalProperties =
    [
        "schemaVersion",
        "kind",
        "id",
        "generation",
        "scopeId",
        "artifactKind",
        "artifactHash",
        "operationHash",
        "operation",
        "reviewer",
        "approvedAt",
        "expiresAt",
        "revokedAt",
    ];

    private static readonly string[] CardProperties =
    [
        "schemaVersion",
        "kind",
        "id",
        "version",
        "purpose",
        "scenario",
        "signalTypes",
        "dimensions",
        "evidenceHashes",
        "limitations",
        "epoch",
        "contentHash",
    ];

    private static readonly string[] MetricPlanProperties =
    [
        "schemaVersion",
        "kind",
        "id",
        "operationId",
        "scopeId",
        "targetResourceId",
        "azureResourceId",
        "alertRuleName",
        "metricNamespace",
        "metricName",
        "timeAggregation",
        "operator",
        "threshold",
        "evaluationFrequency",
        "windowSize",
        "severity",
        "enabled",
        "contentHash",
    ];

    public bool TryParseRequest(
        ReadOnlyMemory<byte> document,
        out ExecutionRequest? request,
        out string reason)
    {
        request = null;
        reason = string.Empty;
        if (document.Length is 0 or > MaxRequestBytes)
        {
            reason = "operation request size is not admitted";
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
            if (root.ValueKind != JsonValueKind.Object
                || !HasUniqueKeys(root)
                || !root.TryGetProperty(
                    "operation",
                    out JsonElement operationValue)
                || !TryOperation(
                    operationValue,
                    out RuleOperation? operation))
            {
                reason = "operation envelope is invalid";
                return false;
            }

            RuleCard? card = null;
            MetricAlertPlan? plan = null;
            if (operation!.Operation == "upsert")
            {
                HashSet<string> keys =
                    EnumerateKeys(root).ToHashSet(
                        StringComparer.Ordinal);
                if (!keys.SetEquals(
                        [
                            "operation",
                            "card",
                            "metricAlertPlan",
                        ])
                    || !TryCard(
                        root.GetProperty("card"),
                        out card)
                    || !TryMetricPlan(
                        root.GetProperty("metricAlertPlan"),
                        out plan))
                {
                    reason = "upsert evidence is incomplete";
                    return false;
                }
            }
            else if (!EnumerateKeys(root).SequenceEqual(["operation"]))
            {
                reason = "cleanup must carry no unbound artifacts";
                return false;
            }

            request = new ExecutionRequest(
                operation,
                card,
                plan);
            return true;
        }
        catch (JsonException)
        {
            reason = "operation request is not valid JSON";
            return false;
        }
        catch (InvalidOperationException)
        {
            reason = "operation request shape is invalid";
            return false;
        }
    }

    public bool TryParseApproval(
        ReadOnlyMemory<byte> document,
        DateTimeOffset asOf,
        out OperationApproval? approval)
    {
        approval = null;
        if (document.Length is 0 or > MaxStateBytes)
        {
            return false;
        }

        try
        {
            using JsonDocument json = JsonDocument.Parse(
                document,
                new JsonDocumentOptions
                {
                    MaxDepth = 24,
                });
            JsonElement root = json.RootElement;
            if (!HasExactKeys(root, ApprovalProperties)
                || !TryInteger(root, "schemaVersion", out long schema)
                || schema != 1
                || !TryConst(root, "kind", "approval")
                || !TrySymbol(root, "id", out string id)
                || !TryInteger(
                    root,
                    "generation",
                    out long generation)
                || generation is < 1 or > 9_007_199_254_740_991
                || !TrySymbol(root, "scopeId", out string scopeId)
                || !TryString(
                    root,
                    "artifactKind",
                    out string artifactKind)
                || artifactKind
                    is not "rule_operation"
                    and not "plan"
                    and not "card"
                || !TryHash(
                    root,
                    "artifactHash",
                    out string artifactHash)
                || !TryHash(
                    root,
                    "operationHash",
                    out string operationHash)
                || !TryString(root, "operation", out string operation)
                || operation is not "upsert" and not "cleanup"
                || !TrySymbol(
                    root,
                    "reviewer",
                    out string reviewer)
                || !TryTime(
                    root,
                    "approvedAt",
                    out DateTimeOffset approvedAt)
                || !TryTime(
                    root,
                    "expiresAt",
                    out DateTimeOffset expiresAt)
                || expiresAt <= approvedAt
                || expiresAt - approvedAt > TimeSpan.FromDays(366)
                || !TryNullableTime(
                    root,
                    "revokedAt",
                    out DateTimeOffset? revokedAt)
                || revokedAt is not null
                    && (revokedAt < approvedAt
                        || revokedAt >= expiresAt)
                || asOf < approvedAt
                || asOf >= expiresAt
                || revokedAt is not null && asOf >= revokedAt)
            {
                return false;
            }

            approval = new OperationApproval(
                id,
                generation,
                scopeId,
                artifactKind,
                artifactHash,
                operationHash,
                operation,
                reviewer,
                approvedAt,
                expiresAt,
                revokedAt);
            return true;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    public bool TryParseScope(
        ReadOnlyMemory<byte> document,
        out ExecutionScope? scope)
    {
        scope = null;
        if (document.Length is 0 or > MaxStateBytes)
        {
            return false;
        }

        try
        {
            using JsonDocument json = JsonDocument.Parse(
                document,
                new JsonDocumentOptions
                {
                    MaxDepth = 24,
                });
            JsonElement root = json.RootElement;
            string[] keys =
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
            JsonElement targetValue = root.GetProperty("target");
            if (!HasExactKeys(root, keys)
                || !TryInteger(root, "schemaVersion", out long schema)
                || schema != 1
                || !TryConst(root, "kind", "scope")
                || !TrySymbol(root, "id", out string id)
                || !TryInteger(
                    root,
                    "generation",
                    out long generation)
                || generation is < 1 or > 9_007_199_254_740_991
                || !TryConst(root, "scopeClass", "resource")
                || !TryBoolean(root, "enabled", out bool enabled)
                || !TryScopeTarget(
                    targetValue,
                    out OperationTarget? target,
                    out string azureResourceId)
                || !TryString(
                    root,
                    "alertResourceGroupId",
                    out string resourceGroupId)
                || !IsResourceGroupId(resourceGroupId)
                || !TryString(
                    root,
                    "alertLocation",
                    out string alertLocation)
                || alertLocation != "global"
                || !TryOperationArray(
                    root.GetProperty("allowedOperations"),
                    out string[]? operations)
                || !TryTime(
                    root,
                    "expiresAt",
                    out DateTimeOffset expiresAt))
            {
                return false;
            }

            scope = new ExecutionScope(
                id,
                generation,
                enabled,
                target!,
                azureResourceId,
                resourceGroupId,
                alertLocation,
                operations!,
                expiresAt);
            return true;
        }
        catch (JsonException)
        {
            return false;
        }
        catch (KeyNotFoundException)
        {
            return false;
        }
        catch (InvalidOperationException)
        {
            return false;
        }
    }

    private static bool TryOperation(
        JsonElement value,
        out RuleOperation? result)
    {
        result = null;
        if (!TryString(value, "operation", out string operation)
            || operation is not "upsert" and not "cleanup")
        {
            return false;
        }

        IReadOnlyCollection<string> expected =
            operation == "upsert"
                ? UpsertProperties
                : CleanupProperties;
        if (!HasExactKeys(value, expected)
            || !TryInteger(value, "schemaVersion", out long schema)
            || schema != 1
            || !TryConst(value, "kind", "rule_operation")
            || !TrySymbol(value, "id", out string id)
            || !TryInteger(
                value,
                "generation",
                out long generation)
            || generation is < 1 or > 9_007_199_254_740_991
            || !TrySymbol(value, "scopeId", out string scopeId)
            || !TryTarget(
                value.GetProperty("target"),
                out OperationTarget? target)
            || !TrySymbol(
                value,
                "approvalRef",
                out string approvalRef)
            || !TryTime(
                value,
                "observedAt",
                out DateTimeOffset observedAt)
            || !TryTime(
                value,
                "expiresAt",
                out DateTimeOffset expiresAt)
            || expiresAt <= observedAt
            || expiresAt - observedAt > TimeSpan.FromDays(1)
            || !TrySymbol(
                value,
                "idempotencyKey",
                out string idempotencyKey))
        {
            return false;
        }

        if (operation == "upsert")
        {
            if (!TryModelRef(value, "modelRef", out string modelRef)
                || !TryCardRef(value, out string cardRef)
                || !TryRouteRef(value, out string routeRef)
                || !TryHashArray(
                    value.GetProperty("expectedRuleHashes"),
                    out string[]? expectedHashes)
                || !TryInteger(
                    value,
                    "proposedCostMicrosUsd",
                    out long cost)
                || cost is < 0 or > 100_000_000)
            {
                return false;
            }

            result = new RuleOperation(
                operation,
                id,
                generation,
                scopeId,
                target!,
                modelRef,
                cardRef,
                routeRef,
                expectedHashes,
                cost,
                null,
                null,
                null,
                approvalRef,
                observedAt,
                expiresAt,
                idempotencyKey,
                CanonicalJson.Hash(value));
            return true;
        }

        if (!TryHash(
                value,
                "ownershipEvidenceHash",
                out string ownershipHash)
            || !TryHash(
                value,
                "absenceEvidenceHash",
                out string absenceHash)
            || !TryString(value, "reason", out string cleanupReason)
            || cleanupReason
                is not "verified_target_absence"
                and not "authorized_teardown"
                and not "authorized_rule_retirement")
        {
            return false;
        }

        result = new RuleOperation(
            operation,
            id,
            generation,
            scopeId,
            target!,
            null,
            null,
            null,
            null,
            null,
            ownershipHash,
            absenceHash,
            cleanupReason,
            approvalRef,
            observedAt,
            expiresAt,
            idempotencyKey,
            CanonicalJson.Hash(value));
        return true;
    }

    private static bool TryCard(
        JsonElement value,
        out RuleCard? result)
    {
        result = null;
        if (!HasExactKeys(value, CardProperties)
            || !TryInteger(value, "schemaVersion", out long schema)
            || schema != 1
            || !TryConst(value, "kind", "card")
            || !TryCardId(value, "id", out string id)
            || !TryInteger(value, "version", out long version)
            || version is < 1 or > 9_007_199_254_740_991
            || !TrySymbol(value, "purpose", out _)
            || !TrySymbol(value, "scenario", out _)
            || !TrySymbolArray(
                value.GetProperty("signalTypes"),
                out string[]? signalTypes,
                minimum: 1)
            || !TryDimensions(
                value.GetProperty("dimensions"),
                out int seriesCount)
            || !TryHashArray(
                value.GetProperty("evidenceHashes"),
                out string[]? evidenceHashes)
            || !TrySymbolArray(
                value.GetProperty("limitations"),
                out _,
                minimum: 1)
            || !TrySymbol(value, "epoch", out _)
            || !TryHash(
                value,
                "contentHash",
                out string contentHash)
            || contentHash != CanonicalJson.HashWithout(
                value,
                "contentHash"))
        {
            return false;
        }

        result = new RuleCard(
            id,
            version,
            signalTypes!,
            evidenceHashes!,
            contentHash,
            seriesCount);
        return true;
    }

    private static bool TryMetricPlan(
        JsonElement value,
        out MetricAlertPlan? result)
    {
        result = null;
        if (!HasExactKeys(value, MetricPlanProperties)
            || !TryInteger(value, "schemaVersion", out long schema)
            || schema != 1
            || !TryConst(value, "kind", "metric_alert_plan")
            || !TrySymbol(value, "id", out string id)
            || !TrySymbol(
                value,
                "operationId",
                out string operationId)
            || !TrySymbol(value, "scopeId", out string scopeId)
            || !TrySymbol(
                value,
                "targetResourceId",
                out string targetResourceId)
            || !TryString(
                value,
                "azureResourceId",
                out string azureResourceId)
            || !IsResourceId(azureResourceId)
            || !TryString(
                value,
                "alertRuleName",
                out string alertRuleName)
            || !IsAlertRuleName(alertRuleName)
            || !TryProviderSignal(
                value,
                "metricNamespace",
                out string metricNamespace)
            || !TryProviderSignal(
                value,
                "metricName",
                out string metricName)
            || !TryString(
                value,
                "timeAggregation",
                out string timeAggregation)
            || timeAggregation
                is not "Average"
                and not "Minimum"
                and not "Maximum"
                and not "Total"
                and not "Count"
            || !TryString(value, "operator", out string comparison)
            || comparison
                is not "GreaterThan"
                and not "GreaterThanOrEqual"
                and not "LessThan"
                and not "LessThanOrEqual"
            || !value.GetProperty("threshold").TryGetDecimal(
                out decimal threshold)
            || !TryString(
                value,
                "evaluationFrequency",
                out string evaluationFrequency)
            || !IsDuration(evaluationFrequency)
            || !TryString(
                value,
                "windowSize",
                out string windowSize)
            || !IsDuration(windowSize)
            || !TryInteger(value, "severity", out long severity)
            || severity is < 0 or > 4
            || !TryBoolean(value, "enabled", out bool enabled)
            || !TryHash(
                value,
                "contentHash",
                out string contentHash)
            || contentHash != CanonicalJson.HashWithout(
                value,
                "contentHash"))
        {
            return false;
        }

        result = new MetricAlertPlan(
            id,
            operationId,
            scopeId,
            targetResourceId,
            azureResourceId,
            alertRuleName,
            metricNamespace,
            metricName,
            timeAggregation,
            comparison,
            threshold,
            evaluationFrequency,
            windowSize,
            (int)severity,
            enabled,
            contentHash);
        return true;
    }

    private static bool TryDimensions(
        JsonElement value,
        out int seriesCount)
    {
        seriesCount = 1;
        if (value.ValueKind != JsonValueKind.Array
            || value.GetArrayLength() is < 1 or > 8)
        {
            return false;
        }

        var names = new HashSet<string>(StringComparer.Ordinal);
        foreach (JsonElement dimension in value.EnumerateArray())
        {
            if (!HasExactKeys(
                    dimension,
                    ["name", "values"])
                || !TrySymbol(
                    dimension,
                    "name",
                    out string name)
                || !names.Add(name)
                || dimension.GetProperty("values").ValueKind
                    != JsonValueKind.Array
                || dimension.GetProperty("values").GetArrayLength()
                    is < 1 or > 25)
            {
                return false;
            }

            var values = new HashSet<string>(StringComparer.Ordinal);
            foreach (JsonElement dimensionValue in
                dimension.GetProperty("values").EnumerateArray())
            {
                string encoded;
                if (dimensionValue.ValueKind == JsonValueKind.String
                    && dimensionValue.GetString() is { } text
                    && text.Length is >= 1 and <= 128
                    && Symbol.IsMatch(text))
                {
                    encoded = text;
                }
                else if (dimensionValue.ValueKind == JsonValueKind.Number
                    && dimensionValue.TryGetInt64(out long number)
                    && number
                        is >= -9_007_199_254_740_991
                        and <= 9_007_199_254_740_991)
                {
                    encoded = number.ToString(
                        CultureInfo.InvariantCulture);
                }
                else
                {
                    return false;
                }

                if (!values.Add(encoded))
                {
                    return false;
                }
            }

            checked
            {
                try
                {
                    seriesCount *= values.Count;
                }
                catch (OverflowException)
                {
                    return false;
                }
            }
            if (seriesCount > 10_000)
            {
                return false;
            }
        }

        return true;
    }

    private static bool TryTarget(
        JsonElement value,
        out OperationTarget? target)
    {
        target = null;
        if (!HasExactKeys(value, TargetProperties)
            || !TrySymbol(
                value,
                "resourceId",
                out string resourceId)
            || !TrySymbol(
                value,
                "incarnation",
                out string incarnation))
        {
            return false;
        }

        target = new OperationTarget(resourceId, incarnation);
        return true;
    }

    private static bool TryScopeTarget(
        JsonElement value,
        out OperationTarget? target,
        out string azureResourceId)
    {
        azureResourceId = string.Empty;
        target = null;
        if (!HasExactKeys(
                value,
                ["resourceId", "incarnation", "azureResourceId"])
            || !TrySymbol(
                value,
                "resourceId",
                out string resourceId)
            || !TrySymbol(
                value,
                "incarnation",
                out string incarnation)
            || !TryString(
                value,
                "azureResourceId",
                out azureResourceId)
            || !IsResourceId(azureResourceId))
        {
            return false;
        }

        target = new OperationTarget(resourceId, incarnation);
        return true;
    }

    private static bool TryOperationArray(
        JsonElement value,
        out string[]? result)
    {
        result = null;
        if (value.ValueKind != JsonValueKind.Array
            || value.GetArrayLength() is < 1 or > 2)
        {
            return false;
        }

        var parsed = new List<string>();
        foreach (JsonElement item in value.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.String
                || item.GetString()
                    is not "upsert" and not "cleanup")
            {
                return false;
            }

            string operation = item.GetString()!;
            if (parsed.Contains(operation, StringComparer.Ordinal))
            {
                return false;
            }

            parsed.Add(operation);
        }

        result = [.. parsed];
        return true;
    }

    private static bool TryHashArray(
        JsonElement value,
        out string[]? result)
    {
        result = null;
        if (value.ValueKind != JsonValueKind.Array
            || value.GetArrayLength() is < 1 or > 25)
        {
            return false;
        }

        var parsed = new List<string>();
        foreach (JsonElement item in value.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.String
                || item.GetString() is not { } hash
                || !Hash.IsMatch(hash))
            {
                return false;
            }

            parsed.Add(hash);
        }

        result = [.. parsed];
        return true;
    }

    private static bool TrySymbolArray(
        JsonElement value,
        out string[]? result,
        int minimum)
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

    private static bool TryCardRef(
        JsonElement value,
        out string result)
    {
        result = string.Empty;
        if (!TryString(value, "cardRef", out string cardRef)
            || cardRef.Length > 129
            || cardRef.LastIndexOf(':') <= 0)
        {
            return false;
        }

        int separator = cardRef.LastIndexOf(':');
        if (!CardId.IsMatch(cardRef[..separator])
            || !long.TryParse(
                cardRef[(separator + 1)..],
                NumberStyles.None,
                CultureInfo.InvariantCulture,
                out long version)
            || version is < 1 or > 9_007_199_254_740_991)
        {
            return false;
        }

        result = cardRef;
        return true;
    }

    private static bool TryModelRef(
        JsonElement value,
        string name,
        out string result)
    {
        return TryString(value, name, out result)
            && result.Length is >= 7 and <= 128
            && result.StartsWith("model:", StringComparison.Ordinal)
            && Symbol.IsMatch(result[6..]);
    }

    private static bool TryRouteRef(
        JsonElement value,
        out string result)
    {
        return TryString(value, "routeKey", out result)
            && result.Length is >= 7 and <= 128
            && result.StartsWith("route:", StringComparison.Ordinal)
            && Symbol.IsMatch(result[6..]);
    }

    private static bool TryProviderSignal(
        JsonElement value,
        string name,
        out string result)
    {
        return TryString(value, name, out result)
            && result.Length is >= 1 and <= 256
            && !result.Contains("..", StringComparison.Ordinal)
            && !result.Any(char.IsControl)
            && result.All(
                character => char.IsLetterOrDigit(character)
                    || character is '.'
                    or '_'
                    or '-'
                    or '/');
    }

    private static bool IsAlertRuleName(string value)
    {
        return value.Length is >= 3 and <= 64
            && Regex.IsMatch(
                value,
                "^[A-Za-z0-9][A-Za-z0-9._-]*$",
                RegexOptions.CultureInvariant);
    }

    private static bool IsDuration(string value)
    {
        try
        {
            TimeSpan duration = XmlConvert.ToTimeSpan(value);
            return duration >= TimeSpan.FromMinutes(1)
                && duration <= TimeSpan.FromDays(1);
        }
        catch (FormatException)
        {
            return false;
        }
    }

    private static bool IsResourceGroupId(string value)
    {
        string[] segments = SplitResourceId(value);
        return segments.Length == 4
            && segments[0].Equals(
                "subscriptions",
                StringComparison.OrdinalIgnoreCase)
            && Guid.TryParseExact(segments[1], "D", out _)
            && segments[2].Equals(
                "resourceGroups",
                StringComparison.OrdinalIgnoreCase)
            && IsPathSegment(segments[3]);
    }

    private static bool IsResourceId(string value)
    {
        string[] segments = SplitResourceId(value);
        return segments.Length >= 8
            && segments[0].Equals(
                "subscriptions",
                StringComparison.OrdinalIgnoreCase)
            && Guid.TryParseExact(segments[1], "D", out _)
            && segments[2].Equals(
                "resourceGroups",
                StringComparison.OrdinalIgnoreCase)
            && IsPathSegment(segments[3])
            && segments[4].Equals(
                "providers",
                StringComparison.OrdinalIgnoreCase)
            && IsPathSegment(segments[5])
            && (segments.Length - 6) % 2 == 0
            && segments.Skip(6).All(IsPathSegment);
    }

    private static string[] SplitResourceId(string value)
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

    private static bool IsPathSegment(string value)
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

    private static bool TryTime(
        JsonElement value,
        string name,
        out DateTimeOffset result)
    {
        result = default;
        if (!TryString(value, name, out string text)
            || !Regex.IsMatch(
                text,
                "^[0-9]{4}-[0-9]{2}-[0-9]{2}T" +
                "[0-9]{2}:[0-9]{2}:[0-9]{2}Z$",
                RegexOptions.CultureInvariant))
        {
            return false;
        }

        return DateTimeOffset.TryParseExact(
            text,
            "yyyy-MM-dd'T'HH:mm:ss'Z'",
            CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal
                | DateTimeStyles.AdjustToUniversal,
            out result);
    }

    private static bool TryNullableTime(
        JsonElement value,
        string name,
        out DateTimeOffset? result)
    {
        result = null;
        if (!value.TryGetProperty(name, out JsonElement property))
        {
            return false;
        }

        if (property.ValueKind == JsonValueKind.Null)
        {
            return true;
        }

        if (!TryTime(value, name, out DateTimeOffset parsed))
        {
            return false;
        }

        result = parsed;
        return true;
    }

    private static bool HasExactKeys(
        JsonElement value,
        IReadOnlyCollection<string> expected)
    {
        HashSet<string>? actual = EnumerateKeySet(value);
        return actual is not null && actual.SetEquals(expected);
    }

    private static bool HasUniqueKeys(JsonElement value)
    {
        return EnumerateKeySet(value) is not null;
    }

    private static HashSet<string>? EnumerateKeySet(
        JsonElement value)
    {
        if (value.ValueKind != JsonValueKind.Object)
        {
            return null;
        }

        var result = new HashSet<string>(StringComparer.Ordinal);
        return value.EnumerateObject()
            .All(property => result.Add(property.Name))
            ? result
            : null;
    }

    private static IEnumerable<string> EnumerateKeys(
        JsonElement value)
    {
        return value.EnumerateObject()
            .Select(property => property.Name);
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

    private static bool TryConst(
        JsonElement value,
        string name,
        string expected)
    {
        return TryString(value, name, out string actual)
            && actual == expected;
    }

    private static bool TrySymbol(
        JsonElement value,
        string name,
        out string result)
    {
        return TryString(value, name, out result)
            && Symbol.IsMatch(result);
    }

    private static bool TryCardId(
        JsonElement value,
        string name,
        out string result)
    {
        return TryString(value, name, out result)
            && CardId.IsMatch(result);
    }

    private static bool TryHash(
        JsonElement value,
        string name,
        out string result)
    {
        return TryString(value, name, out result)
            && Hash.IsMatch(result);
    }

    private static bool TryInteger(
        JsonElement value,
        string name,
        out long result)
    {
        result = 0;
        return value.TryGetProperty(name, out JsonElement property)
            && property.ValueKind == JsonValueKind.Number
            && property.TryGetInt64(out result);
    }

    private static bool TryBoolean(
        JsonElement value,
        string name,
        out bool result)
    {
        result = false;
        if (!value.TryGetProperty(name, out JsonElement property)
            || property.ValueKind
                is not (JsonValueKind.True or JsonValueKind.False))
        {
            return false;
        }

        result = property.GetBoolean();
        return true;
    }
}
