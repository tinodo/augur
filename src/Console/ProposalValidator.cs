using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml;

namespace Augur.OperatorConsole;

public sealed record ProposalView(
    string Id,
    string Hash,
    string Kind,
    string OperationId,
    string ApprovalId,
    string ResourceName,
    string ResourceType,
    string ResourceGroup,
    string AzureResourceId,
    string Headline,
    string Condition,
    string Severity,
    long CostMicrosUsd,
    string Rationale,
    string Evidence,
    DateTimeOffset CreatedAt,
    DateTimeOffset ExpiresAt,
    string Model);

// Everything the approval needs, taken from a proposal that has passed every
// check. The request and scope bytes are the exact text the executor will read.
public sealed record ValidProposal(
    ProposalView View,
    byte[] RequestBytes,
    byte[] ScopeBytes,
    string ScopeId,
    long Generation,
    string ArtifactKind,
    string ArtifactHash,
    string OperationHash,
    string TargetKey);

public sealed record ProposalCheck(
    ValidProposal? Proposal,
    string Reason)
{
    public bool IsValid => Proposal is not null;
}

// Checks a proposal the way the executor will, before the owner is asked to
// approve it. The screen is built from the exact request (never from the
// explanatory text next to it), so what is shown is what will be done.
public sealed class ProposalValidator(AutopilotOptions options)
{
    public const int MaximumBytes = 64 * 1024;

    // What one rule costs a month, as the console prices it. A proposal's own
    // figure is not trusted: it has to match, so the allowance is real.
    public const long RuleCostMicrosUsd = 100_000;

    private static readonly Regex ProposalId =
        new("^proposal-[0-9a-f]{32}$", RegexOptions.CultureInvariant);

    private static readonly Regex OperationId =
        new("^operation-[0-9a-f]{32}$", RegexOptions.CultureInvariant);

    private static readonly Regex ApprovalId =
        new("^approval-[0-9a-f]{32}$", RegexOptions.CultureInvariant);

    private static readonly Regex Symbol =
        new(
            "^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$",
            RegexOptions.CultureInvariant);

    private static readonly Regex Sha =
        new("^[0-9a-f]{64}$", RegexOptions.CultureInvariant);

    private static readonly Regex Signal =
        new(
            "^[A-Za-z0-9][A-Za-z0-9._/-]{0,255}$",
            RegexOptions.CultureInvariant);

    private static readonly Regex CardIdPattern =
        new(
            "^[A-Za-z0-9][A-Za-z0-9._-]{0,111}$",
            RegexOptions.CultureInvariant);

    private static readonly string[] RootKeys =
    [
        "schemaVersion", "kind", "id", "operationKind", "createdAt",
        "expiresAt", "context", "request", "scope", "contentHash",
    ];

    private static readonly string[] UpsertKeys =
    [
        "schemaVersion", "kind", "operation", "id", "generation", "scopeId",
        "target", "modelRef", "cardRef", "routeKey", "expectedRuleHashes",
        "proposedCostMicrosUsd", "approvalRef", "observedAt", "expiresAt",
        "idempotencyKey",
    ];

    private static readonly string[] CleanupKeys =
    [
        "schemaVersion", "kind", "operation", "id", "generation", "scopeId",
        "target", "ownershipEvidenceHash", "absenceEvidenceHash", "reason",
        "approvalRef", "observedAt", "expiresAt", "idempotencyKey",
    ];

    private static readonly string[] CardKeys =
    [
        "schemaVersion", "kind", "id", "version", "purpose", "scenario",
        "signalTypes", "dimensions", "evidenceHashes", "limitations",
        "epoch", "contentHash",
    ];

    private static readonly string[] PlanKeys =
    [
        "schemaVersion", "kind", "id", "operationId", "scopeId",
        "targetResourceId", "azureResourceId", "alertRuleName",
        "metricNamespace", "metricName", "timeAggregation", "operator",
        "threshold", "evaluationFrequency", "windowSize", "severity",
        "enabled", "contentHash",
    ];

    private static readonly string[] ScopeKeys =
    [
        "schemaVersion", "kind", "id", "generation", "scopeClass", "enabled",
        "target", "alertResourceGroupId", "alertLocation",
        "allowedOperations", "expiresAt",
    ];

    public ProposalCheck Check(
        ReadOnlyMemory<byte> document,
        DateTimeOffset now)
    {
        if (document.Length is 0 or > MaximumBytes)
        {
            return Invalid("size");
        }

        try
        {
            using JsonDocument json = JsonDocument.Parse(
                document,
                new JsonDocumentOptions { MaxDepth = 32 });
            return Check(json.RootElement);
        }
        catch (JsonException)
        {
            return Invalid("json");
        }
        catch (InvalidOperationException)
        {
            return Invalid("shape");
        }
        catch (KeyNotFoundException)
        {
            return Invalid("shape");
        }
        catch (FormatException)
        {
            return Invalid("format");
        }
    }

    private ProposalCheck Check(JsonElement root)
    {
        if (!Keys(root, RootKeys)
            || !Int(root, "schemaVersion", out long schema)
            || schema != 1
            || !Str(root, "kind", out string kind)
            || kind != "proposal"
            || !Str(root, "id", out string id)
            || !ProposalId.IsMatch(id)
            || !Str(root, "operationKind", out string operationKind)
            || operationKind is not ("upsert" or "cleanup")
            || !Time(root, "createdAt", out DateTimeOffset createdAt)
            || !Time(root, "expiresAt", out DateTimeOffset expiresAt)
            || !Str(root, "contentHash", out string contentHash)
            || contentHash != CanonicalJson.HashWithout(
                root,
                "contentHash"))
        {
            return Invalid("envelope");
        }

        JsonElement request = root.GetProperty("request");
        JsonElement scope = root.GetProperty("scope");
        JsonElement context = root.GetProperty("context");
        if (request.ValueKind != JsonValueKind.Object
            || scope.ValueKind != JsonValueKind.Object
            || context.ValueKind != JsonValueKind.Object)
        {
            return Invalid("shape");
        }

        bool upsert = operationKind == "upsert";
        if (!Keys(
                request,
                upsert
                    ? ["operation", "card", "metricAlertPlan"]
                    : ["operation"]))
        {
            return Invalid("request");
        }

        JsonElement operation = request.GetProperty("operation");
        if (!Keys(operation, upsert ? UpsertKeys : CleanupKeys)
            || !Int(operation, "schemaVersion", out long operationSchema)
            || operationSchema != 1
            || !Str(operation, "kind", out string operationType)
            || operationType != "rule_operation"
            || !Str(operation, "operation", out string operationName)
            || operationName != operationKind
            || !Str(operation, "id", out string operationId)
            || !OperationId.IsMatch(operationId)
            || !Int(operation, "generation", out long generation)
            || generation is < 1 or > 9_007_199_254_740_991
            || !Str(operation, "scopeId", out string scopeId)
            || !Symbol.IsMatch(scopeId)
            || !Str(operation, "approvalRef", out string approvalId)
            || !ApprovalId.IsMatch(approvalId)
            || !Time(operation, "observedAt", out DateTimeOffset observedAt)
            || !Time(operation, "expiresAt", out DateTimeOffset operationExpires)
            || operationExpires <= observedAt
            || operationExpires - observedAt > TimeSpan.FromDays(1)
            || operationExpires != expiresAt
            || !Str(operation, "idempotencyKey", out string idempotency)
            || !Symbol.IsMatch(idempotency)
            || !Target(
                operation.GetProperty("target"),
                out string targetResource,
                out string targetIncarnation))
        {
            return Invalid("operation");
        }

        if (!CheckScope(
                scope,
                scopeId,
                generation,
                targetResource,
                targetIncarnation,
                operationKind,
                operationExpires,
                out string azureResourceId))
        {
            return Invalid("scope");
        }

        // The names the rule, the scope and the target carry are derived from
        // the resource shown to the owner, so what is approved is exactly the
        // resource on the screen and no other resource's rule.
        string subjectHash = CanonicalJson.Hash(
            azureResourceId.ToLowerInvariant());
        if (targetResource != $"resource:{subjectHash}"
            || targetIncarnation != $"incarnation:{subjectHash}"
            || scopeId != $"scope:{subjectHash[..32]}")
        {
            return Invalid("identity");
        }

        string operationHash = CanonicalJson.Hash(operation);
        string artifactKind;
        string artifactHash;
        string model = string.Empty;
        long cost = 0;
        string headline;
        string condition;
        string severity = string.Empty;
        string resourceName = ArmIds.NameOf(azureResourceId);
        if (upsert)
        {
            if (!Str(operation, "modelRef", out model)
                || !model.StartsWith("model:", StringComparison.Ordinal)
                || !Symbol.IsMatch(model["model:".Length..])
                || !Str(operation, "routeKey", out string route)
                || !route.StartsWith("route:", StringComparison.Ordinal)
                || !Symbol.IsMatch(route["route:".Length..])
                || !Int(operation, "proposedCostMicrosUsd", out cost)
                || cost != RuleCostMicrosUsd
                || !Str(operation, "cardRef", out string cardRef)
                || !Hashes(
                    operation.GetProperty("expectedRuleHashes"),
                    out string[] expected))
            {
                return Invalid("operation");
            }

            if (!CheckCardAndPlan(
                    request.GetProperty("card"),
                    request.GetProperty("metricAlertPlan"),
                    operationId,
                    scopeId,
                    targetResource,
                    targetIncarnation,
                    azureResourceId,
                    cardRef,
                    expected,
                    out artifactHash,
                    out condition,
                    out severity))
            {
                return Invalid("card-or-plan");
            }

            artifactKind = "card";
            headline = $"Add monitoring for {resourceName}";
            model = model["model:".Length..];
        }
        else
        {
            if (!Hash(operation, "ownershipEvidenceHash")
                || !Hash(operation, "absenceEvidenceHash")
                || !Str(operation, "reason", out string reason)
                || reason != "verified_target_absence")
            {
                return Invalid("operation");
            }

            artifactKind = "rule_operation";
            artifactHash = operationHash;
            headline = $"Remove the alert rule for {resourceName}";
            condition =
                "The resource no longer exists. Azure is asked again just " +
                "before the rule is deleted.";
        }

        var view = new ProposalView(
            id,
            contentHash,
            operationKind,
            operationId,
            approvalId,
            resourceName,
            ArmIds.TypeOf(azureResourceId),
            ArmIds.GroupNameOf(azureResourceId),
            azureResourceId,
            headline,
            condition,
            severity,
            cost,
            Text(context, "rationale", 240),
            EvidenceText(context, upsert),
            createdAt,
            expiresAt,
            model);
        return new ProposalCheck(
            new ValidProposal(
                view,
                Encoding.UTF8.GetBytes(request.GetRawText()),
                Encoding.UTF8.GetBytes(scope.GetRawText()),
                scopeId,
                generation,
                artifactKind,
                artifactHash,
                operationHash,
                TargetKeyOf(targetResource, targetIncarnation)),
            string.Empty);
    }

    // The key Hands uses to name the one rule for a target.
    public static string TargetKeyOf(string resourceId, string incarnation)
    {
        return CanonicalJson.Hash($"{resourceId}|{incarnation}")[..32];
    }

    private bool CheckScope(
        JsonElement scope,
        string scopeId,
        long generation,
        string targetResource,
        string targetIncarnation,
        string operationKind,
        DateTimeOffset operationExpires,
        out string azureResourceId)
    {
        azureResourceId = string.Empty;
        if (!Keys(scope, ScopeKeys)
            || !Int(scope, "schemaVersion", out long schema)
            || schema != 1
            || !Str(scope, "kind", out string kind)
            || kind != "scope"
            || !Str(scope, "id", out string id)
            || id != scopeId
            || !Int(scope, "generation", out long scopeGeneration)
            || scopeGeneration != generation
            || !Str(scope, "scopeClass", out string scopeClass)
            || scopeClass != "resource"
            || scope.GetProperty("enabled").ValueKind != JsonValueKind.True
            || !Str(scope, "alertResourceGroupId", out string rulesGroup)
            || !ArmIds.IsResourceGroupId(rulesGroup)
            || !Str(scope, "alertLocation", out string location)
            || location != "global"
            || !Time(scope, "expiresAt", out DateTimeOffset scopeExpires)
            || scopeExpires < operationExpires)
        {
            return false;
        }

        // The rules group and the enrolled groups come from the deployment,
        // so a proposal cannot widen where rules go or what is watched.
        if (options.RulesResourceGroupId.Length == 0
            || !ArmIds.Same(rulesGroup, options.RulesResourceGroupId))
        {
            return false;
        }

        JsonElement operations = scope.GetProperty("allowedOperations");
        if (operations.ValueKind != JsonValueKind.Array
            || operations.GetArrayLength() != 1
            || operations[0].ValueKind != JsonValueKind.String
            || operations[0].GetString() != operationKind)
        {
            return false;
        }

        JsonElement target = scope.GetProperty("target");
        if (!Keys(target, ["resourceId", "incarnation", "azureResourceId"])
            || !Str(target, "resourceId", out string resource)
            || resource != targetResource
            || !Str(target, "incarnation", out string incarnation)
            || incarnation != targetIncarnation
            || !Str(target, "azureResourceId", out string azure)
            || !ArmIds.IsResourceId(azure))
        {
            return false;
        }

        string targetGroup = ArmIds.GroupOf(azure);
        if (!options.EnrolledResourceGroupIds.Any(
            enrolled => ArmIds.Same(enrolled, targetGroup)))
        {
            return false;
        }

        azureResourceId = azure;
        return true;
    }

    private static bool CheckCardAndPlan(
        JsonElement card,
        JsonElement plan,
        string operationId,
        string scopeId,
        string targetResource,
        string targetIncarnation,
        string azureResourceId,
        string cardRef,
        string[] expectedHashes,
        out string cardHash,
        out string condition,
        out string severity)
    {
        cardHash = string.Empty;
        condition = string.Empty;
        severity = string.Empty;
        if (!Keys(card, CardKeys)
            || !Int(card, "schemaVersion", out long cardSchema)
            || cardSchema != 1
            || !Str(card, "kind", out string cardKind)
            || cardKind != "card"
            || !Str(card, "id", out string cardId)
            || !Int(card, "version", out long cardVersion)
            || cardVersion < 1
            || cardRef != $"{cardId}:{cardVersion}"
            || !CardIdPattern.IsMatch(cardId)
            || !Str(card, "purpose", out string purpose)
            || !Symbol.IsMatch(purpose)
            || !Str(card, "scenario", out string scenario)
            || !Symbol.IsMatch(scenario)
            || !Str(card, "epoch", out string epoch)
            || !Symbol.IsMatch(epoch)
            || !SymbolArray(card.GetProperty("signalTypes"))
            || !SymbolArray(card.GetProperty("limitations"))
            || !Dimensions(card.GetProperty("dimensions"))
            || !Str(card, "contentHash", out cardHash)
            || cardHash != CanonicalJson.HashWithout(card, "contentHash")
            || !Keys(plan, PlanKeys)
            || !Int(plan, "schemaVersion", out long planSchema)
            || planSchema != 1
            || !Str(plan, "kind", out string planKind)
            || planKind != "metric_alert_plan"
            || !Str(plan, "contentHash", out string planHash)
            || planHash != CanonicalJson.HashWithout(plan, "contentHash")
            || !expectedHashes.Contains(planHash, StringComparer.Ordinal)
            || !Str(plan, "operationId", out string planOperation)
            || planOperation != operationId
            || !Str(plan, "scopeId", out string planScope)
            || planScope != scopeId
            || !Str(plan, "targetResourceId", out string planTarget)
            || planTarget != targetResource
            || !Str(plan, "azureResourceId", out string planAzure)
            || planAzure != azureResourceId
            || !Str(plan, "alertRuleName", out string ruleName)
            || ruleName != "augur-" + TargetKeyOf(
                targetResource,
                targetIncarnation)
            || !Str(plan, "metricNamespace", out string metricNamespace)
            || !Signal.IsMatch(metricNamespace)
            || metricNamespace.Contains("..", StringComparison.Ordinal)
            || !Str(plan, "metricName", out string metricName)
            || !Signal.IsMatch(metricName)
            || metricName.Contains("..", StringComparison.Ordinal)
            || !Str(plan, "timeAggregation", out string aggregation)
            || aggregation is not (
                "Average" or "Minimum" or "Maximum" or "Total" or "Count")
            || !Str(plan, "operator", out string comparison)
            || comparison is not (
                "GreaterThan" or "GreaterThanOrEqual"
                or "LessThan" or "LessThanOrEqual")
            || !plan.GetProperty("threshold").TryGetDecimal(
                out decimal threshold)
            || !Str(plan, "evaluationFrequency", out string frequency)
            || !Duration(frequency, out TimeSpan frequencySpan)
            || !Str(plan, "windowSize", out string window)
            || !Duration(window, out TimeSpan windowSpan)
            || windowSpan < frequencySpan
            || !Int(plan, "severity", out long severityLevel)
            || severityLevel is < 0 or > 4
            || plan.GetProperty("enabled").ValueKind != JsonValueKind.True)
        {
            return false;
        }

        JsonElement evidence = card.GetProperty("evidenceHashes");
        if (!Hashes(evidence, out string[] hashes)
            || !hashes.Contains(planHash, StringComparer.Ordinal))
        {
            return false;
        }

        JsonElement signals = card.GetProperty("signalTypes");
        if (signals.ValueKind != JsonValueKind.Array
            || !signals.EnumerateArray().Any(
                signal => signal.ValueKind == JsonValueKind.String
                    && signal.GetString() == metricName))
        {
            return false;
        }

        severity = severityLevel switch
        {
            0 => "Critical",
            1 => "Error",
            2 => "Warning",
            3 => "Informational",
            _ => "Verbose",
        };
        condition = Condition(
            aggregation,
            metricName,
            comparison,
            threshold,
            windowSpan,
            frequencySpan);
        return true;
    }

    // Plain-words form of an approved request, for the list of rules Augur
    // manages. It never decides anything: the executor read the same bytes.
    public static string DescribeRequest(byte[] request)
    {
        try
        {
            using JsonDocument json = JsonDocument.Parse(request);
            if (!json.RootElement.TryGetProperty(
                    "metricAlertPlan",
                    out JsonElement plan)
                || !Str(plan, "metricName", out string metric)
                || !Str(plan, "timeAggregation", out string aggregation)
                || !Str(plan, "operator", out string comparison)
                || !plan.GetProperty("threshold").TryGetDecimal(
                    out decimal threshold)
                || !Str(plan, "evaluationFrequency", out string frequency)
                || !Duration(frequency, out TimeSpan frequencySpan)
                || !Str(plan, "windowSize", out string window)
                || !Duration(window, out TimeSpan windowSpan))
            {
                return string.Empty;
            }

            return Condition(
                aggregation,
                metric,
                comparison,
                threshold,
                windowSpan,
                frequencySpan);
        }
        catch (Exception exception)
            when (exception is JsonException
                or InvalidOperationException
                or KeyNotFoundException)
        {
            return string.Empty;
        }
    }

    private static string Condition(
        string aggregation,
        string metricName,
        string comparison,
        decimal threshold,
        TimeSpan window,
        TimeSpan frequency)
    {
        return
            $"{aggregation} {metricName} is {Comparison(comparison)} " +
            $"{threshold.ToString("0.##########", CultureInfo.InvariantCulture)}" +
            $" over {Words(window)}, checked every {Words(frequency)}.";
    }

    private static bool SymbolArray(JsonElement value)
    {
        if (value.ValueKind != JsonValueKind.Array
            || value.GetArrayLength() is < 1 or > 25)
        {
            return false;
        }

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
        }

        return true;
    }

    private static bool Dimensions(JsonElement value)
    {
        if (value.ValueKind != JsonValueKind.Array
            || value.GetArrayLength() is < 1 or > 8)
        {
            return false;
        }

        var names = new HashSet<string>(StringComparer.Ordinal);
        long series = 1;
        foreach (JsonElement dimension in value.EnumerateArray())
        {
            if (!Keys(dimension, ["name", "values"])
                || !Str(dimension, "name", out string name)
                || !Symbol.IsMatch(name)
                || !names.Add(name))
            {
                return false;
            }

            JsonElement values = dimension.GetProperty("values");
            if (values.ValueKind != JsonValueKind.Array
                || values.GetArrayLength() is < 1 or > 25)
            {
                return false;
            }

            var seen = new HashSet<string>(StringComparer.Ordinal);
            foreach (JsonElement entry in values.EnumerateArray())
            {
                string text;
                if (entry.ValueKind == JsonValueKind.String
                    && entry.GetString() is { } candidate
                    && Symbol.IsMatch(candidate))
                {
                    text = candidate;
                }
                else if (entry.ValueKind == JsonValueKind.Number
                    && entry.TryGetInt64(out long number)
                    && Math.Abs(number) <= 9_007_199_254_740_991)
                {
                    text = number.ToString(CultureInfo.InvariantCulture);
                }
                else
                {
                    return false;
                }

                if (!seen.Add(text))
                {
                    return false;
                }
            }

            series *= seen.Count;
            if (series > 10_000)
            {
                return false;
            }
        }

        return true;
    }

    private static string Comparison(string value)
    {
        return value switch
        {
            "GreaterThan" => "above",
            "GreaterThanOrEqual" => "at or above",
            "LessThan" => "below",
            _ => "at or below",
        };
    }

    private static string Words(TimeSpan span)
    {
        if (span.TotalDays >= 1 && span.TotalDays % 1 == 0)
        {
            return Plural((int)span.TotalDays, "day");
        }

        if (span.TotalHours >= 1 && span.TotalHours % 1 == 0)
        {
            return Plural((int)span.TotalHours, "hour");
        }

        return Plural((int)span.TotalMinutes, "minute");
    }

    private static string Plural(int count, string unit)
    {
        return count == 1 ? $"1 {unit}" : $"{count} {unit}s";
    }

    private static bool Duration(string value, out TimeSpan span)
    {
        span = default;
        try
        {
            span = XmlConvert.ToTimeSpan(value);
            return span >= TimeSpan.FromMinutes(1)
                && span <= TimeSpan.FromDays(1);
        }
        catch (FormatException)
        {
            return false;
        }
    }

    private static string EvidenceText(JsonElement context, bool upsert)
    {
        if (!upsert)
        {
            return
                "Azure no longer lists this resource, and Augur checks again " +
                "just before it deletes the rule.";
        }

        var parts = new List<string>();
        string? basis = BasisText(context);
        if (basis is not null)
        {
            parts.Add(basis);
        }

        parts.Add(ReplayText(context, basis is not null && IsMeasured(context)));
        string? facts = ClassText(context);
        if (facts is not null)
        {
            parts.Add(facts);
        }

        return string.Join(' ', parts);
    }

    // Whether the level was measured from the resource's history, which is
    // what makes the replay a test on days that were not used for it.
    private static bool IsMeasured(JsonElement context)
    {
        return context.TryGetProperty("basis", out JsonElement basis)
            && basis.ValueKind == JsonValueKind.Object
            && Word(basis, "form", out string form)
            && form == "baseline";
    }

    // Where the level of the rule comes from, next to the number: measured
    // from this resource's own history, or a level that has a meaning of its
    // own. A proposal made before levels were measured has no basis, and
    // says nothing about one.
    private static string? BasisText(JsonElement context)
    {
        if (!context.TryGetProperty("basis", out JsonElement basis)
            || basis.ValueKind != JsonValueKind.Object
            || !Word(basis, "form", out string form))
        {
            return null;
        }

        string unit = Word(basis, "unit", out string unitText)
            ? unitText
            : "the metric's unit";
        if (form == "fixed")
        {
            return
                "The level has a meaning of its own in this metric's unit " +
                $"({unit}), so it is not measured.";
        }

        if (form != "baseline"
            || !Word(basis, "statistic", out string statistic)
            || !Number(basis, "factor", out double factor)
            || !Number(basis, "tuningDays", out double days)
            || !basis.TryGetProperty("stats", out JsonElement stats)
            || stats.ValueKind != JsonValueKind.Object
            || !Number(stats, "median", out double median)
            || !Number(stats, "p95", out double p95)
            || !Number(stats, "p99", out double p99)
            || !Number(stats, "max", out double max))
        {
            return null;
        }

        string name = statistic switch
        {
            "median" => "middle value",
            "p95" => "95th percentile",
            "p99" => "99th percentile",
            "max" => "highest value",
            _ => string.Empty,
        };
        double chosen = statistic switch
        {
            "median" => median,
            "p95" => p95,
            "p99" => p99,
            _ => max,
        };
        if (name.Length == 0)
        {
            return null;
        }

        // The measured span is only as good as the share of it that had
        // data, so the proposal says both.
        string coverage = Int(stats, "windows", out long windows)
            && Int(stats, "withData", out long withData)
            && windows > 0
            && withData >= 0
            && withData <= windows
                ? $"; {withData} of {windows} checks had data"
                : string.Empty;
        return
            $"Measured on {Period(days * 24)} of this resource's own " +
            $"history ({unit}{coverage}): middle {Plain(median)}, 95th " +
            $"percentile {Plain(p95)}, 99th percentile {Plain(p99)}, " +
            $"highest {Plain(max)}. The level is {Plain(factor)} times the " +
            $"{name} ({Plain(chosen)}).";
    }

    private static string ReplayText(JsonElement context, bool measured)
    {
        if (!context.TryGetProperty("backtest", out JsonElement test)
            || test.ValueKind != JsonValueKind.Object
            || !Int(test, "windows", out long windows)
            || !Int(test, "withData", out long withData)
            || !Int(test, "fired", out long fired)
            || windows < 0 || withData < 0 || fired < 0)
        {
            return "No metric history was available to check this against.";
        }

        // Proposals made before the replay was longer say nothing of its
        // length, and it was 24 hours.
        string period = Period(
            Number(test, "hours", out double hours) && hours > 0
                ? hours
                : 24);
        if (withData < Math.Min(windows, 6))
        {
            return
                $"There was too little metric history in the last {period} " +
                $"to test this rule ({withData} of {windows} checks had " +
                "data).";
        }

        string times = fired == 1 ? "time" : "times";
        return measured
            ? $"In the last {period}, which were not used to choose the " +
                $"level, this would have fired {fired} {times} in " +
                $"{withData} checks that had data."
            : $"Over the last {period} this would have fired {fired} " +
                $"{times} in {withData} checks that had data.";
    }

    private static string? ClassText(JsonElement context)
    {
        if (!context.TryGetProperty("class", out JsonElement facts)
            || facts.ValueKind != JsonValueKind.Array)
        {
            return null;
        }

        var items = new List<string>();
        foreach (JsonElement fact in facts.EnumerateArray().Take(2))
        {
            if (fact.ValueKind == JsonValueKind.Object
                && Word(fact, "property", out string property)
                && Word(fact, "value", out string value))
            {
                items.Add($"{property} = {value}");
            }
        }

        return items.Count == 0
            ? null
            : "Size or tier this was made for: " +
                string.Join(", ", items) + ".";
    }

    private static string Period(double hours)
    {
        return hours >= 48
            ? $"{Math.Round(hours / 24, 1).ToString("0.#", CultureInfo.InvariantCulture)} days"
            : $"{Math.Round(hours).ToString("0", CultureInfo.InvariantCulture)} hours";
    }

    // A number as people read it, with a few digits and no exponent.
    private static string Plain(double value)
    {
        return double.IsFinite(value)
            ? Math.Round(value, 4).ToString("0.####", CultureInfo.InvariantCulture)
            : "0";
    }

    // A short plain word or two, with only the characters a name, a unit or a
    // size is written in, so nothing else from a proposal reaches the screen.
    private static bool Word(JsonElement element, string name, out string text)
    {
        text = string.Empty;
        if (!element.TryGetProperty(name, out JsonElement value)
            || value.ValueKind != JsonValueKind.String
            || value.GetString() is not { Length: > 0 and <= 48 } raw
            || !Regex.IsMatch(
                raw,
                "^[A-Za-z0-9][A-Za-z0-9._ /-]*\\z",
                RegexOptions.CultureInvariant))
        {
            return false;
        }

        text = raw;
        return true;
    }

    private static bool Number(
        JsonElement element,
        string name,
        out double value)
    {
        value = 0;
        return element.TryGetProperty(name, out JsonElement number)
            && number.ValueKind == JsonValueKind.Number
            && number.TryGetDouble(out value)
            && double.IsFinite(value);
    }

    private static string Text(
        JsonElement element,
        string name,
        int maximum)
    {
        if (!element.TryGetProperty(name, out JsonElement value)
            || value.ValueKind != JsonValueKind.String)
        {
            return string.Empty;
        }

        string text = Regex.Replace(
            value.GetString() ?? string.Empty,
            "[^A-Za-z0-9 .,;:()%/'+-]",
            string.Empty,
            RegexOptions.CultureInvariant);
        return text.Length <= maximum ? text : text[..maximum];
    }

    private static bool Target(
        JsonElement value,
        out string resource,
        out string incarnation)
    {
        resource = string.Empty;
        incarnation = string.Empty;
        return Keys(value, ["resourceId", "incarnation"])
            && Str(value, "resourceId", out resource)
            && Symbol.IsMatch(resource)
            && Str(value, "incarnation", out incarnation)
            && Symbol.IsMatch(incarnation);
    }

    private static bool Hashes(JsonElement value, out string[] hashes)
    {
        hashes = [];
        if (value.ValueKind != JsonValueKind.Array
            || value.GetArrayLength() is < 1 or > 25)
        {
            return false;
        }

        var list = new List<string>();
        foreach (JsonElement item in value.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.String
                || item.GetString() is not { } text
                || !Sha.IsMatch(text))
            {
                return false;
            }

            list.Add(text);
        }

        hashes = [.. list];
        return true;
    }

    private static bool Hash(JsonElement element, string name)
    {
        return Str(element, name, out string value) && Sha.IsMatch(value);
    }

    private static bool Keys(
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

    private static bool Str(
        JsonElement element,
        string name,
        out string value)
    {
        value = string.Empty;
        if (!element.TryGetProperty(name, out JsonElement property)
            || property.ValueKind != JsonValueKind.String
            || property.GetString() is not { } text)
        {
            return false;
        }

        value = text;
        return true;
    }

    private static bool Int(
        JsonElement element,
        string name,
        out long value)
    {
        value = 0;
        return element.TryGetProperty(name, out JsonElement property)
            && property.ValueKind == JsonValueKind.Number
            && property.TryGetInt64(out value);
    }

    private static bool Time(
        JsonElement element,
        string name,
        out DateTimeOffset value)
    {
        value = default;
        return Str(element, name, out string text)
            && Regex.IsMatch(
                text,
                "^[0-9]{4}-[0-9]{2}-[0-9]{2}T" +
                "[0-9]{2}:[0-9]{2}:[0-9]{2}Z$",
                RegexOptions.CultureInvariant)
            && DateTimeOffset.TryParseExact(
                text,
                "yyyy-MM-dd'T'HH:mm:ss'Z'",
                CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal
                    | DateTimeStyles.AdjustToUniversal,
                out value);
    }

    private static ProposalCheck Invalid(string reason)
    {
        return new ProposalCheck(null, reason);
    }
}
