using System.Globalization;
using System.Text.Json;

namespace Augur.Brain;

public sealed record ProposalTarget(
    string AzureResourceId,
    string ResourceType,
    string TargetId,
    string Incarnation,
    string ScopeId,
    string TargetKey)
{
    // Azure resource ids are case-insensitive, so the hash ignores case: an
    // event and a listing that spell one resource differently still agree on
    // the target, the scope and the one rule that belongs to it.
    public static ProposalTarget Identify(string azureResourceId)
    {
        string subjectHash = CanonicalJson.Hash(
            azureResourceId.ToLowerInvariant());
        string targetId = $"resource:{subjectHash}";
        string incarnation = $"incarnation:{subjectHash}";
        return new ProposalTarget(
            azureResourceId,
            ArmIdentifiers.TypeOf(azureResourceId),
            targetId,
            incarnation,
            $"scope:{subjectHash[..32]}",
            CanonicalJson.Hash($"{targetId}|{incarnation}")[..32]);
    }
}

public sealed record BuiltProposal(
    string Id,
    string OperationId,
    string Kind,
    string TargetKey,
    DateTimeOffset ExpiresAt,
    string ContentHash,
    byte[] Bytes);

// Builds the exact request the owner will be asked to approve, with every
// hash the executor checks. Nothing here decides anything: the knowledge and
// the backtest have already been judged by the caller.
public sealed class ProposalFactory(BrainOptions options)
{
    public const long RuleCostMicrosUsd = 100_000;

    public BuiltProposal CreateUpsert(
        ProposalTarget target,
        KnowledgeRecord knowledge,
        ResourceClass resourceClass,
        SignalAnalysis analysis,
        string? sourceEventId,
        DateTimeOffset now)
    {
        KnowledgeSignal signal = analysis.Signal;
        BacktestResult backtest = analysis.Test;
        SignalBasis basis = analysis.Basis;
        DateTimeOffset created = Floor(now);
        DateTimeOffset expires = created.AddHours(options.ProposalHours);
        long generation = created.ToUnixTimeSeconds();
        string operationId = "operation-" + CanonicalJson.Hash(
            $"upsert|{target.TargetKey}|{signal.Metric}|{generation}")[..32];

        var plan = new Dictionary<string, object?>
        {
            ["schemaVersion"] = 1,
            ["kind"] = "metric_alert_plan",
            ["id"] = "plan-" + CanonicalJson.Hash($"plan|{operationId}")[..32],
            ["operationId"] = operationId,
            ["scopeId"] = target.ScopeId,
            ["targetResourceId"] = target.TargetId,
            ["azureResourceId"] = target.AzureResourceId,
            ["alertRuleName"] = "augur-" + target.TargetKey,
            ["metricNamespace"] = signal.Namespace,
            ["metricName"] = signal.Metric,
            ["timeAggregation"] = signal.Aggregation,
            ["operator"] = signal.Operator,
            ["threshold"] = KnowledgeValidator.Normalize(signal.Threshold),
            ["evaluationFrequency"] = signal.EvaluationFrequency,
            ["windowSize"] = signal.WindowSize,
            ["severity"] = signal.Severity,
            ["enabled"] = true,
        };
        string planHash = HashOf(plan, null);
        plan["contentHash"] = planHash;

        string knowledgeHash = CanonicalJson.Hash(
            JsonSerializer.SerializeToElement(
                knowledge,
                RuntimeJsonOptions.Web));
        var card = new Dictionary<string, object?>
        {
            ["schemaVersion"] = 1,
            ["kind"] = "card",
            ["id"] = "card-" + CanonicalJson.Hash($"card|{operationId}")[..32],
            ["version"] = 1,
            ["purpose"] = "monitoring_proposal",
            ["scenario"] = "owner_approved_metric",
            ["signalTypes"] = new[] { signal.Metric },
            ["dimensions"] = new[]
            {
                new
                {
                    name = "resource",
                    values = new[] { target.TargetId },
                },
            },
            ["evidenceHashes"] = new[]
            {
                planHash,
                knowledge.CatalogHash,
                knowledgeHash,
            },
            ["limitations"] = Limitations(resourceClass, basis),
            ["epoch"] = options.KnowledgeEpoch,
        };
        card["contentHash"] = HashOf(card, null);

        var operation = new Dictionary<string, object?>
        {
            ["schemaVersion"] = 1,
            ["kind"] = "rule_operation",
            ["operation"] = "upsert",
            ["id"] = operationId,
            ["generation"] = generation,
            ["scopeId"] = target.ScopeId,
            ["target"] = Target(target),
            ["modelRef"] = "model:" + options.ModelDeployment,
            ["cardRef"] = $"{card["id"]}:1",
            ["routeKey"] = "route:detection-only",
            ["expectedRuleHashes"] = new[] { planHash },
            ["proposedCostMicrosUsd"] = RuleCostMicrosUsd,
            ["approvalRef"] = ApprovalId(operationId),
            ["observedAt"] = Format(created),
            ["expiresAt"] = Format(expires),
            ["idempotencyKey"] = Idempotency(operationId),
        };

        return Envelope(
            target,
            "upsert",
            operationId,
            created,
            expires,
            generation,
            new Dictionary<string, object?>
            {
                ["rationale"] = signal.Rationale,
                ["model"] = knowledge.Model,
                ["knowledgeId"] = knowledge.Id,
                ["catalogHash"] = knowledge.CatalogHash,
                ["backtest"] = new
                {
                    windows = backtest.Windows,
                    withData = backtest.WithData,
                    fired = backtest.Fired,
                    hours = Rounded(basis.ReplayHours),
                },
                ["basis"] = Basis(basis),
                ["class"] = resourceClass.Facts.Select(
                    fact => new { property = fact.Path, value = fact.Value }),
                ["sourceEventId"] = sourceEventId,
            },
            new Dictionary<string, object?>
            {
                ["operation"] = operation,
                ["card"] = card,
                ["metricAlertPlan"] = plan,
            });
    }

    private static string[] Limitations(
        ResourceClass resourceClass,
        SignalBasis basis)
    {
        var tokens = new List<string>();
        tokens.Add(
            resourceClass.IsKnown
                ? "class_facts_from_azure"
                : "provider_metadata_only");
        tokens.Add(
            basis.Form == ThresholdForms.Baseline
                ? "level_measured_from_resource_history"
                : "level_has_fixed_meaning");
        tokens.Add(
            basis.Form == ThresholdForms.Baseline
                ? "replay_on_unused_history"
                : "replay_on_recent_history");
        return [.. tokens];
    }

    // The basis of a level as the person who approves it sees it. The numbers
    // are rounded for reading and are not what the rule is made from.
    private static object Basis(SignalBasis basis)
    {
        return new
        {
            form = basis.Form,
            statistic = basis.Statistic,
            factor = KnowledgeValidator.Normalize(basis.Factor),
            unit = Unit(basis.Unit),
            tuningDays = Rounded(basis.TuningDays),
            stats = basis.Stats is null
                ? null
                : new
                {
                    windows = basis.Stats.Windows,
                    withData = basis.Stats.WithData,
                    median = Rounded(basis.Stats.Median),
                    p95 = Rounded(basis.Stats.P95),
                    p99 = Rounded(basis.Stats.P99),
                    max = Rounded(basis.Stats.Max),
                },
        };
    }

    private static decimal Rounded(double value)
    {
        return double.IsFinite(value)
            ? KnowledgeValidator.Normalize(
                Baselines.RoundSignificant((decimal)value, 4))
            : 0;
    }

    private static string Unit(string unit)
    {
        string text = new(
            unit.Where(
                    character => char.IsAsciiLetterOrDigit(character)
                        || character is '/' or ' ')
                .Take(24)
                .ToArray());
        return text.Length == 0 ? "Count" : text;
    }

    public BuiltProposal CreateCleanup(
        ProposalTarget target,
        string ownershipEvidenceHash,
        string? sourceEventId,
        DateTimeOffset now)
    {
        DateTimeOffset created = Floor(now);
        DateTimeOffset expires = created.AddHours(options.ProposalHours);
        long generation = created.ToUnixTimeSeconds();
        string operationId = "operation-" + CanonicalJson.Hash(
            $"cleanup|{target.TargetKey}|{generation}")[..32];
        var operation = new Dictionary<string, object?>
        {
            ["schemaVersion"] = 1,
            ["kind"] = "rule_operation",
            ["operation"] = "cleanup",
            ["id"] = operationId,
            ["generation"] = generation,
            ["scopeId"] = target.ScopeId,
            ["target"] = Target(target),
            ["ownershipEvidenceHash"] = ownershipEvidenceHash,
            ["absenceEvidenceHash"] = CanonicalJson.Hash(
                $"absent|{target.AzureResourceId}|{generation}"),
            ["reason"] = "verified_target_absence",
            ["approvalRef"] = ApprovalId(operationId),
            ["observedAt"] = Format(created),
            ["expiresAt"] = Format(expires),
            ["idempotencyKey"] = Idempotency(operationId),
        };

        return Envelope(
            target,
            "cleanup",
            operationId,
            created,
            expires,
            generation,
            new Dictionary<string, object?>
            {
                ["rationale"] =
                    "The resource is gone, so its alert rule can be removed.",
                ["model"] = string.Empty,
                ["sourceEventId"] = sourceEventId,
            },
            new Dictionary<string, object?> { ["operation"] = operation });
    }

    private BuiltProposal Envelope(
        ProposalTarget target,
        string kind,
        string operationId,
        DateTimeOffset created,
        DateTimeOffset expires,
        long generation,
        Dictionary<string, object?> context,
        Dictionary<string, object?> request)
    {
        var scope = new Dictionary<string, object?>
        {
            ["schemaVersion"] = 1,
            ["kind"] = "scope",
            ["id"] = target.ScopeId,
            ["generation"] = generation,
            ["scopeClass"] = "resource",
            ["enabled"] = true,
            ["target"] = new
            {
                resourceId = target.TargetId,
                incarnation = target.Incarnation,
                azureResourceId = target.AzureResourceId,
            },
            ["alertResourceGroupId"] = options.RulesResourceGroupId,
            ["alertLocation"] = "global",
            ["allowedOperations"] = new[] { kind },
            ["expiresAt"] = Format(expires),
        };
        string id = "proposal-" + CanonicalJson.Hash(
            $"proposal|{operationId}")[..32];
        var root = new Dictionary<string, object?>
        {
            ["schemaVersion"] = 1,
            ["kind"] = "proposal",
            ["id"] = id,
            ["operationKind"] = kind,
            ["createdAt"] = Format(created),
            ["expiresAt"] = Format(expires),
            ["context"] = context,
            ["request"] = request,
            ["scope"] = scope,
        };
        string hash = HashOf(root, null);
        root["contentHash"] = hash;
        return new BuiltProposal(
            id,
            operationId,
            kind,
            target.TargetKey,
            expires,
            hash,
            JsonSerializer.SerializeToUtf8Bytes(
                root,
                RuntimeJsonOptions.Web));
    }

    private static object Target(ProposalTarget target)
    {
        return new
        {
            resourceId = target.TargetId,
            incarnation = target.Incarnation,
        };
    }

    private static string ApprovalId(string operationId)
    {
        return "approval-" + CanonicalJson.Hash($"approval|{operationId}")[..32];
    }

    private static string Idempotency(string operationId)
    {
        return "idempotency:" + CanonicalJson.Hash(
            $"idempotency|{operationId}")[..32];
    }

    private static string HashOf(
        Dictionary<string, object?> value,
        string? omitted)
    {
        JsonElement element = JsonSerializer.SerializeToElement(
            value,
            RuntimeJsonOptions.Web);
        return omitted is null
            ? CanonicalJson.Hash(element)
            : CanonicalJson.HashWithout(element, omitted);
    }

    private static DateTimeOffset Floor(DateTimeOffset value)
    {
        return new DateTimeOffset(
            value.Year,
            value.Month,
            value.Day,
            value.Hour,
            value.Minute,
            value.Second,
            TimeSpan.Zero);
    }

    private static string Format(DateTimeOffset value)
    {
        return value.UtcDateTime.ToString(
            "yyyy-MM-dd'T'HH:mm:ss'Z'",
            CultureInfo.InvariantCulture);
    }
}
