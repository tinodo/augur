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
        KnowledgeSignal signal,
        BacktestResult backtest,
        string? sourceEventId,
        DateTimeOffset now)
    {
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
            ["limitations"] = new[]
            {
                "provider_metadata_only",
                "threshold_from_type_knowledge",
                "backtest_24h",
            },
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
                },
                ["sourceEventId"] = sourceEventId,
            },
            new Dictionary<string, object?>
            {
                ["operation"] = operation,
                ["card"] = card,
                ["metricAlertPlan"] = plan,
            });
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
