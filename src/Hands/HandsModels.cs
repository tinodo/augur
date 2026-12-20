using System.Text.Json;

namespace Augur.Hands;

public sealed record OperationTarget(
    string ResourceId,
    string Incarnation);

public sealed record RuleOperation(
    string Operation,
    string Id,
    long Generation,
    string ScopeId,
    OperationTarget Target,
    string? ModelRef,
    string? CardRef,
    string? RouteKey,
    string[]? ExpectedRuleHashes,
    long? ProposedCostMicrosUsd,
    string? OwnershipEvidenceHash,
    string? AbsenceEvidenceHash,
    string? Reason,
    string ApprovalRef,
    DateTimeOffset ObservedAt,
    DateTimeOffset ExpiresAt,
    string IdempotencyKey,
    string ContentHash);

public sealed record OperationApproval(
    string Id,
    long Generation,
    string ScopeId,
    string ArtifactKind,
    string ArtifactHash,
    string OperationHash,
    string Operation,
    string Reviewer,
    DateTimeOffset ApprovedAt,
    DateTimeOffset ExpiresAt,
    DateTimeOffset? RevokedAt);

public sealed record RuleCard(
    string Id,
    long Version,
    string[] SignalTypes,
    string[] EvidenceHashes,
    string ContentHash,
    int SeriesCount);

public sealed record MetricAlertPlan(
    string Id,
    string OperationId,
    string ScopeId,
    string TargetResourceId,
    string AzureResourceId,
    string AlertRuleName,
    string MetricNamespace,
    string MetricName,
    string TimeAggregation,
    string Operator,
    decimal Value,
    string EvaluationFrequency,
    string WindowSize,
    int Severity,
    bool Enabled,
    string ContentHash);

public sealed record ExecutionRequest(
    RuleOperation Operation,
    RuleCard? Card,
    MetricAlertPlan? MetricPlan);

public sealed record ExecutionScope(
    string Id,
    long Generation,
    bool Enabled,
    OperationTarget Target,
    string AzureResourceId,
    string AlertResourceGroupId,
    string AlertLocation,
    string[] AllowedOperations,
    DateTimeOffset ExpiresAt);

public enum ExecutionStatus
{
    Applied,
    AlreadyApplied,
    Disabled,
    Invalid,
    NotFound,
    Bound,
    Unverified,
}

// What a successful operation changed, so the ledger can say what is now in
// place without re-reading the request.
public sealed record ExecutionDetails(
    string TargetKey,
    string AzureResourceId,
    string AlertRuleName,
    string? PlanHash,
    long CostMicrosUsd,
    bool Removed);

public sealed record ExecutionResult(
    ExecutionStatus Status,
    string OperationId,
    string? AlertRuleId,
    string? Reason,
    ExecutionDetails? Details = null)
{
    public static ExecutionResult Applied(
        string operationId,
        string alertRuleId,
        ExecutionDetails? details = null)
    {
        return new(
            ExecutionStatus.Applied,
            operationId,
            alertRuleId,
            null,
            details);
    }

    public static ExecutionResult Denied(
        ExecutionStatus status,
        string operationId,
        string reason)
    {
        return new(status, operationId, null, reason);
    }
}

public sealed record RawJsonDocument(
    JsonElement Root)
{
    public static RawJsonDocument Parse(ReadOnlyMemory<byte> document)
    {
        using JsonDocument parsed = JsonDocument.Parse(
            document,
            new JsonDocumentOptions
            {
                MaxDepth = 32,
            });
        return new RawJsonDocument(parsed.RootElement.Clone());
    }
}
