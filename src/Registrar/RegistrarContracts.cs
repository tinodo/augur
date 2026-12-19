using System.Text.Json.Serialization;

namespace Augur.Registrar;

public sealed record MonitoringCandidate(
    int SchemaVersion,
    string Kind,
    string Id,
    string ScopeId,
    CandidateTarget Target,
    string AzureResourceId,
    string SubscriptionId,
    string ResourceType,
    string ProposedOperation,
    string SourceEventId,
    string SourceEventType,
    string EvidenceHash,
    string OccurredAt,
    string ObservedAt,
    string IdempotencyKey);

public sealed record CandidateTarget(
    string ResourceId,
    string Incarnation);

public sealed record ReviewDraft(
    int SchemaVersion,
    string Kind,
    string Id,
    int Version,
    string Status,
    string CandidateId,
    string CandidateHash,
    RuleOperation Operation,
    DraftCard Card,
    string ContentHash);

public sealed record RuleOperation(
    int SchemaVersion,
    string Kind,
    string Operation,
    string Id,
    long Generation,
    string ScopeId,
    CandidateTarget Target,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? ModelRef,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? CardRef,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? RouteKey,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string[]? ExpectedRuleHashes,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    long? ProposedCostMicrosUsd,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? OwnershipEvidenceHash,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? AbsenceEvidenceHash,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? Reason,
    string ApprovalRef,
    string ObservedAt,
    string ExpiresAt,
    string IdempotencyKey);

public sealed record DraftCard(
    int SchemaVersion,
    string Kind,
    string Id,
    int Version,
    string Purpose,
    string Scenario,
    string[] SignalTypes,
    DraftCardDimension[] Dimensions,
    string[] EvidenceHashes,
    string[] Limitations,
    string Epoch,
    string ContentHash);

public sealed record DraftCardDimension(
    string Name,
    string[] Values);

public sealed record DraftIdempotencyRecord(
    int SchemaVersion,
    string Kind,
    string IdempotencyKey,
    string DraftId,
    int Version,
    string DraftHash,
    string RecordedAt);
