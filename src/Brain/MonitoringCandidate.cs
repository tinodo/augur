namespace Augur.Brain;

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

public sealed record HeraldParseResult(
    bool IsValid,
    MonitoringCandidate? Candidate,
    string? RejectionReason);
