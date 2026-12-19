namespace Augur.Registrar;

public sealed record OperatorSnapshot(
    DateTimeOffset GeneratedAt,
    string Worker,
    IReadOnlyList<OperatorQueueStatus> Queues,
    IReadOnlyList<OperatorDraftStatus> Drafts);

public sealed record OperatorQueueStatus(
    string Name,
    int ApproximateMessages);

public sealed record OperatorDraftStatus(
    string Id,
    int Version,
    string Status,
    string Operation,
    string Target,
    string CandidateId,
    string ObservedAt,
    string ExpiresAt,
    DateTimeOffset LastModified,
    string ContentHash);

public sealed record OperatorSmokeResult(
    string EventId,
    string Queue,
    DateTimeOffset SubmittedAt);
