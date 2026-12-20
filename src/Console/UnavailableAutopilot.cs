namespace Augur.OperatorConsole;

// Stands in for the stores while the deployment has not enabled monitoring
// changes. The service never reaches them: it answers "not enabled" first.
internal sealed class UnavailableAutopilot
    : IProposalReader,
        IDecisionStore,
        IOutcomeReader,
        IOperationDispatcher,
        IAssessmentThrottle
{
    public Task<IReadOnlyList<ProposalBlob>> ListAsync(
        int limit,
        CancellationToken cancellationToken)
    {
        throw NotEnabled();
    }

    public Task<byte[]?> GetRawAsync(
        string proposalId,
        CancellationToken cancellationToken)
    {
        throw NotEnabled();
    }

    public Task PutRequestAsync(
        string operationId,
        ReadOnlyMemory<byte> request,
        CancellationToken cancellationToken)
    {
        throw NotEnabled();
    }

    public Task PutScopeAsync(
        string scopeId,
        ReadOnlyMemory<byte> scope,
        CancellationToken cancellationToken)
    {
        throw NotEnabled();
    }

    public Task PutApprovalAsync(
        string approvalId,
        ReadOnlyMemory<byte> approval,
        string operationHash,
        CancellationToken cancellationToken)
    {
        throw NotEnabled();
    }

    public Task PutAuditAsync(
        string approvalId,
        ReadOnlyMemory<byte> audit,
        CancellationToken cancellationToken)
    {
        throw NotEnabled();
    }

    public Task<ISet<string>> ListApprovalIdsAsync(
        CancellationToken cancellationToken)
    {
        throw NotEnabled();
    }

    public Task<string?> GetApprovalOperationHashAsync(
        string approvalId,
        CancellationToken cancellationToken)
    {
        throw NotEnabled();
    }

    public Task<byte[]?> GetRequestAsync(
        string operationId,
        CancellationToken cancellationToken)
    {
        throw NotEnabled();
    }

    public Task DeleteOutcomeAsync(
        string operationId,
        CancellationToken cancellationToken)
    {
        throw NotEnabled();
    }

    public Task<IReadOnlyList<OutcomeEntry>> ListOutcomesAsync(
        CancellationToken cancellationToken)
    {
        throw NotEnabled();
    }

    public Task<OutcomeEntry?> GetOutcomeAsync(
        string operationId,
        CancellationToken cancellationToken)
    {
        throw NotEnabled();
    }

    public Task<IReadOnlyList<TargetEntry>> ListTargetsAsync(
        CancellationToken cancellationToken)
    {
        throw NotEnabled();
    }

    public Task EnqueueOperationAsync(
        string operationId,
        CancellationToken cancellationToken)
    {
        throw NotEnabled();
    }

    public Task EnqueueAssessmentAsync(
        CancellationToken cancellationToken)
    {
        throw NotEnabled();
    }

    public Task<ThrottleDecision> TryAcquireAsync(
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        throw NotEnabled();
    }

    private static InvalidOperationException NotEnabled()
    {
        return new InvalidOperationException(
            "Monitoring changes are not enabled for this console.");
    }
}
