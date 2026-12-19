using Microsoft.Extensions.Options;

namespace Augur.Hands;

public sealed class HandsOperationService(
    HandsExecutionParser parser,
    IApprovalStore approvalStore,
    IExecutionScopeStore scopeStore,
    IMetricAlertClient alertClient,
    IOptions<HandsOptions> options,
    TimeProvider timeProvider)
{
    public async Task<ExecutionResult> ExecuteAsync(
        ReadOnlyMemory<byte> requestBytes,
        CancellationToken cancellationToken)
    {
        if (!options.Value.ExecutionEnabled)
        {
            return ExecutionResult.Denied(
                ExecutionStatus.Disabled,
                string.Empty,
                "execution is disabled");
        }

        if (!parser.TryParseRequest(
                requestBytes,
                out ExecutionRequest? request,
                out string reason)
            || request is null)
        {
            return ExecutionResult.Denied(
                ExecutionStatus.Invalid,
                string.Empty,
                reason);
        }

        RuleOperation operation = request.Operation;
        DateTimeOffset now = timeProvider.GetUtcNow();
        if (now < operation.ObservedAt
            || now >= operation.ExpiresAt)
        {
            return ExecutionResult.Denied(
                ExecutionStatus.Bound,
                operation.Id,
                "operation is not current");
        }

        ReadOnlyMemory<byte>? scopeBytes = await scopeStore.GetAsync(
            operation.ScopeId,
            cancellationToken);
        ReadOnlyMemory<byte>? approvalBytes =
            await approvalStore.GetAsync(
                operation.ApprovalRef,
                cancellationToken);
        if (scopeBytes is null || approvalBytes is null)
        {
            return ExecutionResult.Denied(
                ExecutionStatus.NotFound,
                operation.Id,
                "exact scope and approval records are required");
        }

        if (!parser.TryParseScope(
                scopeBytes.Value,
                out ExecutionScope? scope)
            || scope is null
            || !parser.TryParseApproval(
                approvalBytes.Value,
                now,
                out OperationApproval? approval)
            || approval is null)
        {
            return ExecutionResult.Denied(
                ExecutionStatus.Invalid,
                operation.Id,
                "scope or approval record is invalid");
        }

        if (!ValidateCoreBinding(
                operation,
                approval,
                scope,
                now)
            || approval.Reviewer != "owner")
        {
            return ExecutionResult.Denied(
                ExecutionStatus.Bound,
                operation.Id,
                "scope or owner approval binding does not match");
        }

        string alertRuleName =
            ExpectedAlertRuleName(operation);
        if (operation.Operation == "cleanup")
        {
            string resourceId = await alertClient.DeleteAsync(
                operation,
                scope,
                alertRuleName,
                cancellationToken);
            return ExecutionResult.Applied(operation.Id, resourceId);
        }

        RuleCard card = request.Card!;
        MetricAlertPlan plan = request.MetricPlan!;
        if (approval.ArtifactKind != "card"
            || approval.ArtifactHash != card.ContentHash
            || operation.CardRef != $"{card.Id}:{card.Version}"
            || plan.ContentHash is null
            || !card.EvidenceHashes.Contains(
                plan.ContentHash,
                StringComparer.Ordinal)
            || !card.SignalTypes.Contains(
                plan.MetricName,
                StringComparer.Ordinal)
            || !operation.ExpectedRuleHashes!.Contains(
                plan.ContentHash,
                StringComparer.Ordinal)
            || plan.OperationId != operation.Id
            || plan.ScopeId != operation.ScopeId
            || plan.TargetResourceId != operation.Target.ResourceId
            || plan.AzureResourceId != scope.AzureResourceId
            || plan.AlertRuleName != alertRuleName
            || GetSubscriptionId(plan.AzureResourceId)
                != GetSubscriptionId(
                    scope.AlertResourceGroupId))
        {
            return ExecutionResult.Denied(
                ExecutionStatus.Bound,
                operation.Id,
                "approved card and metric plan are not exact");
        }

        string alertResourceId = await alertClient.UpsertAsync(
            operation,
            scope,
            plan,
            alertRuleName,
            cancellationToken);
        return ExecutionResult.Applied(
            operation.Id,
            alertResourceId);
    }

    private static bool ValidateCoreBinding(
        RuleOperation operation,
        OperationApproval approval,
        ExecutionScope scope,
        DateTimeOffset now)
    {
        if (!scope.Enabled
            || scope.ExpiresAt <= now
            || scope.Id != operation.ScopeId
            || scope.Generation != operation.Generation
            || scope.Target != operation.Target
            || !scope.AllowedOperations.Contains(
                operation.Operation,
                StringComparer.Ordinal)
            || approval.Id != operation.ApprovalRef
            || approval.ScopeId != operation.ScopeId
            || approval.Generation != operation.Generation
            || approval.Operation != operation.Operation
            || approval.OperationHash != operation.ContentHash)
        {
            return false;
        }

        return operation.Operation != "cleanup"
            || approval.ArtifactKind == "rule_operation"
                && approval.ArtifactHash == operation.ContentHash;
    }

    public static string ExpectedAlertRuleName(
        RuleOperation operation)
    {
        string identity = CanonicalJson.Hash(
            $"{operation.Target.ResourceId}|" +
            operation.Target.Incarnation);
        return $"augur-{identity[..32]}";
    }

    private static string GetSubscriptionId(string resourceId)
    {
        string[] segments = resourceId[1..].Split('/');
        return segments.Length > 1 ? segments[1] : string.Empty;
    }
}
