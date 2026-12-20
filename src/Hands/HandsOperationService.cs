using Microsoft.Extensions.Options;

namespace Augur.Hands;

public sealed class HandsOperationService(
    HandsExecutionParser parser,
    IApprovalStore approvalStore,
    IExecutionScopeStore scopeStore,
    IMetricAlertClient alertClient,
    IResourceProbe resourceProbe,
    IOptions<HandsOptions> options,
    TimeProvider timeProvider)
{
    // The console that records an approval and the executor that reads it run
    // on different machines, so a few seconds of clock difference must not
    // turn a valid approval into a permanent refusal.
    public static readonly TimeSpan ClockSkew = TimeSpan.FromMinutes(2);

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
        if (now + ClockSkew < operation.ObservedAt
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
                now + ClockSkew,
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

        if (!PlacementAllowed(scope))
        {
            return ExecutionResult.Denied(
                ExecutionStatus.Bound,
                operation.Id,
                "target or rules group is not enrolled");
        }

        string targetKey = TargetKey(operation);
        string alertRuleName = ExpectedAlertRuleName(operation);
        if (operation.Operation == "cleanup")
        {
            return await CleanupAsync(
                operation,
                scope,
                targetKey,
                alertRuleName,
                cancellationToken);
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

        string alertResourceId;
        try
        {
            alertResourceId = await alertClient.UpsertAsync(
                operation,
                scope,
                plan,
                alertRuleName,
                cancellationToken);
        }
        catch (RuleNotOwnedException)
        {
            return ExecutionResult.Denied(
                ExecutionStatus.Bound,
                operation.Id,
                "a rule with this name exists and is not managed by Augur");
        }

        return ExecutionResult.Applied(
            operation.Id,
            alertResourceId,
            new ExecutionDetails(
                targetKey,
                scope.AzureResourceId,
                alertRuleName,
                plan.ContentHash,
                operation.ProposedCostMicrosUsd ?? 0,
                false));
    }

    private async Task<ExecutionResult> CleanupAsync(
        RuleOperation operation,
        ExecutionScope scope,
        string targetKey,
        string alertRuleName,
        CancellationToken cancellationToken)
    {
        // Deleting a rule needs Azure's own word that the target is gone;
        // an event, a listing or a denied read is not evidence of absence.
        ProbeResult probe = await resourceProbe.CheckAsync(
            scope.AzureResourceId,
            cancellationToken);
        switch (probe)
        {
            case ProbeResult.Present:
                return ExecutionResult.Denied(
                    ExecutionStatus.Bound,
                    operation.Id,
                    "the target still exists");
            case ProbeResult.Forbidden:
                return ExecutionResult.Denied(
                    ExecutionStatus.Unverified,
                    operation.Id,
                    "absence of the target cannot be verified");
            case ProbeResult.Unknown:
                throw new TransientExecutionException(
                    "the state of the target could not be read");
        }

        string resourceId;
        try
        {
            resourceId = await alertClient.DeleteAsync(
                operation,
                scope,
                alertRuleName,
                cancellationToken);
        }
        catch (RuleNotOwnedException)
        {
            return ExecutionResult.Denied(
                ExecutionStatus.Bound,
                operation.Id,
                "the rule is not managed by Augur");
        }

        return ExecutionResult.Applied(
            operation.Id,
            resourceId,
            new ExecutionDetails(
                targetKey,
                scope.AzureResourceId,
                alertRuleName,
                null,
                0,
                true));
    }

    // Execution is limited by the owner's configuration, not only by data in
    // storage: rules go to one resource group and only for targets in the
    // enrolled groups.
    private bool PlacementAllowed(ExecutionScope scope)
    {
        HandsOptions settings = options.Value;
        if (string.IsNullOrWhiteSpace(settings.RulesResourceGroupId)
            || !SameId(
                scope.AlertResourceGroupId,
                settings.RulesResourceGroupId))
        {
            return false;
        }

        string targetGroup = ResourceGroupOf(scope.AzureResourceId);
        return settings.EnrolledGroups().Any(
            enrolled => SameId(enrolled, targetGroup));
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

    public static string TargetKey(RuleOperation operation)
    {
        string identity = CanonicalJson.Hash(
            $"{operation.Target.ResourceId}|" +
            operation.Target.Incarnation);
        return identity[..32];
    }

    public static string ExpectedAlertRuleName(
        RuleOperation operation)
    {
        return $"augur-{TargetKey(operation)}";
    }

    private static bool SameId(string left, string right)
    {
        return string.Equals(
            left.TrimEnd('/'),
            right.TrimEnd('/'),
            StringComparison.OrdinalIgnoreCase);
    }

    private static string ResourceGroupOf(string resourceId)
    {
        string[] segments = resourceId[1..].Split('/');
        return "/" + string.Join('/', segments.Take(4));
    }

    private static string GetSubscriptionId(string resourceId)
    {
        string[] segments = resourceId[1..].Split('/');
        return segments.Length > 1 ? segments[1] : string.Empty;
    }
}
