using System.Text.Json;
using Augur.Hands;
using Xunit;

namespace Augur.Build.Tests;

public sealed class HandsRuntimeTests
{
    [Fact]
    public async Task ExecutionIsDeniedByDefault()
    {
        var client = new RecordingMetricAlertClient();
        var service = BuildService(
            HandsExecutionFixture.Create(),
            client,
            enabled: false);

        ExecutionResult result = await service.ExecuteAsync(
            HandsExecutionFixture.Create().Request,
            CancellationToken.None);

        Assert.Equal(ExecutionStatus.Disabled, result.Status);
        Assert.Equal(0, client.Upserts);
        Assert.Equal(0, client.Deletes);
    }

    [Fact]
    public async Task ExactScopeApprovalOperationAndPlanCanCreateAlert()
    {
        HandsExecutionFixture fixture =
            HandsExecutionFixture.Create();
        var client = new RecordingMetricAlertClient();
        var service = BuildService(
            fixture,
            client,
            enabled: true);

        ExecutionResult result = await service.ExecuteAsync(
            fixture.Request,
            CancellationToken.None);

        Assert.Equal(ExecutionStatus.Applied, result.Status);
        Assert.Equal(1, client.Upserts);
        Assert.Equal(0, client.Deletes);
        Assert.StartsWith(
            "/subscriptions/",
            client.AlertResourceId,
            StringComparison.Ordinal);
    }

    [Fact]
    public async Task OperationHashMismatchCannotExecute()
    {
        HandsExecutionFixture fixture =
            HandsExecutionFixture.Create(
                approvalOperationHash: new string('0', 64));
        var client = new RecordingMetricAlertClient();
        var service = BuildService(
            fixture,
            client,
            enabled: true);

        ExecutionResult result = await service.ExecuteAsync(
            fixture.Request,
            CancellationToken.None);

        Assert.Equal(ExecutionStatus.Bound, result.Status);
        Assert.Equal(0, client.Upserts);
        Assert.Equal(0, client.Deletes);
    }

    [Fact]
    public async Task ExactCleanupApprovalCanDeleteOwnedAlert()
    {
        HandsExecutionFixture fixture =
            HandsExecutionFixture.CreateCleanup();
        var client = new RecordingMetricAlertClient();
        var service = BuildService(
            fixture,
            client,
            enabled: true);

        ExecutionResult result = await service.ExecuteAsync(
            fixture.Request,
            CancellationToken.None);

        Assert.Equal(ExecutionStatus.Applied, result.Status);
        Assert.Equal(0, client.Upserts);
        Assert.Equal(1, client.Deletes);
    }

    [Fact]
    public async Task UnapprovedThresholdChangeIsRejectedBeforeAzure()
    {
        HandsExecutionFixture fixture =
            HandsExecutionFixture.Create();
        using JsonDocument document = JsonDocument.Parse(
            fixture.Request);
        Dictionary<string, object?> request =
            JsonSerializer.Deserialize<Dictionary<string, object?>>(
                document.RootElement.GetRawText())!;
        Dictionary<string, object?> plan =
            JsonSerializer.Deserialize<Dictionary<string, object?>>(
                JsonSerializer.Serialize(
                    request["metricAlertPlan"]))!;
        plan["threshold"] = 99;
        request["metricAlertPlan"] = plan;
        var client = new RecordingMetricAlertClient();
        var service = BuildService(
            fixture,
            client,
            enabled: true);

        ExecutionResult result = await service.ExecuteAsync(
            RuntimeJson.Serialize(request),
            CancellationToken.None);

        Assert.Equal(ExecutionStatus.Invalid, result.Status);
        Assert.Equal(0, client.Upserts);
    }

    private static HandsOperationService BuildService(
        HandsExecutionFixture fixture,
        RecordingMetricAlertClient client,
        bool enabled)
    {
        return new HandsOperationService(
            new HandsExecutionParser(),
            new MemoryApprovalStore(fixture.Approval),
            new MemoryHandsScopeStore(fixture.Scope),
            client,
            RuntimeJson.Options(
                new HandsOptions
                {
                    ExecutionEnabled = enabled,
                }),
            new FixedTimeProvider(
                DateTimeOffset.Parse(
                    "2026-12-18T22:30:00Z")));
    }

    private sealed class MemoryApprovalStore(
        ReadOnlyMemory<byte>? value) : IApprovalStore
    {
        public Task<ReadOnlyMemory<byte>?> GetAsync(
            string approvalId,
            CancellationToken cancellationToken)
        {
            return Task.FromResult(value);
        }
    }

    private sealed class MemoryHandsScopeStore(
        ReadOnlyMemory<byte>? value) : IExecutionScopeStore
    {
        public Task<ReadOnlyMemory<byte>?> GetAsync(
            string scopeId,
            CancellationToken cancellationToken)
        {
            return Task.FromResult(value);
        }
    }

    private sealed class RecordingMetricAlertClient
        : IMetricAlertClient
    {
        public int Upserts { get; private set; }

        public int Deletes { get; private set; }

        public string AlertResourceId { get; private set; } =
            string.Empty;

        public Task<string> UpsertAsync(
            RuleOperation operation,
            ExecutionScope scope,
            MetricAlertPlan plan,
            string alertRuleName,
            CancellationToken cancellationToken)
        {
            Upserts++;
            AlertResourceId =
                $"{scope.AlertResourceGroupId}/providers/" +
                $"Microsoft.Insights/metricAlerts/{alertRuleName}";
            return Task.FromResult(AlertResourceId);
        }

        public Task<string> DeleteAsync(
            RuleOperation operation,
            ExecutionScope scope,
            string alertRuleName,
            CancellationToken cancellationToken)
        {
            Deletes++;
            AlertResourceId =
                $"{scope.AlertResourceGroupId}/providers/" +
                $"Microsoft.Insights/metricAlerts/{alertRuleName}";
            return Task.FromResult(AlertResourceId);
        }
    }
}

internal sealed record HandsExecutionFixture(
    byte[] Request,
    byte[] Approval,
    byte[] Scope)
{
    public static HandsExecutionFixture Create(
        string? approvalOperationHash = null)
    {
        string targetId = "resource:fixture";
        string incarnation = "incarnation:fixture";
        string alertName =
            $"augur-{CanonicalJson.Hash(
                $"{targetId}|{incarnation}")[..32]}";
        var plan = new Dictionary<string, object?>
        {
            ["schemaVersion"] = 1,
            ["kind"] = "metric_alert_plan",
            ["id"] = "plan-fixture",
            ["operationId"] = "operation-upsert-fixture",
            ["scopeId"] = "scope-fixture",
            ["targetResourceId"] = targetId,
            ["azureResourceId"] = RuntimeFixtures.ResourceId,
            ["alertRuleName"] = alertName,
            ["metricNamespace"] =
                "Microsoft.Storage.storageAccounts",
            ["metricName"] = "Transactions",
            ["timeAggregation"] = "Total",
            ["operator"] = "GreaterThan",
            ["threshold"] = 80,
            ["evaluationFrequency"] = "PT5M",
            ["windowSize"] = "PT15M",
            ["severity"] = 2,
            ["enabled"] = true,
        };
        string planHash = RuntimeJson.Hash(
            RuntimeJson.Element(plan));
        plan["contentHash"] = planHash;

        var card = new Dictionary<string, object?>
        {
            ["schemaVersion"] = 1,
            ["kind"] = "card",
            ["id"] = "card-availability",
            ["version"] = 2,
            ["purpose"] = "monitoring_review",
            ["scenario"] = "owner_approved_metric",
            ["signalTypes"] = new[] { "Transactions" },
            ["dimensions"] = new[]
            {
                new
                {
                    name = "resource",
                    values = new[] { targetId },
                },
            },
            ["evidenceHashes"] = new[] { planHash },
            ["limitations"] = new[] { "provider_metadata_only" },
            ["epoch"] = "epoch:fixture",
        };
        string cardHash = RuntimeJson.Hash(
            RuntimeJson.Element(card));
        card["contentHash"] = cardHash;

        var operation = new Dictionary<string, object?>
        {
            ["schemaVersion"] = 1,
            ["kind"] = "rule_operation",
            ["operation"] = "upsert",
            ["id"] = "operation-upsert-fixture",
            ["generation"] = 8,
            ["scopeId"] = "scope-fixture",
            ["target"] = new
            {
                resourceId = targetId,
                incarnation,
            },
            ["modelRef"] = "model:owner-approved",
            ["cardRef"] = "card-availability:2",
            ["routeKey"] = "route:owner-review",
            ["expectedRuleHashes"] = new[] { planHash },
            ["proposedCostMicrosUsd"] = 0,
            ["approvalRef"] = "approval-fixture",
            ["observedAt"] = "2026-12-18T22:15:00Z",
            ["expiresAt"] = "2026-12-18T22:45:00Z",
            ["idempotencyKey"] = "idempotency-fixture",
        };
        string operationHash = RuntimeJson.Hash(
            RuntimeJson.Element(operation));
        byte[] request = RuntimeJson.Serialize(
            new
            {
                operation,
                card,
                metricAlertPlan = plan,
            });
        byte[] approval = RuntimeJson.Serialize(
            new
            {
                schemaVersion = 1,
                kind = "approval",
                id = "approval-fixture",
                generation = 8,
                scopeId = "scope-fixture",
                artifactKind = "card",
                artifactHash = cardHash,
                operationHash =
                    approvalOperationHash ?? operationHash,
                operation = "upsert",
                reviewer = "owner",
                approvedAt = "2026-12-18T22:00:00Z",
                expiresAt = "2026-12-18T23:30:00Z",
                revokedAt = (DateTimeOffset?)null,
            });
        return new HandsExecutionFixture(
            request,
            approval,
            RuntimeFixtures.ScopeDocument());
    }

    public static HandsExecutionFixture CreateCleanup()
    {
        var operation = new Dictionary<string, object?>
        {
            ["schemaVersion"] = 1,
            ["kind"] = "rule_operation",
            ["operation"] = "cleanup",
            ["id"] = "operation-cleanup-fixture",
            ["generation"] = 8,
            ["scopeId"] = "scope-fixture",
            ["target"] = new
            {
                resourceId = "resource:fixture",
                incarnation = "incarnation:fixture",
            },
            ["ownershipEvidenceHash"] = new string('a', 64),
            ["absenceEvidenceHash"] = new string('b', 64),
            ["reason"] = "verified_target_absence",
            ["approvalRef"] = "approval-cleanup-fixture",
            ["observedAt"] = "2026-12-18T22:15:00Z",
            ["expiresAt"] = "2026-12-18T22:45:00Z",
            ["idempotencyKey"] =
                "idempotency-cleanup-fixture",
        };
        string operationHash = RuntimeJson.Hash(
            RuntimeJson.Element(operation));
        byte[] request = RuntimeJson.Serialize(
            new
            {
                operation,
            });
        byte[] approval = RuntimeJson.Serialize(
            new
            {
                schemaVersion = 1,
                kind = "approval",
                id = "approval-cleanup-fixture",
                generation = 8,
                scopeId = "scope-fixture",
                artifactKind = "rule_operation",
                artifactHash = operationHash,
                operationHash,
                operation = "cleanup",
                reviewer = "owner",
                approvedAt = "2026-12-18T22:00:00Z",
                expiresAt = "2026-12-18T23:30:00Z",
                revokedAt = (DateTimeOffset?)null,
            });
        return new HandsExecutionFixture(
            request,
            approval,
            RuntimeFixtures.ScopeDocument());
    }
}
