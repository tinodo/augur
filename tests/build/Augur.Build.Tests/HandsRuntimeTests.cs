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

    [Fact]
    public async Task RulesGroupAndEnrollmentComeFromConfiguration()
    {
        HandsExecutionFixture fixture =
            HandsExecutionFixture.Create();
        string OtherGroup =
            $"/subscriptions/{RuntimeFixtures.SubscriptionId}" +
            "/resourceGroups/rg-other";

        foreach ((string? rules, string? enrolled) in new (string?, string?)[]
        {
            (OtherGroup, null),
            (null, OtherGroup),
            ("", null),
            (null, ""),
        })
        {
            var client = new RecordingMetricAlertClient();
            ExecutionResult result = await BuildService(
                fixture,
                client,
                enabled: true,
                rulesGroup: rules ?? RuntimeFixtures.ResourceGroupId,
                enrolled: enrolled ?? RuntimeFixtures.ResourceGroupId)
                .ExecuteAsync(
                    fixture.Request,
                    CancellationToken.None);

            Assert.Equal(ExecutionStatus.Bound, result.Status);
            Assert.Equal(0, client.Upserts);
        }
    }

    [Fact]
    public async Task EnrollmentMatchesAnyListedGroupIgnoringCase()
    {
        HandsExecutionFixture fixture =
            HandsExecutionFixture.Create();
        var client = new RecordingMetricAlertClient();

        ExecutionResult result = await BuildService(
            fixture,
            client,
            enabled: true,
            enrolled:
                "/subscriptions/22222222" + "-2222-2222-2222-" + "222222222222" +
                "/resourceGroups/rg-elsewhere, " +
                RuntimeFixtures.ResourceGroupId.ToUpperInvariant() + "/")
            .ExecuteAsync(
                fixture.Request,
                CancellationToken.None);

        Assert.Equal(ExecutionStatus.Applied, result.Status);
        Assert.Equal(1, client.Upserts);
    }

    [Theory]
    [InlineData(ProbeResult.Present, ExecutionStatus.Bound)]
    [InlineData(ProbeResult.Forbidden, ExecutionStatus.Unverified)]
    public async Task CleanupNeedsProofThatTheTargetIsGone(
        ProbeResult probe,
        ExecutionStatus expected)
    {
        HandsExecutionFixture fixture =
            HandsExecutionFixture.CreateCleanup();
        var client = new RecordingMetricAlertClient();

        ExecutionResult result = await BuildService(
            fixture,
            client,
            enabled: true,
            probe: probe)
            .ExecuteAsync(
                fixture.Request,
                CancellationToken.None);

        Assert.Equal(expected, result.Status);
        Assert.Equal(0, client.Deletes);
    }

    [Fact]
    public async Task CleanupIsRetriedWhenAbsenceCannotBeRead()
    {
        HandsExecutionFixture fixture =
            HandsExecutionFixture.CreateCleanup();
        var client = new RecordingMetricAlertClient();

        await Assert.ThrowsAsync<TransientExecutionException>(
            () => BuildService(
                fixture,
                client,
                enabled: true,
                probe: ProbeResult.Unknown)
                .ExecuteAsync(
                    fixture.Request,
                    CancellationToken.None));

        Assert.Equal(0, client.Deletes);
    }

    [Fact]
    public async Task ARuleThatAugurDidNotCreateIsNeverTouched()
    {
        foreach (HandsExecutionFixture fixture in new[]
        {
            HandsExecutionFixture.Create(),
            HandsExecutionFixture.CreateCleanup(),
        })
        {
            var client = new RecordingMetricAlertClient
            {
                Failure = new RuleNotOwnedException("foreign"),
            };

            ExecutionResult result = await BuildService(
                fixture,
                client,
                enabled: true)
                .ExecuteAsync(
                    fixture.Request,
                    CancellationToken.None);

            Assert.Equal(ExecutionStatus.Bound, result.Status);
            Assert.Equal(0, client.Upserts);
            Assert.Equal(0, client.Deletes);
        }
    }

    [Fact]
    public void RuleOwnershipNeedsBothMarkers()
    {
        const string Key = "0123456789abcdef0123456789abcdef";
        var owned = new Dictionary<string, string>
        {
            [RuleMarkers.Managed] = "true",
            [RuleMarkers.Target] = Key,
        };

        Assert.True(RuleMarkers.IsOwned(owned, Key));
        Assert.False(RuleMarkers.IsOwned(null, Key));
        Assert.False(RuleMarkers.IsOwned(new Dictionary<string, string>(), Key));
        Assert.False(
            RuleMarkers.IsOwned(
                new Dictionary<string, string>
                {
                    [RuleMarkers.Managed] = "true",
                },
                Key));
        Assert.False(RuleMarkers.IsOwned(owned, new string('f', 32)));
        owned[RuleMarkers.Managed] = "false";
        Assert.False(RuleMarkers.IsOwned(owned, Key));
    }

    [Fact]
    public async Task RunnerRecordsAnAppliedRuleAndTheTargetState()
    {
        string operationId = OperationId("1");
        HandsExecutionFixture fixture =
            HandsExecutionFixture.Create(operationId: operationId);
        var client = new RecordingMetricAlertClient();
        var ledger = new MemoryLedger();

        RunDisposition disposition = await BuildRunner(
            fixture,
            client,
            ledger).RunAsync(
                operationId + "\n",
                CancellationToken.None);

        Assert.Equal(RunDisposition.Recorded, disposition);
        Assert.Equal(1, client.Upserts);
        OutcomeRecord outcome = ledger.Outcomes[operationId];
        Assert.Equal("applied", outcome.Status);
        Assert.Equal("upsert", outcome.Operation);
        TargetState target = Assert.Single(ledger.Targets.Values);
        Assert.Equal("active", target.State);
        Assert.Equal(outcome.TargetKey, target.TargetKey);
        Assert.StartsWith("augur-", target.AlertRuleName);
        Assert.Equal(RuntimeFixtures.ResourceId, target.AzureResourceId);
    }

    [Fact]
    public async Task RunnerMarksARemovedRuleInTheTargetState()
    {
        string operationId = OperationId("2");
        HandsExecutionFixture fixture =
            HandsExecutionFixture.CreateCleanup(operationId);
        var client = new RecordingMetricAlertClient();
        var ledger = new MemoryLedger();

        await BuildRunner(fixture, client, ledger).RunAsync(
            operationId,
            CancellationToken.None);

        Assert.Equal(1, client.Deletes);
        Assert.Equal("removed", Assert.Single(ledger.Targets.Values).State);
        Assert.Equal("cleanup", ledger.Outcomes[operationId].Operation);
    }

    [Fact]
    public async Task RunnerNeverRunsAnOperationTwice()
    {
        string operationId = OperationId("3");
        HandsExecutionFixture fixture =
            HandsExecutionFixture.Create(operationId: operationId);
        var client = new RecordingMetricAlertClient();
        var ledger = new MemoryLedger();
        ApprovedOperationRunner runner =
            BuildRunner(fixture, client, ledger);

        await runner.RunAsync(operationId, CancellationToken.None);
        RunDisposition second = await runner.RunAsync(
            operationId,
            CancellationToken.None);

        Assert.Equal(RunDisposition.AlreadyRecorded, second);
        Assert.Equal(1, client.Upserts);
        Assert.Equal(1, ledger.Claims);
    }

    [Theory]
    [InlineData("")]
    [InlineData("operation-upsert-fixture")]
    [InlineData("../operation-00000000000000000000000000000000")]
    [InlineData("{\"operationId\":\"x\"}")]
    public async Task RunnerOnlyAcceptsAnOperationId(string message)
    {
        var client = new RecordingMetricAlertClient();
        var ledger = new MemoryLedger();

        RunDisposition disposition = await BuildRunner(
            HandsExecutionFixture.Create(),
            client,
            ledger).RunAsync(message, CancellationToken.None);

        Assert.Equal(RunDisposition.Ignored, disposition);
        Assert.Empty(ledger.Outcomes);
        Assert.Equal(0, ledger.Claims);
    }

    [Fact]
    public async Task RunnerRecordsAnAzureRefusalWithoutRetrying()
    {
        string operationId = OperationId("4");
        HandsExecutionFixture fixture =
            HandsExecutionFixture.Create(operationId: operationId);
        var client = new RecordingMetricAlertClient
        {
            Failure = new Azure.RequestFailedException(
                400,
                "The metric is not supported at this window.",
                "BadRequest",
                null),
        };
        var ledger = new MemoryLedger();

        RunDisposition disposition = await BuildRunner(
            fixture,
            client,
            ledger).RunAsync(operationId, CancellationToken.None);

        Assert.Equal(RunDisposition.Recorded, disposition);
        OutcomeRecord outcome = ledger.Outcomes[operationId];
        Assert.Equal("failed", outcome.Status);
        Assert.Equal("azure_400_BadRequest", outcome.Reason);
        Assert.Empty(ledger.Targets);
    }

    [Theory]
    [InlineData(429)]
    [InlineData(503)]
    public async Task RunnerRetriesThrottlingAndServiceFaults(int status)
    {
        string operationId = OperationId("5");
        HandsExecutionFixture fixture =
            HandsExecutionFixture.Create(operationId: operationId);
        var client = new RecordingMetricAlertClient
        {
            Failure = new Azure.RequestFailedException(status, "later"),
        };
        var ledger = new MemoryLedger();

        await Assert.ThrowsAsync<Azure.RequestFailedException>(
            () => BuildRunner(fixture, client, ledger).RunAsync(
                operationId,
                CancellationToken.None));

        Assert.Empty(ledger.Outcomes);
    }

    [Fact]
    public async Task RunnerWaitsWhileAnotherAttemptHoldsTheClaim()
    {
        string operationId = OperationId("6");
        HandsExecutionFixture fixture =
            HandsExecutionFixture.Create(operationId: operationId);
        var client = new RecordingMetricAlertClient();
        var ledger = new MemoryLedger
        {
            NextClaim = ClaimOutcome.InFlight,
        };

        await Assert.ThrowsAsync<TransientExecutionException>(
            () => BuildRunner(fixture, client, ledger).RunAsync(
                operationId,
                CancellationToken.None));

        Assert.Equal(0, client.Upserts);
        Assert.Empty(ledger.Outcomes);
    }

    [Fact]
    public async Task DisabledExecutionLeavesTheOperationPending()
    {
        string operationId = OperationId("7");
        HandsExecutionFixture fixture =
            HandsExecutionFixture.Create(operationId: operationId);
        var client = new RecordingMetricAlertClient();
        var ledger = new MemoryLedger();

        RunDisposition disposition = await BuildRunner(
            fixture,
            client,
            ledger,
            enabled: false).RunAsync(
                operationId,
                CancellationToken.None);

        Assert.Equal(RunDisposition.Ignored, disposition);
        Assert.Empty(ledger.Outcomes);
        Assert.Empty(ledger.Targets);
        Assert.Equal(0, client.Upserts);
    }

    [Fact]
    public async Task RunnerRecordsADeniedOperationWithoutTouchingAzure()
    {
        string operationId = OperationId("8");
        HandsExecutionFixture fixture =
            HandsExecutionFixture.Create(
                approvalOperationHash: new string('0', 64),
                operationId: operationId);
        var client = new RecordingMetricAlertClient();
        var ledger = new MemoryLedger();

        await BuildRunner(fixture, client, ledger).RunAsync(
            operationId,
            CancellationToken.None);

        OutcomeRecord outcome = ledger.Outcomes[operationId];
        Assert.Equal("denied", outcome.Status);
        Assert.DoesNotContain("<", outcome.Reason);
        Assert.Equal(0, client.Upserts);
        Assert.Empty(ledger.Targets);
    }

    private static string OperationId(string seed)
    {
        return "operation-" + seed.PadLeft(32, '0');
    }

    private static HandsOperationService BuildService(
        HandsExecutionFixture fixture,
        RecordingMetricAlertClient client,
        bool enabled,
        ProbeResult probe = ProbeResult.Absent,
        string? rulesGroup = null,
        string? enrolled = null)
    {
        return new HandsOperationService(
            new HandsExecutionParser(),
            new MemoryApprovalStore(fixture.Approval),
            new MemoryHandsScopeStore(fixture.Scope),
            client,
            new StubProbe(probe),
            RuntimeJson.Options(
                new HandsOptions
                {
                    ExecutionEnabled = enabled,
                    RulesResourceGroupId =
                        rulesGroup ?? RuntimeFixtures.ResourceGroupId,
                    EnrolledResourceGroupIds =
                        enrolled ?? RuntimeFixtures.ResourceGroupId,
                }),
            new FixedTimeProvider(
                DateTimeOffset.Parse(
                    "2026-12-18T22:30:00Z")));
    }

    private static ApprovedOperationRunner BuildRunner(
        HandsExecutionFixture fixture,
        RecordingMetricAlertClient client,
        MemoryLedger ledger,
        bool enabled = true)
    {
        return new ApprovedOperationRunner(
            new HandsExecutionParser(),
            BuildService(fixture, client, enabled),
            new MemoryRequestStore(fixture.Request),
            ledger,
            new FixedTimeProvider(
                DateTimeOffset.Parse(
                    "2026-12-18T22:30:00Z")),
            Microsoft.Extensions.Logging.Abstractions
                .NullLogger<ApprovedOperationRunner>.Instance);
    }

    private sealed class StubProbe(ProbeResult result) : IResourceProbe
    {
        public Task<ProbeResult> CheckAsync(
            string azureResourceId,
            CancellationToken cancellationToken)
        {
            return Task.FromResult(result);
        }
    }

    private sealed class MemoryRequestStore(
        ReadOnlyMemory<byte>? value) : IExecutionRequestStore
    {
        public Task<ReadOnlyMemory<byte>?> GetAsync(
            string operationId,
            CancellationToken cancellationToken)
        {
            return Task.FromResult(value);
        }
    }

    private sealed class MemoryLedger : IOutcomeLedger
    {
        public Dictionary<string, OutcomeRecord> Outcomes { get; } = [];

        public Dictionary<string, TargetState> Targets { get; } = [];

        public ClaimOutcome NextClaim { get; set; } = ClaimOutcome.Claimed;

        public int Claims { get; private set; }

        public Task<bool> HasOutcomeAsync(
            string operationId,
            CancellationToken cancellationToken)
        {
            return Task.FromResult(Outcomes.ContainsKey(operationId));
        }

        public Task<ClaimOutcome> TryClaimAsync(
            string operationId,
            DateTimeOffset now,
            TimeSpan lease,
            CancellationToken cancellationToken)
        {
            Claims++;
            return Task.FromResult(NextClaim);
        }

        public Task WriteTargetStateAsync(
            TargetState state,
            CancellationToken cancellationToken)
        {
            Targets[state.TargetKey] = state;
            return Task.CompletedTask;
        }

        public Task WriteOutcomeAsync(
            OutcomeRecord outcome,
            CancellationToken cancellationToken)
        {
            Outcomes[outcome.OperationId] = outcome;
            return Task.CompletedTask;
        }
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

        public Exception? Failure { get; init; }

        public string AlertResourceId { get; private set; } =
            string.Empty;

        public Task<string> UpsertAsync(
            RuleOperation operation,
            ExecutionScope scope,
            MetricAlertPlan plan,
            string alertRuleName,
            CancellationToken cancellationToken)
        {
            if (Failure is not null)
            {
                throw Failure;
            }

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
            if (Failure is not null)
            {
                throw Failure;
            }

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
        string? approvalOperationHash = null,
        string operationId = "operation-upsert-fixture")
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
            ["operationId"] = operationId,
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
            ["id"] = operationId,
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

    public static HandsExecutionFixture CreateCleanup(
        string operationId = "operation-cleanup-fixture")
    {
        var operation = new Dictionary<string, object?>
        {
            ["schemaVersion"] = 1,
            ["kind"] = "rule_operation",
            ["operation"] = "cleanup",
            ["id"] = operationId,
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
