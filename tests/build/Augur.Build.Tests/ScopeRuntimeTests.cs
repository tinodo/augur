using Augur.ScopeController;
using Xunit;

namespace Augur.Build.Tests;

public sealed class ScopeRuntimeTests
{
    [Fact]
    public async Task CurrentExactScopeIsReturned()
    {
        var service = new ScopeRecordService(
            new MemoryScopeStore(
                RuntimeFixtures.ScopeDocument("scope-fixture")),
            new ScopeRecordParser(),
            new FixedTimeProvider(
                DateTimeOffset.Parse(
                    "2026-12-18T22:00:00Z")));

        ScopeLookup lookup = await service.GetCurrentAsync(
            "scope-fixture",
            CancellationToken.None);

        Assert.Equal(ScopeLookupStatus.Found, lookup.Status);
        Assert.Equal(
            RuntimeFixtures.ResourceId,
            lookup.Record!.Target.AzureResourceId);
    }

    [Fact]
    public async Task ExpiredScopeFailsClosed()
    {
        var service = new ScopeRecordService(
            new MemoryScopeStore(
                RuntimeFixtures.ScopeDocument()),
            new ScopeRecordParser(),
            new FixedTimeProvider(
                DateTimeOffset.Parse(
                    "2026-12-18T23:00:00Z")));

        ScopeLookup lookup = await service.GetCurrentAsync(
            "scope-fixture",
            CancellationToken.None);

        Assert.Equal(ScopeLookupStatus.Expired, lookup.Status);
        Assert.Null(lookup.Record);
    }

    [Fact]
    public async Task UnboundedOrMismatchedScopeIsRejected()
    {
        byte[] broad = RuntimeJson.Serialize(
            new
            {
                schemaVersion = 1,
                kind = "scope",
                id = "scope-fixture",
                generation = 8,
                scopeClass = "subscription_read_only",
                enabled = true,
                target = new
                {
                    resourceId = "resource:fixture",
                    incarnation = "incarnation:fixture",
                    azureResourceId = RuntimeFixtures.ResourceId,
                },
                alertResourceGroupId =
                    RuntimeFixtures.ResourceGroupId,
                alertLocation = "global",
                allowedOperations = new[] { "upsert" },
                expiresAt = "2026-12-18T23:00:00Z",
            });
        var service = new ScopeRecordService(
            new MemoryScopeStore(broad),
            new ScopeRecordParser(),
            new FixedTimeProvider(
                DateTimeOffset.Parse(
                    "2026-12-18T22:00:00Z")));

        ScopeLookup lookup = await service.GetCurrentAsync(
            "scope-fixture",
            CancellationToken.None);

        Assert.Equal(ScopeLookupStatus.Invalid, lookup.Status);
    }
}
