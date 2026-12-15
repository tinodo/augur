using Xunit;

namespace Augur.Build.Tests;

public sealed class WorkerIdentityTests
{
    [Fact]
    public void WorkerIdentitiesAreDistinctAndOwned()
    {
        string[] identities =
        [
            Augur.Brain.WorkerIdentity.Name,
            Augur.Hands.WorkerIdentity.Name,
            Augur.ScopeController.WorkerIdentity.Name,
            Augur.Librarian.WorkerIdentity.Name,
            Augur.Registrar.WorkerIdentity.Name,
        ];

        Assert.Equal(5, identities.Distinct(StringComparer.Ordinal).Count());
        Assert.All(identities, identity => Assert.StartsWith(
            identity[..1].ToUpperInvariant(),
            identity,
            StringComparison.Ordinal));
    }
}
