using Azure;
using Azure.Core;
using Azure.ResourceManager;

namespace Augur.Hands;

public enum ProbeResult
{
    Present,
    Absent,
    Forbidden,
    Unknown,
}

// Cleanup is only ever allowed after Azure itself says the target is gone.
// Anything short of a definite "not found" (a denied read, a throttled or
// failed call) means absence is not proven.
public interface IResourceProbe
{
    Task<ProbeResult> CheckAsync(
        string azureResourceId,
        CancellationToken cancellationToken);
}

public sealed class AzureResourceProbe(
    TokenCredential credential) : IResourceProbe
{
    public async Task<ProbeResult> CheckAsync(
        string azureResourceId,
        CancellationToken cancellationToken)
    {
        var identifier = new ResourceIdentifier(azureResourceId);
        var client = new ArmClient(
            credential,
            identifier.SubscriptionId,
            new ArmClientOptions());
        try
        {
            await client
                .GetGenericResource(identifier)
                .GetAsync(cancellationToken);
            return ProbeResult.Present;
        }
        catch (RequestFailedException exception)
            when (exception.Status == 404)
        {
            return ProbeResult.Absent;
        }
        catch (RequestFailedException exception)
            when (exception.Status is 401 or 403)
        {
            return ProbeResult.Forbidden;
        }
        catch (RequestFailedException)
        {
            return ProbeResult.Unknown;
        }
    }
}

// Thrown when a rule with the expected name exists but Augur did not create
// it, so it is never overwritten or deleted.
public sealed class RuleNotOwnedException(string message)
    : Exception(message);

// A failure worth retrying later (throttling, a service fault, an unproven
// state), as opposed to a request Azure has refused.
public sealed class TransientExecutionException(string message)
    : Exception(message);

public static class RuleMarkers
{
    public const string Managed = "augur-managed";
    public const string Target = "augur-target";
    public const string Operation = "augur-operation";
    public const string Plan = "augur-plan";

    public static bool IsOwned(
        IDictionary<string, string>? tags,
        string targetKey)
    {
        return tags is not null
            && tags.TryGetValue(Managed, out string? managed)
            && string.Equals(managed, "true", StringComparison.Ordinal)
            && tags.TryGetValue(Target, out string? target)
            && string.Equals(target, targetKey, StringComparison.Ordinal);
    }
}
