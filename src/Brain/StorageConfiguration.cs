using Azure.Core;
using Azure.Storage.Blobs;

namespace Augur.Brain;

internal static class ManagedIdentityFactory
{
    public static TokenCredential Create(string? clientId)
    {
        global::Azure.Identity.ManagedIdentityId identity =
            string.IsNullOrWhiteSpace(clientId)
                ? global::Azure.Identity.ManagedIdentityId.SystemAssigned
                : global::Azure.Identity.ManagedIdentityId
                    .FromUserAssignedClientId(clientId);
        return new global::Azure.Identity.ManagedIdentityCredential(
            identity);
    }
}

internal static class BlobClientFactory
{
    public static BlobServiceClient Create(
        string? endpoint,
        TokenCredential credential)
    {
        string canonical = BrainOptions.BlobEndpoint(endpoint);
        if (canonical.Length == 0)
        {
            throw new InvalidOperationException(
                "A canonical HTTPS Blob service endpoint is required.");
        }

        return new BlobServiceClient(new Uri(canonical), credential);
    }
}
