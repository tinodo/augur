using Azure.Core;
using Azure.Storage.Blobs;

namespace Augur.Notifier;

internal static class ManagedIdentityFactory
{
    // The Notifier signs in as its own identity and never as the shared host
    // identity, so the right to send mail and to start flows exists only here.
    public static TokenCredential Create(string? clientId)
    {
        if (string.IsNullOrWhiteSpace(clientId))
        {
            throw new InvalidOperationException(
                "The Notifier identity is not configured.");
        }

        return new global::Azure.Identity.ManagedIdentityCredential(
            global::Azure.Identity.ManagedIdentityId
                .FromUserAssignedClientId(clientId));
    }
}

internal static class BlobClientFactory
{
    public static BlobServiceClient Create(
        string? endpoint,
        TokenCredential credential)
    {
        if (!Uri.TryCreate(endpoint, UriKind.Absolute, out Uri? uri)
            || uri.Scheme != Uri.UriSchemeHttps
            || !string.IsNullOrEmpty(uri.UserInfo)
            || !uri.IsDefaultPort
            || !IsPermittedHost(uri.Host)
            || uri.AbsolutePath != "/"
            || !string.IsNullOrEmpty(uri.Query)
            || !string.IsNullOrEmpty(uri.Fragment))
        {
            throw new InvalidOperationException(
                "A canonical HTTPS Blob service endpoint is required.");
        }

        return new BlobServiceClient(uri, credential);
    }

    private static bool IsPermittedHost(string host)
    {
        return host.EndsWith(
                ".blob.core.windows.net",
                StringComparison.OrdinalIgnoreCase)
            || host.EndsWith(
                ".blob.core.usgovcloudapi.net",
                StringComparison.OrdinalIgnoreCase)
            || host.EndsWith(
                ".blob.core.chinacloudapi.cn",
                StringComparison.OrdinalIgnoreCase);
    }
}
