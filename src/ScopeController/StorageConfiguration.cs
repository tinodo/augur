using Azure.Core;
using Azure.Storage.Blobs;
using Microsoft.Extensions.Configuration;

namespace Augur.ScopeController;

public static class BlobContainers
{
    public const string Scopes = "augur-scopes";
}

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
    public static BlobContainerClient Create(
        IConfiguration configuration,
        TokenCredential credential,
        string containerName)
    {
        string endpoint =
            configuration["AugurState:BlobServiceUri"] ?? string.Empty;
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

        return new BlobServiceClient(uri, credential)
            .GetBlobContainerClient(containerName);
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
