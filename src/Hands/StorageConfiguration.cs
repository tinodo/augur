using Azure.Core;
using Azure.Storage.Blobs;
using Microsoft.Extensions.Configuration;

namespace Augur.Hands;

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
        IConfiguration configuration,
        TokenCredential credential)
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

public sealed class HandsOptions
{
    public bool ExecutionEnabled { get; init; }
}
