using Azure.Core;
using Azure.Storage.Blobs;
using Azure.Storage.Queues;

namespace Augur.OperatorConsole;

public static class ConsoleContainers
{
    public const string Drafts = "augur-drafts";
    public const string State = "console-state";
}

// The inbound queue is named by the feed contract but lives in Augur's own
// storage; the console reads nothing that belongs to the feed's producer.
public static class ConsoleQueues
{
    public const string Inbound = "herald-events";
    public const string MonitoringCandidates =
        "augur-monitoring-candidates";
    public const string InboundFailed = "herald-events-poison";
    public const string MonitoringCandidatesFailed =
        "augur-monitoring-candidates-poison";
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

public static class StorageClients
{
    public static BlobContainerClient Container(
        string? endpoint,
        TokenCredential credential,
        string containerName)
    {
        return BlobService(endpoint, credential)
            .GetBlobContainerClient(containerName);
    }

    public static BlobServiceClient BlobService(
        string? endpoint,
        TokenCredential credential)
    {
        return new BlobServiceClient(
            Parse(endpoint, "blob"),
            credential);
    }

    // The Functions queue binding writes and reads Base64 by default, so a
    // plain-text message is moved to the poison queue by the Brain trigger
    // before the function ever runs.
    public static QueueClientOptions QueueOptions()
    {
        return new QueueClientOptions
        {
            MessageEncoding = QueueMessageEncoding.Base64,
        };
    }

    public static QueueServiceClient QueueService(
        string? endpoint,
        TokenCredential credential)
    {
        return new QueueServiceClient(
            Parse(endpoint, "queue"),
            credential,
            QueueOptions());
    }

    private static Uri Parse(string? value, string service)
    {
        if (!Uri.TryCreate(value, UriKind.Absolute, out Uri? uri)
            || uri.Scheme != Uri.UriSchemeHttps
            || !string.IsNullOrEmpty(uri.UserInfo)
            || !uri.IsDefaultPort
            || !IsPermittedHost(uri.Host, service)
            || uri.AbsolutePath != "/"
            || !string.IsNullOrEmpty(uri.Query)
            || !string.IsNullOrEmpty(uri.Fragment))
        {
            throw new InvalidOperationException(
                $"A canonical HTTPS {service} service endpoint is required.");
        }

        return uri;
    }

    private static bool IsPermittedHost(string host, string service)
    {
        return host.EndsWith(
                $".{service}.core.windows.net",
                StringComparison.OrdinalIgnoreCase)
            || host.EndsWith(
                $".{service}.core.usgovcloudapi.net",
                StringComparison.OrdinalIgnoreCase)
            || host.EndsWith(
                $".{service}.core.chinacloudapi.cn",
                StringComparison.OrdinalIgnoreCase);
    }
}
