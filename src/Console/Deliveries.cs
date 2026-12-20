using System.Collections.Concurrent;
using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;
using Azure;
using Azure.Storage.Blobs;
using Azure.Storage.Blobs.Models;
using Azure.Storage.Queues;

namespace Augur.OperatorConsole;

public static class NotificationContainers
{
    public const string Notifications = "augur-notifications";
}

public static class NotificationQueues
{
    public const string Requests = "augur-notifier-requests";
}

// One line of what the Notifier did, as it recorded it. It never holds an
// address: a destination is shown by the name an operator's route gives it.
public sealed record DeliveryItem(
    string Id,
    DateTimeOffset At,
    string Route,
    string RouteName,
    string Destination,
    string Channel,
    string Kind,
    int Count,
    string Status,
    string Detail);

// Who the Notifier is and when it last ran, as it reports itself.
public sealed record NotifierInfo(
    string PrincipalId,
    string ClientId,
    string Name,
    DateTimeOffset WrittenAt,
    DateTimeOffset LastSweepAt);

public sealed record DeliveriesEnvelope(
    IReadOnlyList<DeliveryItem> Deliveries,
    NotifierInfo? Notifier,
    bool Ready);

public sealed record DestinationTestResult(
    string Status,
    string Message);

public interface IDeliveryReader
{
    Task<IReadOnlyList<DeliveryItem>> ListAsync(
        int limit,
        CancellationToken cancellationToken);

    Task<NotifierInfo?> ReadNotifierAsync(
        CancellationToken cancellationToken);
}

public interface INotifierRequests
{
    Task RequestTestAsync(
        string route,
        string destination,
        CancellationToken cancellationToken);
}

public sealed partial class BlobDeliveryReader(BlobContainerClient container)
    : IDeliveryReader
{
    private const int MaximumBytes = 8 * 1024;

    private static readonly JsonSerializerOptions Json =
        new(JsonSerializerDefaults.Web);

    [GeneratedRegex("^[a-z0-9][a-z0-9-]{0,39}$")]
    private static partial Regex Slug();

    public async Task<IReadOnlyList<DeliveryItem>> ListAsync(
        int limit,
        CancellationToken cancellationToken)
    {
        // The names sort newest first, so the first ones listed are the
        // newest and nothing else needs to be opened.
        var names = new List<string>();
        await foreach (BlobItem item in container.GetBlobsAsync(
            BlobTraits.None,
            BlobStates.None,
            "deliveries/",
            cancellationToken))
        {
            if (item.Properties.ContentLength is > 0 and <= MaximumBytes)
            {
                names.Add(item.Name);
            }

            if (names.Count >= limit)
            {
                break;
            }
        }

        var results = new DeliveryItem?[names.Count];
        await Parallel.ForEachAsync(
            Enumerable.Range(0, names.Count),
            new ParallelOptions
            {
                MaxDegreeOfParallelism = 6,
                CancellationToken = cancellationToken,
            },
            async (index, token) =>
            {
                try
                {
                    Response<BlobDownloadResult> download = await container
                        .GetBlobClient(names[index])
                        .DownloadContentAsync(token);
                    results[index] = Clean(
                        JsonSerializer.Deserialize<DeliveryItem>(
                            download.Value.Content.ToMemory().Span,
                            Json));
                }
                catch (Exception exception)
                    when (exception is JsonException
                        or RequestFailedException)
                {
                    results[index] = null;
                }
            });
        return results.OfType<DeliveryItem>().ToArray();
    }

    public async Task<NotifierInfo?> ReadNotifierAsync(
        CancellationToken cancellationToken)
    {
        try
        {
            Response<BlobDownloadResult> download = await container
                .GetBlobClient("identity.json")
                .DownloadContentAsync(cancellationToken);
            NotifierInfo? info = JsonSerializer.Deserialize<NotifierInfo>(
                download.Value.Content.ToMemory().Span,
                Json);
            return info is not null
                && (info.PrincipalId.Length == 0
                    || Guid.TryParse(info.PrincipalId, out _))
                && info.ClientId.Length <= 36
                && info.Name.Length <= 128
                    ? info
                    : null;
        }
        catch (Exception exception)
            when (exception is JsonException or RequestFailedException)
        {
            return null;
        }
    }

    // Only what the Notifier is known to write, kept to a sane size: the
    // page shows these as text, and nothing here is trusted as markup.
    private static DeliveryItem? Clean(DeliveryItem? item)
    {
        return item is not null
            && Slug().IsMatch(item.Route ?? string.Empty)
            && (item.Destination ?? string.Empty).Length is > 0 and <= 40
            && (item.Channel ?? string.Empty).Length <= 16
            && (item.Kind ?? string.Empty).Length is > 0 and <= 16
            && (item.Status ?? string.Empty).Length is > 0 and <= 16
            && (item.RouteName ?? string.Empty).Length <= 80
            && (item.Detail ?? string.Empty).Length <= 400
            && item.Count is >= 0 and <= 10_000
                ? item
                : null;
    }
}

// Asks the Notifier to send a test message. The queue carries the name of a
// route and of one of its destinations and nothing else: the Notifier reads
// the address from the route itself.
public sealed class QueueNotifierRequests(QueueServiceClient service)
    : INotifierRequests
{
    public Task RequestTestAsync(
        string route,
        string destination,
        CancellationToken cancellationToken)
    {
        return service
            .GetQueueClient(NotificationQueues.Requests)
            .SendMessageAsync(
                JsonSerializer.Serialize(
                    new { kind = "test", route, destination }),
                cancellationToken);
    }
}

public sealed class DeliveryService(
    AutopilotOptions options,
    TimeProvider timeProvider,
    IDeliveryReader? reader = null,
    INotifierRequests? requests = null,
    IRouteStore? routes = null)
{
    public const int Limit = 40;

    private static readonly TimeSpan Gap = TimeSpan.FromSeconds(30);

    private readonly ConcurrentDictionary<string, DateTimeOffset> recent =
        new(StringComparer.Ordinal);

    public bool Enabled =>
        options.Configured && reader is not null && requests is not null;

    public async Task<DeliveriesEnvelope> GetAsync(
        CancellationToken cancellationToken)
    {
        if (!Enabled)
        {
            return new DeliveriesEnvelope([], null, false);
        }

        Task<IReadOnlyList<DeliveryItem>> list = reader!.ListAsync(
            Limit,
            cancellationToken);
        Task<NotifierInfo?> info = reader.ReadNotifierAsync(
            cancellationToken);
        await Task.WhenAll(list, info);
        return new DeliveriesEnvelope(list.Result, info.Result, true);
    }

    // An operator asked for a test. The route and the destination must be
    // in the routes as they are now, so the request can never name anything
    // else, and a destination is tested at most once in a short while.
    public async Task<DestinationTestResult> RequestTestAsync(
        string routeKey,
        string destinationId,
        Approver by,
        CancellationToken cancellationToken)
    {
        if (!Enabled || routes is null)
        {
            return new DestinationTestResult(
                "unavailable",
                "Messages are not set up for this Augur.");
        }

        if (!options.IsApprover(by.ObjectId))
        {
            return new DestinationTestResult(
                "forbidden",
                "Only an operator can send a test message.");
        }

        RouteDocument document = await routes.GetFreshAsync(
            cancellationToken);
        RouteRecord? route = document.Routes.FirstOrDefault(
            item => item.Key == routeKey);
        bool known = route is not null
            && route.Destinations
                .Concat(route.BackupDestinations)
                .Any(item => item.Id == destinationId);
        if (!known)
        {
            return new DestinationTestResult(
                "not_found",
                "That destination is not in the routes. Save the team " +
                "first, then test it.");
        }

        DateTimeOffset now = timeProvider.GetUtcNow();
        string key = string.Create(
            CultureInfo.InvariantCulture,
            $"{routeKey}/{destinationId}");
        if (recent.TryGetValue(key, out DateTimeOffset last)
            && now - last < Gap)
        {
            return new DestinationTestResult(
                "too_soon",
                "A test was asked for a moment ago. Wait half a minute.");
        }

        recent[key] = now;
        await requests!.RequestTestAsync(
            routeKey,
            destinationId,
            cancellationToken);
        return new DestinationTestResult(
            "requested",
            "A test message was requested. It shows under Messages sent " +
            "within a minute.");
    }
}
