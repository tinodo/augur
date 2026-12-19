using Azure.Storage.Queues;
using Azure.Storage.Queues.Models;

namespace Augur.Registrar;

public interface IRuntimeQueueService
{
    Task<IReadOnlyList<OperatorQueueStatus>> GetStatusAsync(
        CancellationToken cancellationToken);

    Task SendAsync(
        string queueName,
        string message,
        CancellationToken cancellationToken);
}

public sealed class AzureRuntimeQueueService(
    QueueServiceClient service) : IRuntimeQueueService
{
    public const string HeraldEvents = "herald-events";
    public const string MonitoringCandidates =
        "augur-monitoring-candidates";

    private static readonly string[] QueueNames =
    [
        HeraldEvents,
        MonitoringCandidates,
    ];

    public async Task<IReadOnlyList<OperatorQueueStatus>>
        GetStatusAsync(CancellationToken cancellationToken)
    {
        var snapshots = new List<OperatorQueueStatus>(QueueNames.Length);
        foreach (string queueName in QueueNames)
        {
            QueueProperties properties = (await service
                .GetQueueClient(queueName)
                .GetPropertiesAsync(cancellationToken)).Value;
            snapshots.Add(new OperatorQueueStatus(
                queueName,
                (int)properties.ApproximateMessagesCount));
        }

        return snapshots;
    }

    public async Task SendAsync(
        string queueName,
        string message,
        CancellationToken cancellationToken)
    {
        if (!QueueNames.Contains(queueName, StringComparer.Ordinal))
        {
            throw new ArgumentException(
                "The queue is not admitted.",
                nameof(queueName));
        }

        await service
            .GetQueueClient(queueName)
            .SendMessageAsync(message, cancellationToken);
    }
}
