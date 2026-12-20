using Azure;
using Azure.Storage.Queues;
using Azure.Storage.Queues.Models;

namespace Augur.OperatorConsole;

public sealed record QueueDepth(
    string Name,
    int ApproximateMessages,
    bool Exists,
    bool Failed = false);

public interface IQueueInspector
{
    Task<IReadOnlyList<QueueDepth>> GetDepthsAsync(
        CancellationToken cancellationToken);
}

public interface ISmokeSender
{
    Task SendAsync(
        string message,
        CancellationToken cancellationToken);
}

public sealed class QueueInspector(QueueServiceClient service)
    : IQueueInspector, ISmokeSender
{
    private static readonly (string Name, bool Failed)[] Queues =
    [
        (ConsoleQueues.HeraldEvents, false),
        (ConsoleQueues.MonitoringCandidates, false),
        (ConsoleQueues.HeraldEventsFailed, true),
        (ConsoleQueues.MonitoringCandidatesFailed, true),
    ];

    public async Task<IReadOnlyList<QueueDepth>> GetDepthsAsync(
        CancellationToken cancellationToken)
    {
        Task<QueueDepth>[] reads = Queues
            .Select(queue => ReadAsync(
                queue.Name,
                queue.Failed,
                cancellationToken))
            .ToArray();
        return await Task.WhenAll(reads);
    }

    public async Task SendAsync(
        string message,
        CancellationToken cancellationToken)
    {
        await service
            .GetQueueClient(ConsoleQueues.HeraldEvents)
            .SendMessageAsync(message, cancellationToken);
    }

    private async Task<QueueDepth> ReadAsync(
        string name,
        bool failed,
        CancellationToken cancellationToken)
    {
        try
        {
            QueueProperties properties = (await service
                .GetQueueClient(name)
                .GetPropertiesAsync(cancellationToken)).Value;
            return new QueueDepth(
                name,
                properties.ApproximateMessagesCount,
                true,
                failed);
        }
        catch (RequestFailedException exception)
            when (exception.Status == 404)
        {
            return new QueueDepth(name, 0, false, failed);
        }
    }
}
