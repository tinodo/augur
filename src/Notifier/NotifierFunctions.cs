using Microsoft.Azure.Functions.Worker;

namespace Augur.Notifier;

public sealed class NotifierFunctions(NotificationService service)
{
    // Every five minutes the Notifier looks at what is waiting and sends what
    // is due. It reserves each message before it sends, so a second run that
    // overlaps the first sends nothing twice.
    [Function("notifier-sweep")]
    public async Task Sweep(
        [TimerTrigger("0 */5 * * * *")] TimerInfo timer,
        CancellationToken cancellationToken)
    {
        await service.SweepAsync(cancellationToken);
    }

    // An operator's test message. The queue carries a route and a destination
    // by name, never an address.
    [Function("notifier-request")]
    public async Task Request(
        [QueueTrigger(
            "augur-notifier-requests",
            Connection = "NotifierQueue")]
        string message,
        CancellationToken cancellationToken)
    {
        await service.HandleRequestAsync(message, cancellationToken);
    }
}
