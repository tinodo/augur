using Microsoft.Azure.Functions.Worker;

namespace Augur.Hands;

public sealed class HandsApprovedOperationFunction(
    ApprovedOperationRunner runner)
{
    [Function("hands-approved-operation")]
    public async Task Run(
        [QueueTrigger(
            "augur-approved-operations",
            Connection = "HandsQueue")]
        string message,
        CancellationToken cancellationToken)
    {
        await runner.RunAsync(message, cancellationToken);
    }
}
