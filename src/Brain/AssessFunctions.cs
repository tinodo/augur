using Microsoft.Azure.Functions.Worker;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace Augur.Brain;

public sealed class BrainAssessFunctions(
    IServiceProvider services,
    BrainOptions options,
    ILogger<BrainAssessFunctions> logger)
{
    public const string AssessmentQueue = "augur-assessments";
    public const string ReconcileQueue = "augur-reconcile";

    // Looks at one resource. A queue retry covers a dependency that is not
    // answering; every other result is final for this message.
    [Function("brain-assess")]
    public async Task Assess(
        [QueueTrigger(AssessmentQueue, Connection = "AugurStorage")]
        string message,
        CancellationToken cancellationToken)
    {
        if (!options.Configured)
        {
            // Retried and, if it stays unconfigured, moved to the failed
            // queue where it stays visible, instead of being lost.
            throw new InvalidOperationException(
                "Monitoring proposals are not configured for this app.");
        }

        AssessmentMessage? parsed = AssessmentMessageParser.Parse(message);
        if (parsed is null)
        {
            logger.LogWarning("Rejected an assessment message.");
            return;
        }

        AssessmentResult result = await services
            .GetRequiredService<AssessmentService>()
            .AssessAsync(parsed, cancellationToken);
        logger.LogInformation(
            "Assessment finished: {Outcome}.",
            result.Outcome);
    }

    // The owner's "check now" button asks for the same pass as the timer,
    // but looks again at resources that were judged recently.
    [Function("brain-reconcile-request")]
    [QueueOutput(AssessmentQueue, Connection = "AugurStorage")]
    public async Task<string[]> ReconcileOnRequest(
        [QueueTrigger(ReconcileQueue, Connection = "AugurStorage")]
        string message,
        CancellationToken cancellationToken)
    {
        return await PlanAsync("owner_requested", true, cancellationToken);
    }

    [Function("brain-reconcile-timer")]
    [QueueOutput(AssessmentQueue, Connection = "AugurStorage")]
    public async Task<string[]> ReconcileOnSchedule(
        [TimerTrigger("0 23 */6 * * *")] TimerInfo timer,
        CancellationToken cancellationToken)
    {
        return await PlanAsync("reconcile", false, cancellationToken);
    }

    private async Task<string[]> PlanAsync(
        string reason,
        bool force,
        CancellationToken cancellationToken)
    {
        if (!options.Configured)
        {
            logger.LogInformation(
                "Monitoring proposals are not enabled; nothing to plan.");
            return [];
        }

        IReadOnlyList<AssessmentMessage> planned = await services
            .GetRequiredService<ReconcileService>()
            .PlanAsync(reason, force, cancellationToken);
        logger.LogInformation(
            "Reconcile planned {Count} assessments.",
            planned.Count);
        ILearningSummaryPublisher? summary =
            services.GetService<ILearningSummaryPublisher>();
        if (summary is not null)
        {
            await summary.RefreshAsync(cancellationToken);
        }

        return planned.Select(item => item.ToJson()).ToArray();
    }
}
