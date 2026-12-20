using System.Text.Json;
using Microsoft.Azure.Functions.Worker;
using Microsoft.Extensions.Logging;

namespace Augur.Brain;

public sealed record BrainOutputs
{
    [QueueOutput(
        "augur-monitoring-candidates",
        Connection = "AugurStorage")]
    public string? Candidate { get; init; }

    [QueueOutput(
        "augur-assessments",
        Connection = "AugurStorage")]
    public string? Assessment { get; init; }
}

public sealed class BrainFunction(
    HeraldEventParser parser,
    BrainOptions options,
    ILogger<BrainFunction> logger)
{
    [Function("brain-herald-v2")]
    public BrainOutputs Run(
        [QueueTrigger(
            "herald-events",
            Connection = "HeraldQueue")]
        string message)
    {
        HeraldParseResult result = parser.Parse(message);
        if (!result.IsValid)
        {
            logger.LogWarning(
                "Rejected Herald v2 event: {Reason}",
                result.RejectionReason);
            return new BrainOutputs();
        }

        if (result.Candidate is null)
        {
            logger.LogInformation(
                "Accepted Herald v2 control event without a candidate.");
            return new BrainOutputs();
        }

        // The candidate goes on to a review draft as before. The same event
        // also asks for an assessment, which may become a proposal.
        return new BrainOutputs
        {
            Candidate = JsonSerializer.Serialize(
                result.Candidate,
                RuntimeJsonOptions.Web),
            Assessment = options.Configured
                ? AssessmentMessage.For(
                        result.Candidate.ProposedOperation,
                        result.Candidate.AzureResourceId,
                        "event",
                        result.Candidate.SourceEventId)
                    .ToJson()
                : null,
        };
    }
}

public static class RuntimeJsonOptions
{
    public static JsonSerializerOptions Web { get; } = new(
        JsonSerializerDefaults.Web)
    {
        WriteIndented = false,
    };
}
