using System.Text.Json;
using Microsoft.Azure.Functions.Worker;
using Microsoft.Extensions.Logging;

namespace Augur.Brain;

public sealed class BrainFunction(
    HeraldEventParser parser,
    ILogger<BrainFunction> logger)
{
    [Function("brain-herald-v2")]
    [QueueOutput(
        "augur-monitoring-candidates",
        Connection = "AugurStorage")]
    public string? Run(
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
            return null;
        }

        if (result.Candidate is null)
        {
            logger.LogInformation(
                "Accepted Herald v2 control event without a candidate.");
            return null;
        }

        return JsonSerializer.Serialize(
            result.Candidate,
            RuntimeJsonOptions.Web);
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
