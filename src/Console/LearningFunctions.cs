using System.Net;
using Azure;
using Microsoft.Azure.Functions.Worker;
using Microsoft.Azure.Functions.Worker.Http;
using Microsoft.Extensions.Logging;

namespace Augur.OperatorConsole;

public sealed record LearningEnvelope(
    DateTimeOffset GeneratedAt,
    bool Published,
    LearnedView? Learned);

public sealed record LearningResult(
    string Status,
    LearningEnvelope? Envelope);

// What Augur has learned is for operators, like who is told and who approves.
// Who may see it is decided before anything is read or taken from the copy
// that keeps the page fast, so a warm copy never answers for someone else.
public sealed class LearningService(
    ILearningReader reader,
    AutopilotService autopilot,
    TimeProvider timeProvider,
    ILogger<LearningService> logger)
{
    private static readonly TimeSpan CacheLifetime =
        TimeSpan.FromSeconds(30);

    private readonly SemaphoreSlim gate = new(1, 1);
    private (DateTimeOffset At, LearnedView? View)? cache;

    public async Task<LearningResult> GetAsync(
        string? principalId,
        CancellationToken cancellationToken)
    {
        if (!autopilot.Enabled)
        {
            return new LearningResult("not_found", null);
        }

        if (!autopilot.CanApprove(principalId))
        {
            return new LearningResult("forbidden", null);
        }

        DateTimeOffset now = timeProvider.GetUtcNow();
        if (cache is { } fresh && now - fresh.At < CacheLifetime)
        {
            return Ok(now, fresh.View);
        }

        await gate.WaitAsync(cancellationToken);
        try
        {
            now = timeProvider.GetUtcNow();
            if (cache is { } again && now - again.At < CacheLifetime)
            {
                return Ok(now, again.View);
            }

            LearnedView? view = await reader.ReadAsync(cancellationToken);
            cache = (now, view);
            return Ok(now, view);
        }
        catch (RequestFailedException exception)
        {
            logger.LogWarning(exception, "What Augur learned could not be read.");
            return new LearningResult("unavailable", null);
        }
        finally
        {
            gate.Release();
        }
    }

    private static LearningResult Ok(DateTimeOffset now, LearnedView? view)
    {
        return new LearningResult(
            "ok",
            new LearningEnvelope(now, view is not null, view));
    }
}

public sealed class LearningApiFunctions(LearningService service)
{
    [Function("autopilot-learning")]
    public async Task<HttpResponseData> Learning(
        [HttpTrigger(
            AuthorizationLevel.Anonymous,
            "get",
            Route = "api/learning")]
        HttpRequestData request,
        CancellationToken cancellationToken)
    {
        LearningResult result = await service.GetAsync(
            AutopilotApiFunctions.PrincipalId(request),
            cancellationToken);
        return result.Status switch
        {
            "ok" => await ConsoleResponses.JsonAsync(
                request,
                HttpStatusCode.OK,
                result.Envelope!,
                cancellationToken),
            "forbidden" => ConsoleResponses.Status(
                request,
                HttpStatusCode.Forbidden),
            "unavailable" => await ConsoleResponses.MessageAsync(
                request,
                HttpStatusCode.ServiceUnavailable,
                "What Augur has learned could not be read just now.",
                cancellationToken),
            _ => ConsoleResponses.Status(request, HttpStatusCode.NotFound),
        };
    }
}
