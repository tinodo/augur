using Microsoft.Azure.Functions.Worker;
using Microsoft.Azure.Functions.Worker.Http;
using Microsoft.Azure.Functions.Worker.Middleware;
using Microsoft.Extensions.Logging;

namespace Augur.OperatorConsole;

// Runs before every HTTP function so a route added later is protected by
// default rather than by remembering to call the guard.
public sealed class ConsoleGuardMiddleware(
    ConsoleGuard guard,
    ILogger<ConsoleGuardMiddleware> logger) : IFunctionsWorkerMiddleware
{
    public async Task Invoke(
        FunctionContext context,
        FunctionExecutionDelegate next)
    {
        HttpRequestData? request =
            await context.GetHttpRequestDataAsync();
        if (request is null)
        {
            await next(context);
            return;
        }

        var headers = new Dictionary<string, string>(
            StringComparer.OrdinalIgnoreCase);
        foreach ((string name, IEnumerable<string> values) in
            request.Headers)
        {
            headers[name] = string.Join(",", values);
        }

        GuardDecision decision = guard.Evaluate(
            new ConsoleRequestInfo(
                request.Method,
                request.Url.Host,
                headers));
        if (decision.IsAllowed)
        {
            await next(context);
            return;
        }

        logger.LogWarning(
            "Console request denied: {Reason}",
            decision.Reason);
        context.GetInvocationResult().Value =
            ConsoleResponses.Status(
                request,
                decision.Outcome == GuardOutcome.NotConfigured
                    ? System.Net.HttpStatusCode.ServiceUnavailable
                    : System.Net.HttpStatusCode.Forbidden);
    }
}
