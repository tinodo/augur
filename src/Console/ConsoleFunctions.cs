using System.Globalization;
using System.Net;
using Microsoft.Azure.Functions.Worker;
using Microsoft.Azure.Functions.Worker.Http;

namespace Augur.OperatorConsole;

public sealed record SnapshotEnvelope(
    DateTimeOffset GeneratedAt,
    string? SignedInAs,
    bool SimulationEnabled,
    QueueSection Queues,
    DraftSection Drafts,
    ConsoleLinks Links);

public sealed class ConsoleStaticFunction
{
    [Function("console-static")]
    public async Task<HttpResponseData> Run(
        [HttpTrigger(
            AuthorizationLevel.Anonymous,
            "get",
            Route = "{*path}")]
        HttpRequestData request,
        string? path,
        CancellationToken cancellationToken)
    {
        if (string.Equals(
            path,
            "favicon.ico",
            StringComparison.Ordinal))
        {
            return ConsoleResponses.Status(
                request,
                HttpStatusCode.NoContent);
        }

        if (!ConsoleAssets.TryGet(
            path,
            out string contentType,
            out byte[] content))
        {
            return ConsoleResponses.Status(
                request,
                HttpStatusCode.NotFound);
        }

        return await ConsoleResponses.BytesAsync(
            request,
            HttpStatusCode.OK,
            contentType,
            content,
            cancellationToken);
    }
}

public sealed class ConsoleApiFunctions(ConsoleService service)
{
    private const string SmokeConfirmation =
        "create-synthetic-draft";

    [Function("console-snapshot")]
    public async Task<HttpResponseData> Snapshot(
        [HttpTrigger(
            AuthorizationLevel.Anonymous,
            "get",
            Route = "api/snapshot")]
        HttpRequestData request,
        CancellationToken cancellationToken)
    {
        ConsoleSnapshot snapshot =
            await service.GetSnapshotAsync(cancellationToken);
        return await ConsoleResponses.JsonAsync(
            request,
            HttpStatusCode.OK,
            new SnapshotEnvelope(
                snapshot.GeneratedAt,
                SignedInName(request),
                snapshot.SimulationEnabled,
                snapshot.Queues,
                snapshot.Drafts,
                snapshot.Links),
            cancellationToken);
    }

    [Function("console-draft")]
    public async Task<HttpResponseData> Draft(
        [HttpTrigger(
            AuthorizationLevel.Anonymous,
            "get",
            Route = "api/draft/{draftId}/{version:int}")]
        HttpRequestData request,
        string draftId,
        int version,
        CancellationToken cancellationToken)
    {
        byte[]? draft = await service.GetDraftAsync(
            draftId,
            version,
            cancellationToken);
        return draft is null
            ? ConsoleResponses.Status(request, HttpStatusCode.NotFound)
            : await ConsoleResponses.BytesAsync(
                request,
                HttpStatusCode.OK,
                "application/json; charset=utf-8",
                draft,
                cancellationToken);
    }

    [Function("console-smoke")]
    public async Task<HttpResponseData> Smoke(
        [HttpTrigger(
            AuthorizationLevel.Anonymous,
            "post",
            Route = "api/smoke")]
        HttpRequestData request,
        CancellationToken cancellationToken)
    {
        if (!service.SimulationEnabled)
        {
            return ConsoleResponses.Status(
                request,
                HttpStatusCode.NotFound);
        }

        request.Headers.TryGetValues(
            "x-ops-confirmation",
            out IEnumerable<string>? confirmation);
        if (!string.Equals(
                confirmation?.SingleOrDefault(),
                SmokeConfirmation,
                StringComparison.Ordinal))
        {
            return ConsoleResponses.Status(
                request,
                HttpStatusCode.PreconditionRequired);
        }

        SmokeOutcome outcome =
            await service.SubmitSmokeAsync(cancellationToken);
        if (outcome.Accepted is null)
        {
            HttpResponseData limited = await ConsoleResponses.MessageAsync(
                request,
                HttpStatusCode.TooManyRequests,
                "A simulated delivery was sent very recently.",
                cancellationToken);
            limited.Headers.Add(
                "Retry-After",
                outcome.RetryAfterSeconds.ToString(
                    CultureInfo.InvariantCulture));
            return limited;
        }

        return await ConsoleResponses.JsonAsync(
            request,
            HttpStatusCode.Accepted,
            outcome.Accepted,
            cancellationToken);
    }

    private static string? SignedInName(HttpRequestData request)
    {
        if (!request.Headers.TryGetValues(
                "x-ms-client-principal-name",
                out IEnumerable<string>? values))
        {
            return null;
        }

        string? name = values.FirstOrDefault();
        return string.IsNullOrWhiteSpace(name)
            ? null
            : name.Length > 200 ? name[..200] : name;
    }
}
