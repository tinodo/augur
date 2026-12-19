using System.Net;
using Microsoft.Azure.Functions.Worker;
using Microsoft.Azure.Functions.Worker.Http;
using Microsoft.Extensions.Logging;

namespace Augur.Registrar;

public sealed class RegistrarCandidateFunction(
    RegistrarService service,
    ILogger<RegistrarCandidateFunction> logger)
{
    [Function("registrar-monitoring-candidate")]
    public async Task Run(
        [QueueTrigger(
            "augur-monitoring-candidates",
            Connection = "AugurStorage")]
        string message,
        CancellationToken cancellationToken)
    {
        RegistrarResult result = await service.RegisterAsync(
            message,
            cancellationToken);
        if (!result.Accepted)
        {
            logger.LogWarning(
                "Rejected a noncanonical monitoring candidate.");
            return;
        }

        logger.LogInformation(
            "Review draft {DraftId} version {Version} is persisted.",
            result.Draft!.Id,
            result.Draft.Version);
    }
}

public sealed class RegistrarReadFunction(RegistrarService service)
{
    [Function("registrar-draft-read")]
    public async Task<HttpResponseData> Run(
        [HttpTrigger(
            AuthorizationLevel.Function,
            "get",
            Route = "draft/{draftId}/{version:int}")]
        HttpRequestData request,
        string draftId,
        int version,
        CancellationToken cancellationToken)
    {
        ReviewDraft? draft = await service.GetAsync(
            draftId,
            version,
            cancellationToken);
        if (draft is null)
        {
            return request.CreateResponse(HttpStatusCode.NotFound);
        }

        HttpResponseData response =
            request.CreateResponse(HttpStatusCode.OK);
        await response.WriteAsJsonAsync(
            draft,
            cancellationToken: cancellationToken);
        return response;
    }
}
