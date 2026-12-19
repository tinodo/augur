using System.Net;
using Microsoft.Azure.Functions.Worker;
using Microsoft.Azure.Functions.Worker.Http;

namespace Augur.Librarian;

public sealed class EvidenceFunction(EvidenceBoundaryService service)
{
    [Function("librarian-evidence-read")]
    public async Task<HttpResponseData> Run(
        [HttpTrigger(
            AuthorizationLevel.Function,
            "get",
            Route = "evidence/{evidenceId}")]
        HttpRequestData request,
        string evidenceId,
        CancellationToken cancellationToken)
    {
        EvidenceLookup lookup = await service.GetCurrentAsync(
            evidenceId,
            cancellationToken);
        return lookup.Status switch
        {
            EvidenceLookupStatus.Found =>
                await JsonResponse(
                    request,
                    HttpStatusCode.OK,
                    lookup.Evidence!,
                    cancellationToken),
            EvidenceLookupStatus.NotFound =>
                request.CreateResponse(HttpStatusCode.NotFound),
            EvidenceLookupStatus.Expired =>
                request.CreateResponse(HttpStatusCode.Gone),
            _ => request.CreateResponse(HttpStatusCode.BadRequest),
        };
    }

    private static async Task<HttpResponseData> JsonResponse<T>(
        HttpRequestData request,
        HttpStatusCode status,
        T value,
        CancellationToken cancellationToken)
    {
        HttpResponseData response = request.CreateResponse(status);
        await response.WriteAsJsonAsync(
            value,
            cancellationToken: cancellationToken);
        return response;
    }
}
