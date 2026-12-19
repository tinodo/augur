using Microsoft.Azure.Functions.Worker;
using Microsoft.Azure.Functions.Worker.Http;
using System.Net;

namespace Augur.ScopeController;

public sealed class ScopeFunction(ScopeRecordService service)
{
    [Function("scope-controller-read")]
    public async Task<HttpResponseData> Run(
        [HttpTrigger(
            AuthorizationLevel.Function,
            "get",
            Route = "scope/{scopeId}")]
        HttpRequestData request,
        string scopeId,
        CancellationToken cancellationToken)
    {
        ScopeLookup lookup = await service.GetCurrentAsync(
            scopeId,
            cancellationToken);
        return lookup.Status switch
        {
            ScopeLookupStatus.Found =>
                await JsonResponse(
                    request,
                    HttpStatusCode.OK,
                    lookup.Record!,
                    cancellationToken),
            ScopeLookupStatus.NotFound =>
                request.CreateResponse(HttpStatusCode.NotFound),
            ScopeLookupStatus.Expired =>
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
