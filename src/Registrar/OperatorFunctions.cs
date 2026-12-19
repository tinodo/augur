using System.Net;
using Microsoft.Azure.Functions.Worker;
using Microsoft.Azure.Functions.Worker.Http;

namespace Augur.Registrar;

public sealed class OperatorFunctions(OperatorService service)
{
    private const string SmokeConfirmation =
        "create-synthetic-draft";

    [Function("registrar-operator-snapshot")]
    public async Task<HttpResponseData> Snapshot(
        [HttpTrigger(
            AuthorizationLevel.Function,
            "get",
            Route = "operator/snapshot")]
        HttpRequestData request,
        CancellationToken cancellationToken)
    {
        OperatorSnapshot snapshot =
            await service.GetSnapshotAsync(cancellationToken);
        HttpResponseData response = request.CreateResponse(
            HttpStatusCode.OK);
        response.Headers.Add("Cache-Control", "no-store");
        await response.WriteAsJsonAsync(
            snapshot,
            cancellationToken: cancellationToken);
        return response;
    }

    [Function("registrar-operator-smoke")]
    public async Task<HttpResponseData> Smoke(
        [HttpTrigger(
            AuthorizationLevel.Function,
            "post",
            Route = "operator/smoke")]
        HttpRequestData request,
        CancellationToken cancellationToken)
    {
        request.Headers.TryGetValues(
            "x-ops-confirmation",
            out IEnumerable<string>? confirmation);
        if (!string.Equals(
                confirmation?.SingleOrDefault(),
                SmokeConfirmation,
                StringComparison.Ordinal))
        {
            return request.CreateResponse(
                HttpStatusCode.PreconditionRequired);
        }

        OperatorSmokeResult result =
            await service.SubmitSmokeEventAsync(cancellationToken);
        HttpResponseData response = request.CreateResponse(
            HttpStatusCode.Accepted);
        response.Headers.Add("Cache-Control", "no-store");
        await response.WriteAsJsonAsync(
            result,
            cancellationToken: cancellationToken);
        return response;
    }
}
