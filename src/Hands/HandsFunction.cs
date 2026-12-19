using System.Net;
using Microsoft.Azure.Functions.Worker;
using Microsoft.Azure.Functions.Worker.Http;

namespace Augur.Hands;

public sealed class HandsFunction(HandsOperationService service)
{
    [Function("hands-approved-operation")]
    public async Task<HttpResponseData> Run(
        [HttpTrigger(
            AuthorizationLevel.Function,
            "post",
            Route = "operations")]
        HttpRequestData request,
        CancellationToken cancellationToken)
    {
        byte[] body = await ReadBoundedAsync(
            request.Body,
            cancellationToken);
        ExecutionResult result = await service.ExecuteAsync(
            body,
            cancellationToken);
        HttpStatusCode status = result.Status switch
        {
            ExecutionStatus.Applied => HttpStatusCode.OK,
            ExecutionStatus.Disabled => HttpStatusCode.Forbidden,
            ExecutionStatus.NotFound => HttpStatusCode.NotFound,
            ExecutionStatus.Bound => HttpStatusCode.Conflict,
            _ => HttpStatusCode.BadRequest,
        };

        HttpResponseData response = request.CreateResponse(status);
        await response.WriteAsJsonAsync(
            result,
            cancellationToken: cancellationToken);
        return response;
    }

    private static async Task<byte[]> ReadBoundedAsync(
        Stream stream,
        CancellationToken cancellationToken)
    {
        using var buffer = new MemoryStream(
            HandsExecutionParser.MaxRequestBytes);
        byte[] chunk = new byte[8_192];
        int total = 0;
        while (true)
        {
            int read = await stream.ReadAsync(
                chunk,
                cancellationToken);
            if (read == 0)
            {
                return buffer.ToArray();
            }

            total += read;
            if (total > HandsExecutionParser.MaxRequestBytes)
            {
                return [];
            }

            await buffer.WriteAsync(
                chunk.AsMemory(0, read),
                cancellationToken);
        }
    }
}
