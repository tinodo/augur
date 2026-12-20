using System.Net;
using System.Text.Json;
using Azure;
using Microsoft.Azure.Functions.Worker;
using Microsoft.Azure.Functions.Worker.Http;

namespace Augur.OperatorConsole;

public sealed record DestinationTestEnvelope(
    string Status,
    string Message);

// What the Notifier sent, and a test message for one destination. Both are for
// operators, behind the same guard as the rest of the console.
public sealed class DeliveryApiFunctions(
    DeliveryService deliveries,
    AutopilotService autopilot)
{
    public const string TestConfirmation = "test-destination";

    private const int MaximumBodyBytes = 1024;

    [Function("autopilot-deliveries")]
    public async Task<HttpResponseData> List(
        [HttpTrigger(
            AuthorizationLevel.Anonymous,
            "get",
            Route = "api/deliveries")]
        HttpRequestData request,
        CancellationToken cancellationToken)
    {
        if (!deliveries.Enabled)
        {
            return ConsoleResponses.Status(
                request,
                HttpStatusCode.NotFound);
        }

        if (!autopilot.CanApprove(AutopilotApiFunctions.PrincipalId(request)))
        {
            return ConsoleResponses.Status(
                request,
                HttpStatusCode.Forbidden);
        }

        try
        {
            return await ConsoleResponses.JsonAsync(
                request,
                HttpStatusCode.OK,
                await deliveries.GetAsync(cancellationToken),
                cancellationToken);
        }
        catch (RequestFailedException)
        {
            return await ConsoleResponses.MessageAsync(
                request,
                HttpStatusCode.ServiceUnavailable,
                "The messages could not be read just now.",
                cancellationToken);
        }
    }

    [Function("autopilot-destination-test")]
    public async Task<HttpResponseData> Test(
        [HttpTrigger(
            AuthorizationLevel.Anonymous,
            "post",
            Route = "api/destination-test")]
        HttpRequestData request,
        CancellationToken cancellationToken)
    {
        if (!deliveries.Enabled)
        {
            return ConsoleResponses.Status(
                request,
                HttpStatusCode.NotFound);
        }

        if (!AutopilotApiFunctions.HasConfirmation(
            request,
            TestConfirmation))
        {
            return ConsoleResponses.Status(
                request,
                HttpStatusCode.PreconditionRequired);
        }

        if (!AutopilotApiFunctions.TryApprover(
            request,
            out Approver? by))
        {
            return ConsoleResponses.Status(
                request,
                HttpStatusCode.Forbidden);
        }

        using JsonDocument? body = await AutopilotApiFunctions.ReadBodyAsync(
            request,
            MaximumBodyBytes,
            cancellationToken);
        if (body is null
            || body.RootElement.ValueKind != JsonValueKind.Object
            || Text(body.RootElement, "route") is not { } route
            || Text(body.RootElement, "destination") is not { } destination)
        {
            return await ConsoleResponses.MessageAsync(
                request,
                HttpStatusCode.BadRequest,
                "The request is not valid.",
                cancellationToken);
        }

        try
        {
            DestinationTestResult result = await deliveries.RequestTestAsync(
                route,
                destination,
                by!,
                cancellationToken);
            return await ConsoleResponses.JsonAsync(
                request,
                result.Status switch
                {
                    "requested" => HttpStatusCode.Accepted,
                    "forbidden" => HttpStatusCode.Forbidden,
                    "too_soon" => HttpStatusCode.TooManyRequests,
                    _ => HttpStatusCode.NotFound,
                },
                new DestinationTestEnvelope(result.Status, result.Message),
                cancellationToken);
        }
        catch (Exception exception)
            when (exception is RequestFailedException
                or InvalidOperationException)
        {
            return await ConsoleResponses.MessageAsync(
                request,
                HttpStatusCode.ServiceUnavailable,
                "The test could not be requested just now.",
                cancellationToken);
        }
    }

    private static string? Text(JsonElement root, string name)
    {
        return root.TryGetProperty(name, out JsonElement value)
            && value.ValueKind == JsonValueKind.String
            && value.GetString() is { Length: > 0 and <= 40 } text
                ? text
                : null;
    }
}
