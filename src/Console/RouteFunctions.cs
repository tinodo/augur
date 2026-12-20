using System.Globalization;
using System.Net;
using System.Text.Json;
using System.Web;
using Azure;
using Microsoft.Azure.Functions.Worker;
using Microsoft.Azure.Functions.Worker.Http;

namespace Augur.OperatorConsole;

public sealed record RoutesEnvelope(
    RouteDocument Routes,
    DestinationRules Rules,
    string? NotifierPrincipalId,
    bool SignInReady);

public sealed record RouteSaveEnvelope(
    string Status,
    string Message,
    RouteDocument? Routes);

public sealed record ResultEnvelope(
    IReadOnlyList<DecisionResult> Results);

// The return half of approving, who is told, and what became of the
// messages. Every route here sits behind the same guard as the rest of the
// console.
public sealed class RouteApiFunctions(
    AutopilotService service,
    AutopilotOptions options)
{
    public const string SaveConfirmation = "save-routes";

    private const int MaximumBodyBytes = RouteValidator.MaximumBytes;
    private const int MaximumCodeLength = 4_096;
    private const int MaximumStateLength = 128;

    [Function("autopilot-return")]
    public async Task<HttpResponseData> Return(
        [HttpTrigger(
            AuthorizationLevel.Anonymous,
            "get",
            Route = "arm/return")]
        HttpRequestData request,
        CancellationToken cancellationToken)
    {
        if (!service.Enabled
            || !string.Equals(
                request.Method,
                "GET",
                StringComparison.OrdinalIgnoreCase))
        {
            return ConsoleResponses.Status(
                request,
                HttpStatusCode.NotFound);
        }

        if (!AutopilotApiFunctions.TryApprover(
            request,
            out Approver? approver))
        {
            return ConsoleResponses.Status(
                request,
                HttpStatusCode.Forbidden);
        }

        var query = HttpUtility.ParseQueryString(request.Url.Query);
        string? state = Bounded(query["state"], MaximumStateLength);
        string? code = Bounded(query["code"], MaximumCodeLength);
        string? error = Bounded(query["error"], 64);
        string? cookieName = SignInCookie.Name(state);
        string resultId = await service.CompleteApprovalAsync(
            new ReturnRequest(
                state,
                code,
                error,
                approver!.ObjectId,
                approver.Name,
                cookieName is null ? null : Cookie(request, cookieName)),
            cancellationToken);
        HttpResponseData redirect = ConsoleResponses.Status(
            request,
            HttpStatusCode.Redirect);
        redirect.Headers.Add("Location", "/?decision=" + resultId);
        if (cookieName is not null)
        {
            redirect.Headers.Add("Set-Cookie", SignInCookie.Clear(cookieName));
        }

        return redirect;
    }

    [Function("autopilot-decision")]
    public async Task<HttpResponseData> Decision(
        [HttpTrigger(
            AuthorizationLevel.Anonymous,
            "get",
            Route = "api/decision/{resultId}")]
        HttpRequestData request,
        string resultId,
        CancellationToken cancellationToken)
    {
        if (!AutopilotApiFunctions.TryApprover(
            request,
            out Approver? approver))
        {
            return ConsoleResponses.Status(
                request,
                HttpStatusCode.Forbidden);
        }

        SignInResult? result;
        try
        {
            result = await service.TakeResultAsync(
                resultId,
                approver!.ObjectId,
                cancellationToken);
        }
        catch (RequestFailedException)
        {
            result = null;
        }

        return result is null
            ? ConsoleResponses.Status(request, HttpStatusCode.NotFound)
            : await ConsoleResponses.JsonAsync(
                request,
                HttpStatusCode.OK,
                new ResultEnvelope(result.Results),
                cancellationToken);
    }

    [Function("autopilot-routes")]
    public async Task<HttpResponseData> Routes(
        [HttpTrigger(
            AuthorizationLevel.Anonymous,
            "get",
            Route = "api/routes")]
        HttpRequestData request,
        CancellationToken cancellationToken)
    {
        if (!service.Enabled)
        {
            return ConsoleResponses.Status(
                request,
                HttpStatusCode.NotFound);
        }

        if (!service.CanApprove(AutopilotApiFunctions.PrincipalId(request)))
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
                new RoutesEnvelope(
                    await service.GetRoutesAsync(cancellationToken),
                    options.Destinations ?? new DestinationRules([], []),
                    options.NotifierPrincipalId,
                    service.SignInReady),
                cancellationToken);
        }
        catch (Exception exception)
            when (exception is RequestFailedException
                or InvalidOperationException)
        {
            return await ConsoleResponses.MessageAsync(
                request,
                HttpStatusCode.ServiceUnavailable,
                "The routes could not be read.",
                cancellationToken);
        }
    }

    [Function("autopilot-routes-save")]
    public async Task<HttpResponseData> Save(
        [HttpTrigger(
            AuthorizationLevel.Anonymous,
            "put",
            Route = "api/routes")]
        HttpRequestData request,
        CancellationToken cancellationToken)
    {
        if (!service.Enabled)
        {
            return ConsoleResponses.Status(
                request,
                HttpStatusCode.NotFound);
        }

        if (!AutopilotApiFunctions.HasConfirmation(
            request,
            SaveConfirmation))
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
            || !TryRoutes(
                body.RootElement,
                out RouteDocument? candidate,
                out int expectedVersion))
        {
            return await ConsoleResponses.MessageAsync(
                request,
                HttpStatusCode.BadRequest,
                "The routes are not in the shape Augur expects.",
                cancellationToken);
        }

        try
        {
            RouteSaveResult result = await service.SaveRoutesAsync(
                candidate,
                expectedVersion,
                by!,
                cancellationToken);
            return await ConsoleResponses.JsonAsync(
                request,
                result.Status switch
                {
                    "saved" => HttpStatusCode.OK,
                    "forbidden" => HttpStatusCode.Forbidden,
                    "conflict" => HttpStatusCode.Conflict,
                    "unavailable" => HttpStatusCode.NotFound,
                    _ => HttpStatusCode.UnprocessableEntity,
                },
                new RouteSaveEnvelope(
                    result.Status,
                    result.Message,
                    result.Document),
                cancellationToken);
        }
        catch (Exception exception)
            when (exception is RequestFailedException
                or InvalidOperationException)
        {
            return await ConsoleResponses.MessageAsync(
                request,
                HttpStatusCode.ServiceUnavailable,
                "The routes could not be saved.",
                cancellationToken);
        }
    }

    private static bool TryRoutes(
        JsonElement root,
        out RouteDocument? document,
        out int expectedVersion)
    {
        document = null;
        expectedVersion = 0;
        if (root.ValueKind != JsonValueKind.Object
            || !root.TryGetProperty(
                "expectedVersion",
                out JsonElement version)
            || !version.TryGetInt32(out expectedVersion))
        {
            return false;
        }

        try
        {
            document = new RouteDocument(
                0,
                DateTimeOffset.UnixEpoch,
                string.Empty,
                root.TryGetProperty("routes", out JsonElement routes)
                    ? routes.Deserialize<List<RouteRecord>>(
                        RouteJson.Options) ?? []
                    : [],
                root.TryGetProperty(
                    "declarations",
                    out JsonElement declarations)
                    ? declarations.Deserialize<List<Declaration>>(
                        RouteJson.Options) ?? []
                    : []);
            return true;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    private static string? Bounded(string? value, int length)
    {
        return string.IsNullOrEmpty(value) || value.Length > length
            ? null
            : value;
    }

    private static string? Cookie(HttpRequestData request, string name)
    {
        if (!request.Headers.TryGetValues(
            "Cookie",
            out IEnumerable<string>? values))
        {
            return null;
        }

        foreach (string header in values)
        {
            foreach (string part in header.Split(';'))
            {
                string[] pair = part.Trim().Split('=', 2);
                if (pair.Length == 2
                    && string.Equals(
                        pair[0],
                        name,
                        StringComparison.Ordinal))
                {
                    return pair[1].Length <= 128 ? pair[1] : null;
                }
            }
        }

        return null;
    }
}

public static class RouteJson
{
    public static JsonSerializerOptions Options { get; } =
        new(JsonSerializerDefaults.Web);
}
