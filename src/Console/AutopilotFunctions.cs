using System.Globalization;
using System.Net;
using System.Text.Json;
using Azure;
using Microsoft.Azure.Functions.Worker;
using Microsoft.Azure.Functions.Worker.Http;

namespace Augur.OperatorConsole;

public sealed record AutopilotEnvelope(
    DateTimeOffset GeneratedAt,
    string? SignedInAs,
    bool Enabled,
    bool CanApprove,
    bool Operator,
    bool SignInReady,
    bool Ok,
    AutopilotBudget Budget,
    IReadOnlyList<ProposalItem> Proposals,
    IReadOnlyList<ProposalRouting> Routing,
    IReadOnlyList<RuleItem> Rules,
    IReadOnlyList<DecisionItem> Decisions,
    int Expired,
    int Unreadable,
    AutopilotLinks Links);

public sealed record DecisionEnvelope(
    IReadOnlyList<DecisionResult> Results);

public sealed record SignInEnvelope(
    string SignIn,
    IReadOnlyList<DecisionResult> Results);

public sealed class AutopilotApiFunctions(AutopilotService service)
{
    public const string ApproveConfirmation = "approve-monitoring";
    public const string RetryConfirmation = "retry-monitoring";
    public const string AssessConfirmation = "assess-now";

    private const int MaximumBodyBytes = 8 * 1024;

    [Function("autopilot-snapshot")]
    public async Task<HttpResponseData> Snapshot(
        [HttpTrigger(
            AuthorizationLevel.Anonymous,
            "get",
            Route = "api/autopilot")]
        HttpRequestData request,
        CancellationToken cancellationToken)
    {
        string? principal = PrincipalId(request);
        bool isOperator = service.CanApprove(principal);
        ApproverIdentity? who = TryIdentity(
            request,
            out ApproverIdentity? identity)
            ? identity
            : null;
        AutopilotSnapshot snapshot = await service.VisibleAsync(
            await service.GetSnapshotAsync(cancellationToken),
            who,
            cancellationToken);
        IReadOnlyList<ProposalRouting> routing = [];
        if (snapshot.Enabled && who is not null)
        {
            try
            {
                routing = await service.RoutingAsync(
                    snapshot.Proposals,
                    who,
                    cancellationToken);
            }
            catch (Exception exception)
                when (exception is RequestFailedException
                    or InvalidOperationException)
            {
                routing = [];
            }
        }

        return await ConsoleResponses.JsonAsync(
            request,
            HttpStatusCode.OK,
            new AutopilotEnvelope(
                snapshot.GeneratedAt,
                SignedInName(request),
                snapshot.Enabled,
                isOperator || routing.Any(item => item.MayApprove),
                isOperator,
                service.SignInReady,
                snapshot.Ok,
                snapshot.Budget,
                snapshot.Proposals,
                routing,
                snapshot.Rules,
                snapshot.Decisions,
                snapshot.Expired,
                snapshot.Unreadable,
                snapshot.Links),
            cancellationToken);
    }

    [Function("autopilot-proposal")]
    public async Task<HttpResponseData> Proposal(
        [HttpTrigger(
            AuthorizationLevel.Anonymous,
            "get",
            Route = "api/proposal/{proposalId}")]
        HttpRequestData request,
        string proposalId,
        CancellationToken cancellationToken)
    {
        TryIdentity(request, out ApproverIdentity? who);
        ProposalDetail? detail = await ReadAsync(
            () => service.GetProposalAsync(
                proposalId,
                who,
                cancellationToken));
        return detail is null
            ? ConsoleResponses.Status(request, HttpStatusCode.NotFound)
            : await ConsoleResponses.JsonAsync(
                request,
                HttpStatusCode.OK,
                detail,
                cancellationToken);
    }

    [Function("autopilot-approve")]
    public async Task<HttpResponseData> Approve(
        [HttpTrigger(
            AuthorizationLevel.Anonymous,
            "post",
            Route = "api/approve")]
        HttpRequestData request,
        CancellationToken cancellationToken)
    {
        if (!service.Enabled)
        {
            return ConsoleResponses.Status(
                request,
                HttpStatusCode.NotFound);
        }

        if (!HasConfirmation(request, ApproveConfirmation))
        {
            return ConsoleResponses.Status(
                request,
                HttpStatusCode.PreconditionRequired);
        }

        if (!TryIdentity(request, out ApproverIdentity? approver))
        {
            return ConsoleResponses.Status(
                request,
                HttpStatusCode.Forbidden);
        }

        using JsonDocument? body = await ReadBodyAsync(
            request,
            MaximumBodyBytes,
            cancellationToken);
        if (body is null
            || !TryItems(body.RootElement, out ApprovalItem[] items))
        {
            return await ConsoleResponses.MessageAsync(
                request,
                HttpStatusCode.BadRequest,
                "The request is not valid.",
                cancellationToken);
        }

        try
        {
            ApprovalStart start = await service.StartApprovalAsync(
                items,
                approver!,
                cancellationToken);
            if (start.SignInUrl is null)
            {
                return await ConsoleResponses.JsonAsync(
                    request,
                    StatusOf(start.Results[0]),
                    new DecisionEnvelope(start.Results),
                    cancellationToken);
            }

            HttpResponseData response = await ConsoleResponses.JsonAsync(
                request,
                HttpStatusCode.Accepted,
                new SignInEnvelope(start.SignInUrl, start.Results),
                cancellationToken);
            response.Headers.Add(
                "Set-Cookie",
                SignInCookie.Set(start.State!, start.Binding!));
            return response;
        }
        catch (RequestFailedException)
        {
            return await ConsoleResponses.MessageAsync(
                request,
                HttpStatusCode.ServiceUnavailable,
                "The decision store could not be reached. Nothing " +
                "was approved.",
                cancellationToken);
        }
        catch (SignInException exception)
        {
            return await ConsoleResponses.MessageAsync(
                request,
                HttpStatusCode.ServiceUnavailable,
                exception.Message + " Nothing was approved.",
                cancellationToken);
        }
    }

    [Function("autopilot-retry")]
    public async Task<HttpResponseData> Retry(
        [HttpTrigger(
            AuthorizationLevel.Anonymous,
            "post",
            Route = "api/retry")]
        HttpRequestData request,
        CancellationToken cancellationToken)
    {
        if (!service.Enabled)
        {
            return ConsoleResponses.Status(
                request,
                HttpStatusCode.NotFound);
        }

        if (!HasConfirmation(request, RetryConfirmation))
        {
            return ConsoleResponses.Status(
                request,
                HttpStatusCode.PreconditionRequired);
        }

        using JsonDocument? body = await ReadBodyAsync(
            request,
            MaximumBodyBytes,
            cancellationToken);
        if (body is null
            || body.RootElement.ValueKind != JsonValueKind.Object
            || !body.RootElement.TryGetProperty(
                "operationId",
                out JsonElement operation)
            || operation.ValueKind != JsonValueKind.String
            || operation.GetString() is not { } operationId)
        {
            return await ConsoleResponses.MessageAsync(
                request,
                HttpStatusCode.BadRequest,
                "The request is not valid.",
                cancellationToken);
        }

        if (!TryApprover(request, out Approver? retrier))
        {
            return ConsoleResponses.Status(
                request,
                HttpStatusCode.Forbidden);
        }

        try
        {
            DecisionResult result = await service.RetryAsync(
                operationId,
                retrier!,
                cancellationToken);
            return await ConsoleResponses.JsonAsync(
                request,
                StatusOf(result),
                new DecisionEnvelope([result]),
                cancellationToken);
        }
        catch (RequestFailedException)
        {
            return await ConsoleResponses.MessageAsync(
                request,
                HttpStatusCode.ServiceUnavailable,
                "The decision store could not be reached.",
                cancellationToken);
        }
    }

    [Function("autopilot-assess")]
    public async Task<HttpResponseData> Assess(
        [HttpTrigger(
            AuthorizationLevel.Anonymous,
            "post",
            Route = "api/assess")]
        HttpRequestData request,
        CancellationToken cancellationToken)
    {
        if (!service.Enabled)
        {
            return ConsoleResponses.Status(
                request,
                HttpStatusCode.NotFound);
        }

        if (!HasConfirmation(request, AssessConfirmation))
        {
            return ConsoleResponses.Status(
                request,
                HttpStatusCode.PreconditionRequired);
        }

        if (!TryApprover(request, out Approver? asker))
        {
            return ConsoleResponses.Status(
                request,
                HttpStatusCode.Forbidden);
        }

        try
        {
            AssessmentRequestResult result =
                await service.RequestAssessmentAsync(
                    asker!,
                    cancellationToken);
            if (result.Forbidden)
            {
                return await ConsoleResponses.MessageAsync(
                    request,
                    HttpStatusCode.Forbidden,
                    "Only an approver can ask for a check.",
                    cancellationToken);
            }

            if (!result.Accepted)
            {
                HttpResponseData limited =
                    await ConsoleResponses.MessageAsync(
                        request,
                        HttpStatusCode.TooManyRequests,
                        "A check was asked for very recently.",
                        cancellationToken);
                limited.Headers.Add(
                    "Retry-After",
                    result.RetryAfterSeconds.ToString(
                        CultureInfo.InvariantCulture));
                return limited;
            }

            return await ConsoleResponses.MessageAsync(
                request,
                HttpStatusCode.Accepted,
                "Augur is checking the resources now. New proposals " +
                "should appear within a couple of minutes.",
                cancellationToken);
        }
        catch (RequestFailedException)
        {
            return await ConsoleResponses.MessageAsync(
                request,
                HttpStatusCode.ServiceUnavailable,
                "The request could not be queued.",
                cancellationToken);
        }
    }

    private static async Task<T?> ReadAsync<T>(Func<Task<T?>> read)
        where T : class
    {
        try
        {
            return await read();
        }
        catch (RequestFailedException)
        {
            return default;
        }
    }

    private static HttpStatusCode StatusOf(DecisionResult result)
    {
        return result.Status switch
        {
            "approved" or "already_approved" or "retried"
                => HttpStatusCode.Accepted,
            "not_found" => HttpStatusCode.NotFound,
            "invalid" => HttpStatusCode.UnprocessableEntity,
            "unavailable" => HttpStatusCode.NotFound,
            "forbidden" => HttpStatusCode.Forbidden,
            _ => HttpStatusCode.Conflict,
        };
    }

    internal static bool HasConfirmation(
        HttpRequestData request,
        string expected)
    {
        return request.Headers.TryGetValues(
                "x-ops-confirmation",
                out IEnumerable<string>? values)
            && string.Equals(
                values.SingleOrDefault(),
                expected,
                StringComparison.Ordinal);
    }

    internal static string? PrincipalId(HttpRequestData request)
    {
        return request.Headers.TryGetValues(
                "x-ms-client-principal-id",
                out IEnumerable<string>? ids)
            ? ids.FirstOrDefault()
            : null;
    }

    internal static bool TryApprover(
        HttpRequestData request,
        out Approver? approver)
    {
        approver = null;
        if (!Guid.TryParse(PrincipalId(request), out Guid objectId))
        {
            return false;
        }

        approver = new Approver(
            objectId.ToString("D", CultureInfo.InvariantCulture),
            SignedInName(request));
        return true;
    }

    internal static bool TryIdentity(
        HttpRequestData request,
        out ApproverIdentity? identity)
    {
        identity = null;
        if (!TryApprover(request, out Approver? approver))
        {
            return false;
        }

        string? header = request.Headers.TryGetValues(
                "x-ms-client-principal",
                out IEnumerable<string>? values)
            ? values.FirstOrDefault()
            : null;
        (IReadOnlySet<string> groups, bool overflow) =
            ClientPrincipal.Groups(header);
        identity = new ApproverIdentity(
            approver!.ObjectId,
            approver.Name,
            groups,
            overflow);
        return true;
    }

    private static bool TryItems(
        JsonElement root,
        out ApprovalItem[] items)
    {
        items = [];
        if (root.ValueKind != JsonValueKind.Object
            || !root.TryGetProperty("items", out JsonElement list)
            || list.ValueKind != JsonValueKind.Array
            || list.GetArrayLength() is 0 or > AutopilotService.BulkLimit)
        {
            return false;
        }

        var parsed = new List<ApprovalItem>();
        foreach (JsonElement entry in list.EnumerateArray())
        {
            if (entry.ValueKind != JsonValueKind.Object
                || !entry.TryGetProperty("id", out JsonElement id)
                || id.ValueKind != JsonValueKind.String
                || id.GetString() is not { Length: <= 64 } proposalId)
            {
                return false;
            }

            string? hash = entry.TryGetProperty("hash", out JsonElement value)
                && value.ValueKind == JsonValueKind.String
                    ? value.GetString()
                    : null;
            parsed.Add(new ApprovalItem(proposalId, hash));
        }

        items = [.. parsed];
        return true;
    }

    internal static async Task<JsonDocument?> ReadBodyAsync(
        HttpRequestData request,
        int maximumBytes,
        CancellationToken cancellationToken)
    {
        using var buffer = new MemoryStream();
        byte[] chunk = new byte[2048];
        int read;
        while ((read = await request.Body.ReadAsync(
            chunk,
            cancellationToken)) > 0)
        {
            buffer.Write(chunk, 0, read);
            if (buffer.Length > maximumBytes)
            {
                return null;
            }
        }

        try
        {
            return JsonDocument.Parse(
                buffer.ToArray(),
                new JsonDocumentOptions { MaxDepth = 16 });
        }
        catch (JsonException)
        {
            return null;
        }
    }

    internal static string? SignedInName(HttpRequestData request)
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
