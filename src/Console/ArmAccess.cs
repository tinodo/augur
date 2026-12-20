using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Augur.OperatorConsole;

public sealed record PermissionEntry(
    IReadOnlyList<string> Actions,
    IReadOnlyList<string> NotActions,
    string? Condition);

public sealed record DenyPermission(
    IReadOnlyList<string> Actions,
    IReadOnlyList<string> NotActions);

public sealed record DenyPrincipal(string Id, string Type);

public sealed record DenyEntry(
    string Scope,
    bool DoNotApplyToChildScopes,
    IReadOnlyList<DenyPrincipal> Principals,
    IReadOnlyList<DenyPrincipal> ExcludePrincipals,
    IReadOnlyList<DenyPermission> Permissions);

public enum AccessVerdict
{
    Allowed,
    Denied,
    Unknown,
}

public sealed record AccessResult(AccessVerdict Verdict, string Reason)
{
    public bool IsAllowed => Verdict == AccessVerdict.Allowed;

    public static AccessResult Allow { get; } =
        new(AccessVerdict.Allowed, string.Empty);

    public static AccessResult Deny(string reason)
    {
        return new AccessResult(AccessVerdict.Denied, reason);
    }

    public static AccessResult Unavailable(string reason)
    {
        return new AccessResult(AccessVerdict.Unknown, reason);
    }
}

// Azure answered in a way that cannot be turned into a verdict. The caller
// treats this as a refusal, never as permission.
public sealed class AccessUnavailableException(string message)
    : Exception(message);

public static class PermissionEvaluator
{
    private static readonly ConcurrentDictionary<string, Regex> Patterns =
        new(StringComparer.OrdinalIgnoreCase);

    // Azure RBAC: an entry grants what its actions allow minus its own
    // not-actions, and a not-action in one entry never removes what another
    // entry grants. Wildcards match any text, case-insensitively.
    public static AccessResult Evaluate(
        IReadOnlyList<PermissionEntry> entries,
        string action)
    {
        bool conditional = false;
        foreach (PermissionEntry entry in entries)
        {
            if (!Matches(entry.Actions, action)
                || Matches(entry.NotActions, action))
            {
                continue;
            }

            // A condition is evaluated by Azure at write time and cannot be
            // evaluated here, so a conditional grant is never relied on.
            if (!string.IsNullOrWhiteSpace(entry.Condition))
            {
                conditional = true;
                continue;
            }

            return AccessResult.Allow;
        }

        return AccessResult.Deny(
            conditional
                ? "The permission is granted only under a condition that " +
                    "Augur cannot check."
                : "The permission is not granted to you at that resource.");
    }

    // A deny assignment overrides every role. It may apply when it names the
    // person, everyone, or a group that cannot be resolved here, does not
    // exclude the person, and covers the action.
    public static AccessResult EvaluateDenials(
        IReadOnlyList<DenyEntry> denials,
        string resourceId,
        string objectId,
        IReadOnlySet<string> groups,
        string action)
    {
        foreach (DenyEntry denial in denials)
        {
            if (denial.DoNotApplyToChildScopes
                && !ArmIds.Same(denial.Scope, resourceId))
            {
                continue;
            }

            if (!denial.Permissions.Any(
                permission => Matches(permission.Actions, action)
                    && !Matches(permission.NotActions, action)))
            {
                continue;
            }

            if (!NamesPerson(denial.Principals, objectId, groups, true)
                || NamesPerson(
                    denial.ExcludePrincipals,
                    objectId,
                    groups,
                    false))
            {
                continue;
            }

            return AccessResult.Deny(
                $"A deny assignment at {denial.Scope} may block the change.");
        }

        return AccessResult.Allow;
    }

    public static bool Matches(
        IEnumerable<string> patterns,
        string action)
    {
        foreach (string pattern in patterns)
        {
            if (Patterns
                .GetOrAdd(pattern, Compile)
                .IsMatch(action))
            {
                return true;
            }
        }

        return false;
    }

    private static bool NamesPerson(
        IReadOnlyList<DenyPrincipal> principals,
        string objectId,
        IReadOnlySet<string> groups,
        bool unresolvedGroupCounts)
    {
        foreach (DenyPrincipal principal in principals)
        {
            if (string.Equals(
                    principal.Id,
                    objectId,
                    StringComparison.OrdinalIgnoreCase)
                || groups.Contains(principal.Id)
                || (Guid.TryParse(principal.Id, out Guid id)
                    && id == Guid.Empty))
            {
                return true;
            }

            // A group the claim does not list may still contain the person.
            // For the denial that counts against them, for an exclusion it
            // does not count in their favour.
            if (unresolvedGroupCounts
                && principal.Type.Equals(
                    "Group",
                    StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static Regex Compile(string pattern)
    {
        string expression = "^" +
            Regex.Escape(pattern).Replace("\\*", ".*", StringComparison.Ordinal) +
            "$";
        return new Regex(
            expression,
            RegexOptions.CultureInvariant
                | RegexOptions.IgnoreCase
                | RegexOptions.NonBacktracking);
    }
}

// What the approver's own token is allowed to ask Azure Resource Manager.
public interface IArmAccess
{
    Task<IReadOnlyList<PermissionEntry>> GetPermissionsAsync(
        string accessToken,
        string resourceId,
        CancellationToken cancellationToken);

    Task<IReadOnlyList<DenyEntry>> GetDenyAssignmentsAsync(
        string accessToken,
        string resourceId,
        CancellationToken cancellationToken);

    Task<bool> CanReadMetricsAsync(
        string accessToken,
        string resourceId,
        CancellationToken cancellationToken);
}

public sealed class ArmAccessClient(
    HttpClient http,
    SignInOptions options) : IArmAccess
{
    private const int MaximumPages = 20;
    private const int MaximumBytes = 4 * 1024 * 1024;

    public async Task<IReadOnlyList<PermissionEntry>> GetPermissionsAsync(
        string accessToken,
        string resourceId,
        CancellationToken cancellationToken)
    {
        var entries = new List<PermissionEntry>();
        await foreach (JsonElement item in PagesAsync(
            accessToken,
            Url(
                resourceId,
                "/providers/Microsoft.Authorization/permissions",
                "2022-04-01"),
            cancellationToken))
        {
            entries.Add(
                new PermissionEntry(
                    Strings(item, "actions"),
                    Strings(item, "notActions"),
                    Text(item, "condition")));
        }

        return entries;
    }

    public async Task<IReadOnlyList<DenyEntry>> GetDenyAssignmentsAsync(
        string accessToken,
        string resourceId,
        CancellationToken cancellationToken)
    {
        var entries = new List<DenyEntry>();
        await foreach (JsonElement item in PagesAsync(
            accessToken,
            Url(
                resourceId,
                "/providers/Microsoft.Authorization/denyAssignments",
                "2022-04-01",
                "&$filter=atScope()"),
            cancellationToken))
        {
            if (!item.TryGetProperty("properties", out JsonElement body)
                || body.ValueKind != JsonValueKind.Object
                || !body.TryGetProperty(
                    "permissions",
                    out JsonElement list)
                || list.ValueKind != JsonValueKind.Array)
            {
                throw new AccessUnavailableException(
                    "A deny assignment could not be read.");
            }

            var permissions = new List<DenyPermission>();
            foreach (JsonElement permission in list.EnumerateArray())
            {
                if (permission.ValueKind != JsonValueKind.Object)
                {
                    throw Malformed();
                }

                permissions.Add(
                    new DenyPermission(
                        Strings(permission, "actions"),
                        Strings(permission, "notActions")));
            }

            entries.Add(
                new DenyEntry(
                    Text(body, "scope") ?? string.Empty,
                    body.TryGetProperty(
                        "doNotApplyToChildScopes",
                        out JsonElement child)
                        && child.ValueKind == JsonValueKind.True,
                    Principals(body, "principals", true),
                    Principals(body, "excludePrincipals", false),
                    permissions));
        }

        return entries;
    }

    // A live proof that Azure itself serves this person the metrics of the
    // target, which is the read a metric alert rule needs.
    public async Task<bool> CanReadMetricsAsync(
        string accessToken,
        string resourceId,
        CancellationToken cancellationToken)
    {
        using HttpRequestMessage request = Request(
            accessToken,
            Url(
                resourceId,
                "/providers/microsoft.insights/metricDefinitions",
                "2018-01-01"));
        using HttpResponseMessage response = await SendAsync(
            request,
            cancellationToken);
        return response.StatusCode == HttpStatusCode.OK;
    }

    private string Url(
        string resourceId,
        string path,
        string apiVersion,
        string extra = "")
    {
        if (!ArmIds.IsResourceId(resourceId)
            || resourceId.Contains("..", StringComparison.Ordinal))
        {
            throw new AccessUnavailableException(
                "The resource id is not valid.");
        }

        return options.ArmEndpoint.TrimEnd('/') + resourceId + path +
            "?api-version=" + apiVersion + extra;
    }

    private async IAsyncEnumerable<JsonElement> PagesAsync(
        string accessToken,
        string firstUrl,
        [System.Runtime.CompilerServices.EnumeratorCancellation]
        CancellationToken cancellationToken)
    {
        string? next = firstUrl;
        for (int page = 0; next is not null; page++)
        {
            if (page >= MaximumPages || !IsArmAddress(next))
            {
                throw new AccessUnavailableException(
                    "Azure returned more pages than Augur reads.");
            }

            using HttpRequestMessage request = Request(accessToken, next);
            using HttpResponseMessage response = await SendAsync(
                request,
                cancellationToken);
            if (response.StatusCode != HttpStatusCode.OK)
            {
                throw new AccessUnavailableException(
                    Describe(response));
            }

            byte[] body = await ReadAsync(response, cancellationToken);
            using JsonDocument document = ParseBody(body);
            JsonElement root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object
                || !root.TryGetProperty("value", out JsonElement value)
                || value.ValueKind != JsonValueKind.Array)
            {
                throw new AccessUnavailableException(
                    "Azure answered in a shape Augur does not know.");
            }

            foreach (JsonElement item in value.EnumerateArray())
            {
                if (item.ValueKind != JsonValueKind.Object)
                {
                    throw new AccessUnavailableException(
                        "Azure answered in a shape Augur does not know.");
                }

                yield return item.Clone();
            }

            // A missing or null link is the documented end of the list. A
            // link of any other kind is a malformed answer, never the end,
            // because stopping there would act on a partial list.
            if (!root.TryGetProperty("nextLink", out JsonElement link)
                || link.ValueKind == JsonValueKind.Null)
            {
                next = null;
            }
            else if (link.ValueKind == JsonValueKind.String)
            {
                next = link.GetString();
            }
            else
            {
                throw new AccessUnavailableException(
                    "Azure answered in a shape Augur does not know.");
            }
        }
    }

    private bool IsArmAddress(string address)
    {
        return address.StartsWith(
            options.ArmEndpoint.TrimEnd('/') + "/",
            StringComparison.OrdinalIgnoreCase);
    }

    private static HttpRequestMessage Request(
        string accessToken,
        string address)
    {
        var request = new HttpRequestMessage(HttpMethod.Get, address);
        request.Headers.Authorization =
            new AuthenticationHeaderValue("Bearer", accessToken);
        request.Headers.Accept.Add(
            new MediaTypeWithQualityHeaderValue("application/json"));
        return request;
    }

    private async Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request,
        CancellationToken cancellationToken)
    {
        try
        {
            return await http.SendAsync(
                request,
                HttpCompletionOption.ResponseHeadersRead,
                cancellationToken);
        }
        catch (HttpRequestException)
        {
            throw new AccessUnavailableException(
                "Azure Resource Manager could not be reached.");
        }
        catch (TaskCanceledException)
            when (!cancellationToken.IsCancellationRequested)
        {
            throw new AccessUnavailableException(
                "Azure Resource Manager did not answer in time.");
        }
    }

    private static string Describe(HttpResponseMessage response)
    {
        if (response.StatusCode == HttpStatusCode.Unauthorized
            && response.Headers.WwwAuthenticate.Any(
                value => value.Parameter?.Contains(
                    "insufficient_claims",
                    StringComparison.Ordinal) == true))
        {
            return "Azure asked for an extra sign-in check, such as a " +
                "second factor, that Augur cannot ask for.";
        }

        return response.StatusCode switch
        {
            HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden =>
                "Azure refused to tell Augur what you may do at that " +
                "resource.",
            _ => "Azure Resource Manager answered with an error.",
        };
    }

    private static async Task<byte[]> ReadAsync(
        HttpResponseMessage response,
        CancellationToken cancellationToken)
    {
        await using Stream stream = await response.Content
            .ReadAsStreamAsync(cancellationToken);
        using var buffer = new MemoryStream();
        byte[] chunk = new byte[16 * 1024];
        int read;
        while ((read = await stream.ReadAsync(chunk, cancellationToken)) > 0)
        {
            buffer.Write(chunk, 0, read);
            if (buffer.Length > MaximumBytes)
            {
                throw new AccessUnavailableException(
                    "Azure answered with more data than Augur reads.");
            }
        }

        return buffer.ToArray();
    }

    private static JsonDocument ParseBody(byte[] body)
    {
        try
        {
            return JsonDocument.Parse(
                body,
                new JsonDocumentOptions { MaxDepth = 16 });
        }
        catch (JsonException)
        {
            throw new AccessUnavailableException(
                "Azure answered with something that is not JSON.");
        }
    }

    // An absent or null list means none. Anything else that is not a list of
    // text is a malformed answer, and a malformed answer is a refusal, never
    // an empty list that lets a change through.
    private static string[] Strings(JsonElement element, string name)
    {
        if (!element.TryGetProperty(name, out JsonElement list)
            || list.ValueKind == JsonValueKind.Null)
        {
            return [];
        }

        if (list.ValueKind != JsonValueKind.Array)
        {
            throw Malformed();
        }

        var values = new List<string>();
        foreach (JsonElement item in list.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.String)
            {
                throw Malformed();
            }

            values.Add(item.GetString()!);
        }

        return [.. values];
    }

    private static string? Text(JsonElement element, string name)
    {
        return element.TryGetProperty(name, out JsonElement value)
            && value.ValueKind == JsonValueKind.String
                ? value.GetString()
                : null;
    }

    private static DenyPrincipal[] Principals(
        JsonElement element,
        string name,
        bool required)
    {
        if (!element.TryGetProperty(name, out JsonElement list)
            || list.ValueKind == JsonValueKind.Null)
        {
            return required ? throw Malformed() : [];
        }

        if (list.ValueKind != JsonValueKind.Array)
        {
            throw Malformed();
        }

        var principals = new List<DenyPrincipal>();
        foreach (JsonElement item in list.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.Object
                || Text(item, "id") is not { Length: > 0 } id
                || Text(item, "type") is not { Length: > 0 } type)
            {
                throw Malformed();
            }

            principals.Add(new DenyPrincipal(id, type));
        }

        return [.. principals];
    }

    private static AccessUnavailableException Malformed()
    {
        return new AccessUnavailableException(
            "Azure answered in a shape Augur does not know.");
    }
}

// Decides whether Azure would let this person author monitoring for the
// target. Everything is read with the person's own token, and anything that
// cannot be read or understood is a refusal.
public sealed class EntitlementChecker(IArmAccess arm)
{
    public const string WriteRule = "Microsoft.Insights/metricAlerts/write";
    public const string DeleteRule = "Microsoft.Insights/metricAlerts/delete";

    public static string ActionFor(string operationKind)
    {
        return operationKind == "upsert" ? WriteRule : DeleteRule;
    }

    public async Task<AccessResult> CheckAsync(
        string accessToken,
        string objectId,
        IReadOnlySet<string> groups,
        string resourceId,
        string operationKind,
        CancellationToken cancellationToken)
    {
        string action = ActionFor(operationKind);
        try
        {
            AccessResult granted = PermissionEvaluator.Evaluate(
                await arm.GetPermissionsAsync(
                    accessToken,
                    resourceId,
                    cancellationToken),
                action);
            if (!granted.IsAllowed)
            {
                return granted;
            }

            AccessResult denial = PermissionEvaluator.EvaluateDenials(
                await arm.GetDenyAssignmentsAsync(
                    accessToken,
                    resourceId,
                    cancellationToken),
                resourceId,
                objectId,
                groups,
                action);
            if (!denial.IsAllowed)
            {
                return denial;
            }

            // The target of a cleanup is gone, so it has no metrics to read.
            if (operationKind != "upsert")
            {
                return AccessResult.Allow;
            }

            return await arm.CanReadMetricsAsync(
                accessToken,
                resourceId,
                cancellationToken)
                ? AccessResult.Allow
                : AccessResult.Deny(
                    "Azure does not let you read this resource's metrics.");
        }
        catch (AccessUnavailableException exception)
        {
            return AccessResult.Unavailable(exception.Message);
        }
    }
}
