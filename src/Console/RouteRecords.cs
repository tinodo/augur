using System.Globalization;
using System.Net.Mail;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using Azure;
using Azure.Storage.Blobs;
using Azure.Storage.Blobs.Models;
using Azure.Storage.Blobs.Specialized;

namespace Augur.OperatorConsole;

public static class RouteContainers
{
    public const string Routes = "augur-routes";
}

public static class ApprovalPolicies
{
    // The person must hold the write permission for metric alert rules at
    // the target, which is what a team's Contributor holds. Reading is never
    // enough, because a Reader cannot make the change.
    public const string WriteAccess = "declared_with_write_access";

    // Only operators approve for the route, still after the access check.
    public const string OperatorsOnly = "operators_only";

    public static IReadOnlyList<string> All { get; } =
        [WriteAccess, OperatorsOnly];
}

public sealed record RouteDestination(
    string Id,
    string Kind,
    string Address);

// Who is told and who may approve for one responsible team. Contacts live
// here, in Augur's own storage, and never in a policy assignment or a tag.
public sealed record RouteRecord(
    string Key,
    string Name,
    IReadOnlyList<string> ApproverObjectIds,
    IReadOnlyList<string> ApproverGroupIds,
    IReadOnlyList<RouteDestination> Destinations,
    IReadOnlyList<RouteDestination> BackupDestinations,
    string ApprovalPolicy,
    int DigestMinutes,
    int EscalationMinutes);

// A scope (subscription, resource group or resource) that a team has said
// it is responsible for.
public sealed record Declaration(
    string Scope,
    string RouteKey,
    string Team,
    string Criticality);

public sealed record RouteDocument(
    int Version,
    DateTimeOffset UpdatedAt,
    string UpdatedBy,
    IReadOnlyList<RouteRecord> Routes,
    IReadOnlyList<Declaration> Declarations)
{
    public static RouteDocument Empty { get; } =
        new(0, DateTimeOffset.UnixEpoch, string.Empty, [], []);
}

// What a deployment allows an operator to register. The same lists are given
// to the Notifier, which checks again before it sends anything. Mail goes
// only to listed domains, and a Teams address must be on one of the exact
// hosts of the deployment. AdmittedIds are the people and groups the console
// admits: an approver group that is not among them could never sign in, so
// it is refused when the route is saved and ignored in a person's claims.
public sealed record DestinationRules(
    IReadOnlyList<string> MailDomains,
    IReadOnlyList<string> TeamsHosts,
    [property: JsonIgnore] IReadOnlySet<string>? AdmittedIds = null)
{
    public bool AdmitsGroup(string id)
    {
        return AdmittedIds?.Contains(id) == true;
    }

    public static DestinationRules FromSettings(
        string? mailDomains,
        string? teamsHosts,
        string? admittedIds = null)
    {
        return new DestinationRules(
            Split(mailDomains),
            Split(teamsHosts),
            Split(admittedIds)
                .Where(item => Guid.TryParse(item, out _))
                .Select(
                    item => Guid.Parse(item).ToString(
                        "D",
                        CultureInfo.InvariantCulture))
                .ToHashSet(StringComparer.OrdinalIgnoreCase));
    }

    private static string[] Split(string? value)
    {
        return (value ?? string.Empty)
            .Split(
                ',',
                StringSplitOptions.RemoveEmptyEntries
                    | StringSplitOptions.TrimEntries)
            .Select(item => item.ToLowerInvariant())
            .Distinct(StringComparer.Ordinal)
            .ToArray();
    }
}

// The one address shape that may receive the Notifier's own Microsoft Entra
// token. A host name is not an identity, so the check is deliberately narrow:
// https on the default port, a host that equals one of the deployment's
// approved hosts, the documented workflow invoke path and no signature in the
// query, because a URL that is secured by its signature would be a shared
// credential.
public static class TeamsEndpoint
{
    private const string WorkflowId =
        "([0-9a-f]{32}|[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12})";

    private static readonly Regex InvokePath = new(
        "^(/powerautomate/automations/direct)?/workflows/" +
        WorkflowId + "/triggers/[A-Za-z0-9_-]{1,64}/paths/invoke/?$",
        RegexOptions.CultureInvariant | RegexOptions.IgnoreCase);

    public static bool TryValidate(
        string? value,
        IReadOnlyList<string> approvedHosts,
        out Uri? endpoint,
        out string reason)
    {
        endpoint = null;
        reason = string.Empty;
        if (approvedHosts.Count == 0)
        {
            reason = "Teams destinations are not enabled for this Augur.";
            return false;
        }

        if (string.IsNullOrWhiteSpace(value)
            || value.Length > 2_048
            || !Uri.TryCreate(value.Trim(), UriKind.Absolute, out Uri? uri))
        {
            reason = "The Teams address is not a web address.";
            return false;
        }

        if (uri.Scheme != Uri.UriSchemeHttps
            || !uri.IsDefaultPort
            || !string.IsNullOrEmpty(uri.UserInfo)
            || !string.IsNullOrEmpty(uri.Fragment))
        {
            reason = "The Teams address must be a plain https address.";
            return false;
        }

        if (!approvedHosts.Contains(
            uri.IdnHost.ToLowerInvariant(),
            StringComparer.Ordinal))
        {
            reason = "That host is not one this Augur may send to. An " +
                "operator adds the host of the flow to the deployment first.";
            return false;
        }

        if (!InvokePath.IsMatch(uri.AbsolutePath))
        {
            reason = "That is not the address of a Workflows webhook.";
            return false;
        }

        // The signature (sig) makes a URL work for anyone who holds it. Augur
        // sends its own token instead and never keeps such a URL.
        if (HasSignature(uri.Query))
        {
            reason = "This address carries a signature that lets anyone " +
                "post. In the flow, set who can trigger it to a specific " +
                "user (Augur's notifier) and copy the address again " +
                "without the sig part.";
            return false;
        }

        endpoint = uri;
        return true;
    }

    private static bool HasSignature(string query)
    {
        foreach (string pair in query.TrimStart('?').Split('&'))
        {
            string name = pair.Split('=', 2)[0];
            if (string.Equals(
                Uri.UnescapeDataString(name),
                "sig",
                StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }
}

public sealed record RouteValidation(
    bool IsValid,
    string Message,
    RouteDocument? Document)
{
    public static RouteValidation Fail(string message)
    {
        return new RouteValidation(false, message, null);
    }
}

public static class RouteValidator
{
    public const int MaximumRoutes = 50;
    public const int MaximumDeclarations = 500;
    public const int MaximumDestinations = 8;
    public const int MaximumApprovers = 50;
    public const int MaximumGroups = 20;
    public const int MaximumBytes = 256 * 1024;

    public static readonly IReadOnlyList<string> Criticalities =
        ["low", "medium", "high", "critical"];

    private static readonly Regex Key =
        new("^[a-z0-9][a-z0-9-]{1,39}$", RegexOptions.CultureInvariant);

    private static readonly Regex DestinationId =
        new("^[a-z0-9][a-z0-9-]{0,39}$", RegexOptions.CultureInvariant);

    private static readonly Regex Subscription =
        new(
            "^/subscriptions/[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$",
            RegexOptions.CultureInvariant | RegexOptions.IgnoreCase);

    public static RouteValidation Validate(
        RouteDocument? candidate,
        DestinationRules rules)
    {
        if (candidate is null)
        {
            return RouteValidation.Fail("The routes are missing.");
        }

        IReadOnlyList<RouteRecord> routes = candidate.Routes ?? [];
        IReadOnlyList<Declaration> declarations =
            candidate.Declarations ?? [];
        if (routes.Count > MaximumRoutes
            || declarations.Count > MaximumDeclarations)
        {
            return RouteValidation.Fail("There are too many entries.");
        }

        var cleanRoutes = new List<RouteRecord>();
        var keys = new HashSet<string>(StringComparer.Ordinal);
        foreach (RouteRecord route in routes)
        {
            (RouteRecord? clean, string problem) = CleanRoute(route, rules);
            if (clean is null)
            {
                return RouteValidation.Fail(problem);
            }

            if (!keys.Add(clean.Key))
            {
                return RouteValidation.Fail(
                    $"The route key '{clean.Key}' is used twice.");
            }

            cleanRoutes.Add(clean);
        }

        var cleanDeclarations = new List<Declaration>();
        var scopes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (Declaration declaration in declarations)
        {
            (Declaration? clean, string problem) =
                CleanDeclaration(declaration, keys);
            if (clean is null)
            {
                return RouteValidation.Fail(problem);
            }

            if (!scopes.Add(clean.Scope))
            {
                return RouteValidation.Fail(
                    "A scope can be declared by one team only: " +
                    clean.Scope);
            }

            cleanDeclarations.Add(clean);
        }

        return new RouteValidation(
            true,
            string.Empty,
            candidate with
            {
                Routes = cleanRoutes,
                Declarations = cleanDeclarations,
            });
    }

    private static (RouteRecord?, string) CleanRoute(
        RouteRecord? route,
        DestinationRules rules)
    {
        if (route is null
            || route.Key is null
            || !Key.IsMatch(route.Key))
        {
            return (null,
                "A route key uses 2 to 40 lower-case letters, digits or " +
                "dashes.");
        }

        string name = (route.Name ?? string.Empty).Trim();
        if (name.Length is 0 or > 80 || name.Any(char.IsControl))
        {
            return (null, $"Route '{route.Key}' needs a name of up to 80 " +
                "characters.");
        }

        if (!ApprovalPolicies.All.Contains(route.ApprovalPolicy))
        {
            return (null,
                $"Route '{route.Key}' has an unknown approval policy.");
        }

        if (route.DigestMinutes is < 60 or > 10_080)
        {
            return (null,
                $"Route '{route.Key}': the digest period is 60 to 10080 " +
                "minutes.");
        }

        // A proposal lives at most 24 hours, so a longer wait could never
        // end in the backup being told.
        if (route.EscalationMinutes is < 60 or > 1_380)
        {
            return (null,
                $"Route '{route.Key}': the backup is asked after 60 to " +
                "1380 minutes, because a request expires after 24 hours.");
        }

        (string[]? users, string userProblem) = Guids(
            route.ApproverObjectIds,
            MaximumApprovers,
            $"Route '{route.Key}' approvers");
        if (users is null)
        {
            return (null, userProblem);
        }

        (string[]? groups, string groupProblem) = Guids(
            route.ApproverGroupIds,
            MaximumGroups,
            $"Route '{route.Key}' approver groups");
        if (groups is null)
        {
            return (null, groupProblem);
        }

        foreach (string group in groups)
        {
            if (!rules.AdmitsGroup(group))
            {
                return (null,
                    $"Route '{route.Key}': the group {group} is not one " +
                    "this console admits, so its members could not sign " +
                    "in. An operator adds it to the console setup first. " +
                    "Only direct members of an admitted group count.");
            }
        }

        var ids = new HashSet<string>(StringComparer.Ordinal);
        (RouteDestination[]? primary, string primaryProblem) =
            Destinations(route.Destinations, ids, rules, route.Key);
        if (primary is null)
        {
            return (null, primaryProblem);
        }

        (RouteDestination[]? backup, string backupProblem) =
            Destinations(route.BackupDestinations, ids, rules, route.Key);
        if (backup is null)
        {
            return (null, backupProblem);
        }

        return (
            new RouteRecord(
                route.Key,
                name,
                users,
                groups,
                primary,
                backup,
                route.ApprovalPolicy,
                route.DigestMinutes,
                route.EscalationMinutes),
            string.Empty);
    }

    private static (string[]?, string) Guids(
        IReadOnlyList<string>? values,
        int maximum,
        string label)
    {
        var clean = new List<string>();
        foreach (string value in values ?? [])
        {
            if (!Guid.TryParse(value, out Guid parsed))
            {
                return (null, $"{label} must be object ids (GUIDs).");
            }

            string text = parsed.ToString(
                "D",
                CultureInfo.InvariantCulture);
            if (!clean.Contains(text))
            {
                clean.Add(text);
            }
        }

        return clean.Count > maximum
            ? (null, $"{label}: at most {maximum}.")
            : (clean.ToArray(), string.Empty);
    }

    private static (RouteDestination[]?, string) Destinations(
        IReadOnlyList<RouteDestination>? values,
        HashSet<string> ids,
        DestinationRules rules,
        string routeKey)
    {
        var clean = new List<RouteDestination>();
        foreach (RouteDestination destination in values ?? [])
        {
            if (destination is null
                || destination.Id is null
                || !DestinationId.IsMatch(destination.Id)
                || !ids.Add(destination.Id))
            {
                return (null,
                    $"Route '{routeKey}': each destination needs its own " +
                    "short id (lower-case letters, digits, dashes).");
            }

            string address = (destination.Address ?? string.Empty).Trim();
            switch (destination.Kind)
            {
                case "email":
                    if (!TryMail(address, rules, out string mail, out string why))
                    {
                        return (null, $"Route '{routeKey}': {why}");
                    }

                    address = mail;
                    break;
                case "teams":
                    if (!TeamsEndpoint.TryValidate(
                            address,
                            rules.TeamsHosts,
                            out Uri? endpoint,
                            out string teamsWhy))
                    {
                        return (null, $"Route '{routeKey}': {teamsWhy}");
                    }

                    address = endpoint!.AbsoluteUri;
                    break;
                default:
                    return (null,
                        $"Route '{routeKey}': a destination is email or " +
                        "teams.");
            }

            clean.Add(destination with { Address = address });
        }

        return clean.Count > MaximumDestinations
            ? (null, $"Route '{routeKey}': at most {MaximumDestinations} " +
                "destinations in a list.")
            : (clean.ToArray(), string.Empty);
    }

    private static bool TryMail(
        string value,
        DestinationRules rules,
        out string address,
        out string reason)
    {
        address = string.Empty;
        reason = string.Empty;
        if (rules.MailDomains.Count == 0)
        {
            reason = "email destinations are not enabled for this Augur.";
            return false;
        }

        if (value.Length is 0 or > 254
            || !MailAddress.TryCreate(value, out MailAddress? parsed)
            || !string.Equals(
                parsed.Address,
                value,
                StringComparison.OrdinalIgnoreCase)
            || !string.IsNullOrEmpty(parsed.DisplayName))
        {
            reason = $"'{value}' is not a plain email address.";
            return false;
        }

        if (!rules.MailDomains.Contains(
            parsed.Host.ToLowerInvariant(),
            StringComparer.Ordinal))
        {
            reason = $"'{parsed.Host}' is not a domain this Augur may mail.";
            return false;
        }

        address = parsed.Address.ToLowerInvariant();
        return true;
    }

    private static (Declaration?, string) CleanDeclaration(
        Declaration? declaration,
        HashSet<string> routeKeys)
    {
        if (declaration is null
            || declaration.Scope is null
            || !IsScope(declaration.Scope.Trim()))
        {
            return (null,
                "A declared scope is a subscription, a resource group or " +
                "a resource id.");
        }

        if (declaration.RouteKey is null
            || !routeKeys.Contains(declaration.RouteKey))
        {
            return (null,
                $"The scope {declaration.Scope} names a route that does " +
                "not exist.");
        }

        string team = (declaration.Team ?? string.Empty).Trim();
        if (team.Length is 0 or > 80 || team.Any(char.IsControl))
        {
            return (null, "A declaration needs a team name of up to 80 " +
                "characters.");
        }

        if (!Criticalities.Contains(declaration.Criticality))
        {
            return (null,
                "Criticality is low, medium, high or critical.");
        }

        return (
            declaration with
            {
                Scope = declaration.Scope.Trim().TrimEnd('/'),
                Team = team,
            },
            string.Empty);
    }

    private static bool IsScope(string value)
    {
        string trimmed = value.TrimEnd('/');
        return Subscription.IsMatch(trimmed)
            || ArmIds.IsResourceGroupId(trimmed)
            || ArmIds.IsResourceId(trimmed);
    }
}

public static class RouteResolver
{
    // The most specific declared scope that contains the resource wins, so
    // a team can take over one resource group inside a platform team's
    // subscription.
    public static (RouteRecord? Route, Declaration? Declaration) Resolve(
        RouteDocument document,
        string resourceId)
    {
        Declaration? best = null;
        foreach (Declaration declaration in document.Declarations)
        {
            if (Contains(declaration.Scope, resourceId)
                && (best is null
                    || declaration.Scope.Length > best.Scope.Length))
            {
                best = declaration;
            }
        }

        RouteRecord? route = best is null
            ? null
            : document.Routes.FirstOrDefault(
                item => item.Key == best.RouteKey);
        return route is null ? (null, null) : (route, best);
    }

    private static bool Contains(string scope, string resourceId)
    {
        string trimmed = scope.TrimEnd('/');
        return resourceId.Equals(
                trimmed,
                StringComparison.OrdinalIgnoreCase)
            || resourceId.StartsWith(
                trimmed + "/",
                StringComparison.OrdinalIgnoreCase);
    }
}

public interface IRouteStore
{
    Task<RouteDocument> GetAsync(CancellationToken cancellationToken);

    // Reads storage, never a copy kept for speed. A decision uses this.
    Task<RouteDocument> GetFreshAsync(CancellationToken cancellationToken);

    Task<RouteWriteResult> PutAsync(
        RouteDocument next,
        int expectedVersion,
        string updatedBy,
        DateTimeOffset now,
        CancellationToken cancellationToken);
}

public sealed record RouteWriteResult(bool Written, RouteDocument Document);

public sealed class BlobRouteStore(
    BlobContainerClient container,
    TimeProvider timeProvider) : IRouteStore
{
    private const string Current = "current.json";

    private static readonly TimeSpan CacheLifetime =
        TimeSpan.FromSeconds(10);

    private static readonly JsonSerializerOptions Json =
        new(JsonSerializerDefaults.Web) { WriteIndented = false };

    private (DateTimeOffset At, RouteDocument Document)? cache;

    public async Task<RouteDocument> GetAsync(
        CancellationToken cancellationToken)
    {
        DateTimeOffset now = timeProvider.GetUtcNow();
        if (cache is { } hit && now - hit.At < CacheLifetime)
        {
            return hit.Document;
        }

        return await GetFreshAsync(cancellationToken);
    }

    public async Task<RouteDocument> GetFreshAsync(
        CancellationToken cancellationToken)
    {
        (RouteDocument document, _) = await ReadAsync(cancellationToken);
        cache = (timeProvider.GetUtcNow(), document);
        return document;
    }

    public async Task<RouteWriteResult> PutAsync(
        RouteDocument next,
        int expectedVersion,
        string updatedBy,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        (RouteDocument current, ETag? etag) =
            await ReadAsync(cancellationToken);
        if (current.Version != expectedVersion)
        {
            return new RouteWriteResult(false, current);
        }

        RouteDocument stored = next with
        {
            Version = current.Version + 1,
            UpdatedAt = now,
            UpdatedBy = updatedBy,
        };
        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(stored, Json);
        if (bytes.Length > RouteValidator.MaximumBytes)
        {
            throw new InvalidOperationException("The routes are too large.");
        }

        // The history copy has a key of its own, so a save that fails before
        // it publishes leaves a harmless unused copy and never blocks the
        // next save. Publishing current.json, guarded by its ETag, is the
        // one step that makes a version real.
        BlobClient history = container.GetBlobClient(
            $"history/v{stored.Version}-{Guid.NewGuid():N}.json");
        await history.UploadAsync(
            new BinaryData(bytes),
            new BlobUploadOptions
            {
                Conditions = new BlobRequestConditions
                {
                    IfNoneMatch = ETag.All,
                },
            },
            cancellationToken);

        try
        {
            await container.GetBlobClient(Current).UploadAsync(
                new BinaryData(bytes),
                new BlobUploadOptions
                {
                    Conditions = etag is { } match
                        ? new BlobRequestConditions { IfMatch = match }
                        : new BlobRequestConditions
                        {
                            IfNoneMatch = ETag.All,
                        },
                },
                cancellationToken);
        }
        catch (RequestFailedException exception)
            when (exception.Status is 409 or 412)
        {
            return new RouteWriteResult(false, current);
        }

        cache = (now, stored);
        return new RouteWriteResult(true, stored);
    }

    private async Task<(RouteDocument, ETag?)> ReadAsync(
        CancellationToken cancellationToken)
    {
        try
        {
            Response<BlobDownloadResult> response =
                await container.GetBlobClient(Current).DownloadContentAsync(
                    cancellationToken);
            RouteDocument? document = JsonSerializer.Deserialize<RouteDocument>(
                response.Value.Content.ToMemory().Span,
                Json);
            return (document ?? RouteDocument.Empty, response.Value.Details.ETag);
        }
        catch (RequestFailedException exception)
            when (exception.Status == 404)
        {
            return (RouteDocument.Empty, null);
        }
        catch (JsonException)
        {
            throw new InvalidOperationException(
                "The stored routes cannot be read.");
        }
    }
}

public static class RouteText
{
    public static string Describe(RouteRecord route)
    {
        var text = new StringBuilder(route.Name);
        text.Append(" (").Append(route.Key).Append(')');
        return text.ToString();
    }
}
