using System.Text.Json;
using System.Text.RegularExpressions;
using Azure;
using Azure.Storage.Blobs;
using Azure.Storage.Blobs.Models;

namespace Augur.Notifier;

// The Notifier reads the routes the console keeps. These types repeat the
// shape of the console's route document on purpose, so that the Notifier
// shares no code with the part of Augur that takes requests from people. A
// test keeps the two shapes and the two address rules in step.
public sealed record RouteDestination(
    string Id,
    string Kind,
    string Address);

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

public static class RouteResolver
{
    // The most specific declared scope that contains the resource wins.
    public static RouteRecord? Resolve(
        RouteDocument document,
        string resourceId)
    {
        Declaration? best = null;
        foreach (Declaration declaration in document.Declarations ?? [])
        {
            if (Contains(declaration.Scope, resourceId)
                && (best is null
                    || declaration.Scope.Length > best.Scope.Length))
            {
                best = declaration;
            }
        }

        return best is null
            ? null
            : (document.Routes ?? []).FirstOrDefault(
                item => item.Key == best.RouteKey);
    }

    private static bool Contains(string scope, string resourceId)
    {
        string trimmed = (scope ?? string.Empty).TrimEnd('/');
        return trimmed.Length > 0
            && (resourceId.Equals(
                    trimmed,
                    StringComparison.OrdinalIgnoreCase)
                || resourceId.StartsWith(
                    trimmed + "/",
                    StringComparison.OrdinalIgnoreCase));
    }
}

// The one address shape that may receive the Notifier's own Microsoft Entra
// token: https on the default port, a host that equals one of the
// deployment's approved hosts, the documented workflow invoke path and no
// signature in the query, because a URL that is secured by its signature
// would be a shared credential.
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
            reason = "Teams destinations are not enabled.";
            return false;
        }

        if (string.IsNullOrWhiteSpace(value)
            || value.Length > 2_048
            || !Uri.TryCreate(value.Trim(), UriKind.Absolute, out Uri? uri))
        {
            reason = "The address is not a web address.";
            return false;
        }

        if (uri.Scheme != Uri.UriSchemeHttps
            || !uri.IsDefaultPort
            || !string.IsNullOrEmpty(uri.UserInfo)
            || !string.IsNullOrEmpty(uri.Fragment))
        {
            reason = "The address must be a plain https address.";
            return false;
        }

        if (!approvedHosts.Contains(
            uri.IdnHost.ToLowerInvariant(),
            StringComparer.Ordinal))
        {
            reason = "The host is not one this deployment may send to.";
            return false;
        }

        if (!InvokePath.IsMatch(uri.AbsolutePath))
        {
            reason = "The address is not a Workflows webhook.";
            return false;
        }

        if (HasSignature(uri.Query))
        {
            reason = "The address carries a signature that lets anyone post.";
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

public interface IRouteSource
{
    Task<RouteDocument> GetAsync(CancellationToken cancellationToken);
}

public sealed class BlobRouteSource(BlobContainerClient container)
    : IRouteSource
{
    private const int MaximumBytes = 256 * 1024;

    private static readonly JsonSerializerOptions Json =
        new(JsonSerializerDefaults.Web);

    public async Task<RouteDocument> GetAsync(
        CancellationToken cancellationToken)
    {
        try
        {
            Response<BlobDownloadResult> response = await container
                .GetBlobClient("current.json")
                .DownloadContentAsync(cancellationToken);
            if (response.Value.Content.ToMemory().Length > MaximumBytes)
            {
                throw new InvalidOperationException(
                    "The stored routes are too large.");
            }

            return JsonSerializer.Deserialize<RouteDocument>(
                    response.Value.Content.ToMemory().Span,
                    Json)
                ?? RouteDocument.Empty;
        }
        catch (RequestFailedException exception)
            when (exception.Status == 404)
        {
            return RouteDocument.Empty;
        }
        catch (JsonException)
        {
            throw new InvalidOperationException(
                "The stored routes cannot be read.");
        }
    }
}
