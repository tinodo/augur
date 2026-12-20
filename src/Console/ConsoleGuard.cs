using System.Globalization;

namespace Augur.OperatorConsole;

public enum GuardOutcome
{
    Allowed,
    Forbidden,
    NotConfigured,
}

public sealed record GuardDecision(GuardOutcome Outcome, string Reason)
{
    public static GuardDecision Allow { get; } =
        new(GuardOutcome.Allowed, "allowed");

    public bool IsAllowed => Outcome == GuardOutcome.Allowed;

    public static GuardDecision Forbid(string reason)
    {
        return new GuardDecision(GuardOutcome.Forbidden, reason);
    }
}

public sealed class ConsoleAccessOptions
{
    public ConsoleAccessOptions(
        bool authenticationEnabled,
        IEnumerable<string> allowedObjectIds)
    {
        AuthenticationEnabled = authenticationEnabled;
        var normalized = new HashSet<string>(
            StringComparer.OrdinalIgnoreCase);
        foreach (string value in allowedObjectIds)
        {
            if (Guid.TryParse(value, out Guid parsed))
            {
                normalized.Add(
                    parsed.ToString("D", CultureInfo.InvariantCulture));
            }
        }

        AllowedObjectIds = normalized;
    }

    public bool AuthenticationEnabled { get; }

    public IReadOnlySet<string> AllowedObjectIds { get; }

    public static ConsoleAccessOptions FromSettings(
        string? authenticationEnabled,
        string? allowedObjectIds)
    {
        bool enabled = string.Equals(
            authenticationEnabled?.Trim(),
            "true",
            StringComparison.OrdinalIgnoreCase);
        string[] values = (allowedObjectIds ?? string.Empty).Split(
            ',',
            StringSplitOptions.RemoveEmptyEntries
                | StringSplitOptions.TrimEntries);
        return new ConsoleAccessOptions(enabled, values);
    }
}

public sealed record ConsoleRequestInfo(
    string Method,
    string Host,
    IReadOnlyDictionary<string, string> Headers)
{
    public string? Header(string name)
    {
        return Headers.TryGetValue(name, out string? value)
            ? value
            : null;
    }
}

// Fails closed: every request needs platform authentication to be active and
// an allowlisted Entra object ID, and state changes additionally need a
// same-origin browser request.
public sealed class ConsoleGuard(ConsoleAccessOptions options)
{
    public const string RequestedWith = "operator-console";

    public GuardDecision Evaluate(ConsoleRequestInfo request)
    {
        if (options.AllowedObjectIds.Count == 0)
        {
            return new GuardDecision(
                GuardOutcome.NotConfigured,
                "allowlist-empty");
        }

        if (!options.AuthenticationEnabled)
        {
            return GuardDecision.Forbid("authentication-disabled");
        }

        if (!string.Equals(
                request.Header("x-ms-client-principal-idp"),
                "aad",
                StringComparison.OrdinalIgnoreCase))
        {
            return GuardDecision.Forbid("identity-provider");
        }

        if (!Guid.TryParse(
                request.Header("x-ms-client-principal-id"),
                out Guid principal)
            || !IsAllowed(principal, request))
        {
            return GuardDecision.Forbid("principal-not-allowed");
        }

        return IsSafeMethod(request.Method)
            ? GuardDecision.Allow
            : EvaluateStateChange(request);
    }

    // The list names people, and it may also name groups: a person in a
    // group that is assigned to the console's application and listed here
    // may sign in.
    private bool IsAllowed(Guid principal, ConsoleRequestInfo request)
    {
        if (options.AllowedObjectIds.Contains(
            principal.ToString("D", CultureInfo.InvariantCulture)))
        {
            return true;
        }

        (IReadOnlySet<string> groups, _) = ClientPrincipal.Groups(
            request.Header("x-ms-client-principal"));
        return groups.Any(options.AllowedObjectIds.Contains);
    }

    private static bool IsSafeMethod(string method)
    {
        return string.Equals(
                method,
                "GET",
                StringComparison.OrdinalIgnoreCase)
            || string.Equals(
                method,
                "HEAD",
                StringComparison.OrdinalIgnoreCase);
    }

    private static GuardDecision EvaluateStateChange(
        ConsoleRequestInfo request)
    {
        if (!string.Equals(
                request.Header("origin"),
                string.Concat(
                    Uri.UriSchemeHttps,
                    Uri.SchemeDelimiter,
                    request.Host),
                StringComparison.OrdinalIgnoreCase))
        {
            return GuardDecision.Forbid("origin");
        }

        string? fetchSite = request.Header("sec-fetch-site");
        if (fetchSite is not null
            && !string.Equals(
                fetchSite,
                "same-origin",
                StringComparison.OrdinalIgnoreCase))
        {
            return GuardDecision.Forbid("fetch-site");
        }

        return string.Equals(
            request.Header("x-requested-with"),
            RequestedWith,
            StringComparison.Ordinal)
            ? GuardDecision.Allow
            : GuardDecision.Forbid("requested-with");
    }
}
