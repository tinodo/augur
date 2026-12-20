using System.Net.Mail;
using Microsoft.Extensions.Configuration;

namespace Augur.Notifier;

// What the deployment allows the Notifier to do. Every address and scope comes
// from settings, never from a request or from the route records, which only
// choose among what is allowed here.
public sealed record NotifierOptions(
    string ConsoleUrl,
    string MailSender,
    IReadOnlyList<string> MailDomains,
    IReadOnlyList<string> TeamsHosts,
    string GraphEndpoint,
    string GraphScope,
    string FlowScope)
{
    // A message is only a pointer to the console, so no console address means
    // nothing to say.
    public bool Configured => ConsoleUrl.Length > 0;

    public bool MailReady =>
        Configured
        && MailSender.Length > 0
        && MailDomains.Count > 0
        && GraphEndpoint.Length > 0
        && GraphScope.Length > 0;

    public bool TeamsReady =>
        Configured
        && TeamsHosts.Count > 0
        && FlowScope.Length > 0;

    public static NotifierOptions FromConfiguration(
        IConfiguration configuration)
    {
        return new NotifierOptions(
            Origin(configuration["Notifier:ConsoleUrl"]),
            Sender(configuration["Notifier:MailSender"]),
            List(configuration["Notifier:AllowedMailDomains"]),
            List(configuration["Notifier:TeamsHosts"]),
            Origin(configuration["Notifier:GraphEndpoint"]),
            Scope(configuration["Notifier:GraphScope"]),
            Scope(configuration["Notifier:FlowScope"]));
    }

    internal static string Origin(string? value)
    {
        return Uri.TryCreate(value?.Trim(), UriKind.Absolute, out Uri? uri)
            && uri.Scheme == Uri.UriSchemeHttps
            && uri.IsDefaultPort
            && string.IsNullOrEmpty(uri.UserInfo)
            && string.IsNullOrEmpty(uri.Query)
            && string.IsNullOrEmpty(uri.Fragment)
            && (uri.AbsolutePath == "/" || uri.AbsolutePath.Length == 0)
                ? uri.GetLeftPart(UriPartial.Authority) + "/"
                : string.Empty;
    }

    internal static string Sender(string? value)
    {
        string text = (value ?? string.Empty).Trim();
        return text.Length is > 0 and <= 254
            && MailAddress.TryCreate(text, out MailAddress? parsed)
            && string.Equals(
                parsed.Address,
                text,
                StringComparison.OrdinalIgnoreCase)
            && string.IsNullOrEmpty(parsed.DisplayName)
                ? text.ToLowerInvariant()
                : string.Empty;
    }

    internal static string Scope(string? value)
    {
        string text = (value ?? string.Empty).Trim();
        return text.Length is > 0 and <= 200
            && text.EndsWith("/.default", StringComparison.Ordinal)
            && text.All(character => character > ' ' && character < '\u007f')
                ? text
                : string.Empty;
    }

    internal static string[] List(string? value)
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

public static class NotifierContainers
{
    public const string Proposals = "augur-proposals";
    public const string Approvals = "augur-approvals";
    public const string Outcomes = "augur-outcomes";
    public const string Routes = "augur-routes";
    public const string Notifications = "augur-notifications";
}

public static class NotifierLimits
{
    // Proposals live for a day, so two days covers what can still matter.
    public static readonly TimeSpan Lookback = TimeSpan.FromHours(48);

    // A failed send is tried again no sooner than this.
    public static readonly TimeSpan RetryAfterFailure =
        TimeSpan.FromMinutes(15);

    // Nobody is flooded: a destination gets at most this many messages of
    // one kind in a day, and at most DestinationDailyLimit of all kinds and
    // tests together, whatever else happens.
    public const int DailyLimit = 24;

    public const int DestinationDailyLimit = 48;

    public const int ProposalLimit = 200;

    // The reserved route key of the platform team. It is told about work that
    // no team owns and about messages that could not be delivered.
    public const string OperatorsRoute = "operators";
}
