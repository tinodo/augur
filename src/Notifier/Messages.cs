using System.Globalization;

namespace Augur.Notifier;

// One message, as plain words. It says how many things need attention and
// where to look, and nothing about the resources, because who may see those is
// decided in the console, after sign-in.
public sealed record NotificationMessage(
    string Kind,
    string Subject,
    string Text,
    string Url)
{
    // The words of the message, and the closing note that says it only points
    // to the console. A channel that can show them apart does.
    public (string Body, string Footer) Split()
    {
        int cut = Text.LastIndexOf("\n\n", StringComparison.Ordinal);
        return cut < 0
            ? (Text, string.Empty)
            : (Text[..cut], Text[(cut + 2)..]);
    }
}

public static class MessageKinds
{
    public const string Digest = "digest";
    public const string Escalation = "escalation";
    public const string Expiry = "expiry";
    public const string Outcome = "outcome";
    public const string Unowned = "unowned";
    public const string Failure = "failure";
    public const string Test = "test";

    // Not a message: the key of a destination's count for the day.
    public const string Budget = "budget";
}

public static class Messages
{
    private const string Footer =
        "This message only points to the console. Nothing is approved or " +
        "changed by reading it. Approving needs your own sign-in, and Azure " +
        "must agree that you may make the change.";

    public static NotificationMessage Digest(
        NotifierOptions options,
        string routeName,
        int count,
        TimeSpan oldest)
    {
        return new NotificationMessage(
            MessageKinds.Digest,
            $"Augur: {Many(count, "monitoring change waits", "monitoring changes wait")} for approval ({routeName})",
            $"{Many(count, "monitoring change waits", "monitoring changes wait")} for " +
            $"approval for {routeName}. The oldest was proposed " +
            $"{Age(oldest)} ago. A proposal that is not decided in time " +
            "expires and creates nothing.\n\n" + Footer,
            Link(options, "approvals"));
    }

    public static NotificationMessage Escalation(
        NotifierOptions options,
        string routeName,
        int count,
        TimeSpan waited)
    {
        return new NotificationMessage(
            MessageKinds.Escalation,
            $"Augur: approval for {routeName} is overdue",
            $"{Many(count, "monitoring change has", "monitoring changes have")} " +
            $"waited more than {Age(waited)} for {routeName} and nobody " +
            "has decided. You are told because you are the backup for this " +
            "team.\n\n" + Footer,
            Link(options, "approvals"));
    }

    public static NotificationMessage Expiry(
        NotifierOptions options,
        string routeName,
        int count)
    {
        return new NotificationMessage(
            MessageKinds.Expiry,
            $"Augur: {Many(count, "proposal", "proposals")} for {routeName} expired",
            $"{Many(count, "monitoring change", "monitoring changes")} for " +
            $"{routeName} expired without a decision. Nothing was changed in " +
            "Azure. Augur proposes it again if it still applies.\n\n" +
            Footer,
            Link(options, "approvals"));
    }

    public static NotificationMessage Outcome(
        NotifierOptions options,
        string routeName,
        int applied,
        int failed,
        int refused)
    {
        var parts = new List<string>();
        if (applied > 0)
        {
            parts.Add($"{applied.ToString(CultureInfo.InvariantCulture)} applied");
        }

        if (failed > 0)
        {
            parts.Add($"{failed.ToString(CultureInfo.InvariantCulture)} failed");
        }

        if (refused > 0)
        {
            parts.Add($"{refused.ToString(CultureInfo.InvariantCulture)} not applied");
        }

        string summary = string.Join(", ", parts);
        return new NotificationMessage(
            MessageKinds.Outcome,
            $"Augur: approved changes for {routeName}: {summary}",
            $"Approved changes for {routeName} were carried out: {summary}. " +
            "The console shows what each one was.\n\n" + Footer,
            Link(options, "approvals"));
    }

    public static NotificationMessage Unowned(
        NotifierOptions options,
        int count)
    {
        return new NotificationMessage(
            MessageKinds.Unowned,
            $"Augur: {Many(count, "proposal has", "proposals have")} no responsible team",
            $"{Many(count, "monitoring change has", "monitoring changes have")} " +
            "no responsible team, so only an operator can approve it. " +
            "Declare which team owns the resource, or approve it yourself.\n\n" +
            Footer,
            Link(options, "approvals"));
    }

    public static NotificationMessage Failure(
        NotifierOptions options,
        string routeName,
        string destination,
        string detail)
    {
        return new NotificationMessage(
            MessageKinds.Failure,
            $"Augur: a message to {routeName} could not be delivered",
            $"A message to the destination '{destination}' of {routeName} " +
            $"was not delivered: {detail} Check the destination in the " +
            "console, under Teams.\n\n" + Footer,
            Link(options, "teams"));
    }

    public static NotificationMessage Test(
        NotifierOptions options,
        string routeName)
    {
        return new NotificationMessage(
            MessageKinds.Test,
            $"Augur: test message for {routeName}",
            $"An operator asked Augur to send a test message to a " +
            $"destination of {routeName}. If you can read this, the " +
            "destination works.\n\n" + Footer,
            options.ConsoleUrl);
    }

    // The console address is checked when the settings are read (https, no
    // user, no query, no fragment). A message adds one fixed view name to it
    // and nothing else, so the link never leaves the console.
    private static string Link(NotifierOptions options, string view)
    {
        return options.ConsoleUrl + "?view=" + view;
    }

    private static string Many(int count, string one, string many)
    {
        return count == 1
            ? $"1 {one}"
            : $"{count.ToString(CultureInfo.InvariantCulture)} {many}";
    }

    private static string Age(TimeSpan span)
    {
        if (span.TotalHours >= 48)
        {
            return $"{(int)span.TotalDays} days";
        }

        if (span.TotalHours >= 2)
        {
            return $"{(int)span.TotalHours} hours";
        }

        return $"{Math.Max(1, (int)span.TotalMinutes)} minutes";
    }
}
