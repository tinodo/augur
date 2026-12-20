using System.Globalization;
using System.Text.RegularExpressions;

namespace Augur.OperatorConsole;

// What the owner has allowed Augur to watch and spend, and who may decide,
// set by the deployment and never by a request.
public sealed record AutopilotOptions(
    string RulesResourceGroupId,
    IReadOnlyList<string> EnrolledResourceGroupIds,
    long RuleAllowanceMicrosUsd,
    IReadOnlyCollection<string>? Approvers = null,
    DestinationRules? Destinations = null,
    string? NotifierPrincipalId = null)
{
    public const long DefaultAllowanceMicrosUsd = 5_000_000;

    // Being allowed to open the console is not being allowed to approve in
    // it: only these Entra object ids can approve, retry or ask for a check.
    // Empty means nobody can, which keeps the console read-only.
    public IReadOnlySet<string> ApproverObjectIds { get; } =
        Normalize(Approvers);

    public bool IsApprover(string? objectId)
    {
        return Guid.TryParse(objectId, out Guid parsed)
            && ApproverObjectIds.Contains(
                parsed.ToString("D", CultureInfo.InvariantCulture));
    }

    public static AutopilotOptions FromSettings(
        string? rulesResourceGroupId,
        string? enrolledResourceGroupIds,
        string? allowanceMicrosUsd,
        string? approverObjectIds = null,
        string? mailDomains = null,
        string? teamsHosts = null,
        string? notifierPrincipalId = null,
        string? admittedObjectIds = null)
    {
        string[] enrolled = (enrolledResourceGroupIds ?? string.Empty)
            .Split(
                ',',
                StringSplitOptions.RemoveEmptyEntries
                    | StringSplitOptions.TrimEntries)
            .Where(ArmIds.IsResourceGroupId)
            .ToArray();
        string rules = ArmIds.IsResourceGroupId(
            rulesResourceGroupId ?? string.Empty)
            ? rulesResourceGroupId!.Trim()
            : string.Empty;
        long allowance = long.TryParse(
                allowanceMicrosUsd,
                NumberStyles.None,
                CultureInfo.InvariantCulture,
                out long parsed)
            && parsed is >= 0 and <= 1_000_000_000
            ? parsed
            : DefaultAllowanceMicrosUsd;
        return new AutopilotOptions(
            rules,
            enrolled,
            allowance,
            (approverObjectIds ?? string.Empty).Split(
                ',',
                StringSplitOptions.RemoveEmptyEntries
                    | StringSplitOptions.TrimEntries),
            DestinationRules.FromSettings(
                mailDomains,
                teamsHosts,
                admittedObjectIds),
            Guid.TryParse(notifierPrincipalId, out Guid notifier)
                ? notifier.ToString("D", CultureInfo.InvariantCulture)
                : null);
    }

    private static HashSet<string> Normalize(
        IReadOnlyCollection<string>? values)
    {
        var normalized = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (string value in values ?? [])
        {
            if (Guid.TryParse(value, out Guid parsed))
            {
                normalized.Add(
                    parsed.ToString("D", CultureInfo.InvariantCulture));
            }
        }

        return normalized;
    }

    public bool Configured =>
        RulesResourceGroupId.Length > 0
        && EnrolledResourceGroupIds.Count > 0;
}

public static class ArmIds
{
    private static readonly Regex ResourceGroup =
        new(
            "^/subscriptions/[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-" +
            "[0-9a-fA-F]{12}/resourceGroups/" +
            "[A-Za-z0-9][A-Za-z0-9._()-]{0,89}$",
            RegexOptions.CultureInvariant);

    private static readonly Regex Resource =
        new(
            "^/subscriptions/[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-" +
            "[0-9a-fA-F]{12}/resourceGroups/" +
            "[A-Za-z0-9][A-Za-z0-9._()-]{0,89}/providers/" +
            "[A-Za-z][A-Za-z0-9.-]*(/[A-Za-z][A-Za-z0-9]*" +
            "/[A-Za-z0-9][A-Za-z0-9._()-]{0,179})+$",
            RegexOptions.CultureInvariant);

    public static bool IsResourceGroupId(string value)
    {
        return ResourceGroup.IsMatch(value.Trim());
    }

    public static bool IsResourceId(string value)
    {
        return value.Length <= 2_048 && Resource.IsMatch(value);
    }

    public static bool Same(string left, string right)
    {
        return string.Equals(
            left.TrimEnd('/'),
            right.TrimEnd('/'),
            StringComparison.OrdinalIgnoreCase);
    }

    public static string GroupOf(string resourceId)
    {
        return "/" + string.Join('/', resourceId[1..].Split('/').Take(4));
    }

    public static string GroupNameOf(string resourceId)
    {
        return resourceId[1..].Split('/')[3];
    }

    public static string NameOf(string resourceId)
    {
        return resourceId[(resourceId.LastIndexOf('/') + 1)..];
    }

    // Microsoft.Storage/storageAccounts, including nested types.
    public static string TypeOf(string resourceId)
    {
        string[] segments = resourceId[1..].Split('/');
        var types = new List<string>();
        for (int index = 6; index < segments.Length; index += 2)
        {
            types.Add(segments[index]);
        }

        return $"{segments[5]}/{string.Join('/', types)}";
    }
}
