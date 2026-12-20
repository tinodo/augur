using System.Globalization;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Configuration;

namespace Augur.Brain;

// Everything the assessment path may touch comes from the deployment. A
// message or a model answer can never widen it.
public sealed record BrainOptions(
    string ArmEndpoint,
    string ArmScope,
    string ModelEndpoint,
    string ModelScope,
    string ModelDeployment,
    string ModelApiVersion,
    int ModelCallsPerDay,
    IReadOnlyList<string> EnrolledResourceGroupIds,
    string RulesResourceGroupId,
    int ProposalHours,
    string KnowledgeEpoch,
    string DecisionsBlobServiceUri)
{
    public const int DefaultModelCallsPerDay = 60;
    public const int MaximumModelCallsPerDay = 500;
    public const int MaximumProposalHours = 24;

    public bool Configured =>
        ArmEndpoint.Length > 0
        && ArmScope.Length > 0
        && ModelEndpoint.Length > 0
        && ModelScope.Length > 0
        && ModelDeployment.Length > 0
        && ModelApiVersion.Length > 0
        && RulesResourceGroupId.Length > 0
        && DecisionsBlobServiceUri.Length > 0
        && EnrolledResourceGroupIds.Count > 0;

    public static BrainOptions FromConfiguration(
        IConfiguration configuration)
    {
        string[] enrolled = (configuration["Brain:EnrolledResourceGroupIds"]
                ?? string.Empty)
            .Split(
                ',',
                StringSplitOptions.RemoveEmptyEntries
                    | StringSplitOptions.TrimEntries)
            .Where(ArmIdentifiers.IsResourceGroupId)
            .ToArray();
        string rules = configuration["Brain:RulesResourceGroupId"]
            ?? string.Empty;
        return new BrainOptions(
            Endpoint(
                configuration["Brain:ArmEndpoint"],
                ".azure.com",
                ".usgovcloudapi.net",
                ".chinacloudapi.cn"),
            Scope(configuration["Brain:ArmScope"]),
            Endpoint(
                configuration["Brain:ModelEndpoint"],
                ".cognitiveservices.azure.com",
                ".openai.azure.com",
                ".cognitiveservices.azure.us"),
            Scope(configuration["Brain:ModelScope"]),
            Name(configuration["Brain:ModelDeployment"]),
            ApiVersion(configuration["Brain:ModelApiVersion"]),
            Bounded(
                configuration["Brain:ModelCallsPerDay"],
                DefaultModelCallsPerDay,
                1,
                MaximumModelCallsPerDay),
            enrolled,
            ArmIdentifiers.IsResourceGroupId(rules) ? rules.Trim() : string.Empty,
            Bounded(
                configuration["Brain:ProposalHours"],
                MaximumProposalHours,
                1,
                MaximumProposalHours),
            Epoch(configuration["Brain:KnowledgeEpoch"]),
            BlobEndpoint(configuration["Brain:DecisionsBlobServiceUri"]));
    }

    // The same canonical-endpoint rule every worker applies to storage.
    public static string BlobEndpoint(string? value)
    {
        return Uri.TryCreate(value, UriKind.Absolute, out Uri? uri)
            && uri.Scheme == Uri.UriSchemeHttps
            && string.IsNullOrEmpty(uri.UserInfo)
            && uri.IsDefaultPort
            && uri.AbsolutePath == "/"
            && string.IsNullOrEmpty(uri.Query)
            && string.IsNullOrEmpty(uri.Fragment)
            && (uri.Host.EndsWith(
                    ".blob.core.windows.net",
                    StringComparison.OrdinalIgnoreCase)
                || uri.Host.EndsWith(
                    ".blob.core.usgovcloudapi.net",
                    StringComparison.OrdinalIgnoreCase)
                || uri.Host.EndsWith(
                    ".blob.core.chinacloudapi.cn",
                    StringComparison.OrdinalIgnoreCase))
            ? uri.GetLeftPart(UriPartial.Authority)
            : string.Empty;
    }

    public bool IsEnrolled(string azureResourceId)
    {
        string group = ArmIdentifiers.GroupOf(azureResourceId);
        return EnrolledResourceGroupIds.Any(
            enrolled => ArmIdentifiers.Same(enrolled, group));
    }

    private static string Endpoint(string? value, params string[] suffixes)
    {
        return Uri.TryCreate(value, UriKind.Absolute, out Uri? uri)
            && uri.Scheme == Uri.UriSchemeHttps
            && string.IsNullOrEmpty(uri.UserInfo)
            && uri.IsDefaultPort
            && uri.AbsolutePath == "/"
            && string.IsNullOrEmpty(uri.Query)
            && string.IsNullOrEmpty(uri.Fragment)
            && suffixes.Any(
                suffix => uri.Host.EndsWith(
                    suffix,
                    StringComparison.OrdinalIgnoreCase))
            ? uri.GetLeftPart(UriPartial.Authority)
            : string.Empty;
    }

    private static string Scope(string? value)
    {
        return Uri.TryCreate(value, UriKind.Absolute, out Uri? uri)
            && uri.Scheme == Uri.UriSchemeHttps
            && uri.AbsolutePath.EndsWith("/.default", StringComparison.Ordinal)
            ? value!
            : string.Empty;
    }

    private static string Name(string? value)
    {
        return value is not null
            && Regex.IsMatch(
                value,
                "^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$",
                RegexOptions.CultureInvariant)
            ? value
            : string.Empty;
    }

    private static string ApiVersion(string? value)
    {
        return value is not null
            && Regex.IsMatch(
                value,
                "^[0-9]{4}-[0-9]{2}-[0-9]{2}(-preview)?$",
                RegexOptions.CultureInvariant)
            ? value
            : string.Empty;
    }

    private static string Epoch(string? value)
    {
        return value is not null
            && Regex.IsMatch(
                value,
                "^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$",
                RegexOptions.CultureInvariant)
            ? value
            : "epoch:2";
    }

    private static int Bounded(
        string? value,
        int fallback,
        int minimum,
        int maximum)
    {
        return int.TryParse(
                value,
                NumberStyles.None,
                CultureInfo.InvariantCulture,
                out int parsed)
            && parsed >= minimum
            && parsed <= maximum
            ? parsed
            : fallback;
    }
}

public static class ArmIdentifiers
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

    public static string NameOf(string resourceId)
    {
        return resourceId[(resourceId.LastIndexOf('/') + 1)..];
    }
}
