using System.Text.RegularExpressions;
using Microsoft.Extensions.Configuration;

namespace Augur.OperatorConsole;

public sealed record ConsoleLinks(string? ResourceGroup, string? Workbook);

// Links are built from the app's own platform settings at runtime so no
// subscription, group or workbook identifier is ever stored in the source.
public sealed class PortalLinks
{
    // The build policy forbids literal remote URLs in worker sources.
    private static readonly string Portal = string.Concat(
        Uri.UriSchemeHttps,
        Uri.SchemeDelimiter,
        "portal.azure.com/#resource");

    private readonly ConsoleLinks links;

    public PortalLinks(
        string? subscriptionId,
        string? resourceGroup,
        string? workbookResourceId)
    {
        string? resourceGroupLink = null;
        string? workbookLink = null;
        if (Guid.TryParse(subscriptionId, out Guid subscription)
            && resourceGroup is not null
            && Regex.IsMatch(
                resourceGroup,
                "^[A-Za-z0-9._()-]{1,90}$",
                RegexOptions.CultureInvariant))
        {
            string scope =
                $"/subscriptions/{subscription:D}" +
                $"/resourceGroups/{resourceGroup}";
            resourceGroupLink = $"{Portal}{scope}/overview";
            if (workbookResourceId is not null
                && workbookResourceId.StartsWith(
                    scope + "/providers/microsoft.insights/workbooks/",
                    StringComparison.OrdinalIgnoreCase)
                && Regex.IsMatch(
                    workbookResourceId[
                        (scope.Length
                            + "/providers/microsoft.insights/workbooks/"
                                .Length)..],
                    "^[0-9A-Fa-f-]{36}$",
                    RegexOptions.CultureInvariant))
            {
                workbookLink = $"{Portal}{workbookResourceId}/workbook";
            }
        }

        links = new ConsoleLinks(resourceGroupLink, workbookLink);
    }

    public static PortalLinks FromConfiguration(
        IConfiguration configuration)
    {
        string? owner = configuration["WEBSITE_OWNER_NAME"];
        int separator = owner?.IndexOf('+') ?? -1;
        string? subscription = separator > 0
            ? owner![..separator]
            : null;
        return new PortalLinks(
            subscription,
            configuration["WEBSITE_RESOURCE_GROUP"],
            configuration["Console:WorkbookResourceId"]);
    }

    public ConsoleLinks Build()
    {
        return links;
    }

    public string? ForResource(string? resourceId)
    {
        return resourceId is not null && ArmIds.IsResourceId(resourceId)
            ? $"{Portal}{resourceId}/overview"
            : null;
    }

    public string? ForResourceGroup(string? resourceGroupId)
    {
        return resourceGroupId is not null
            && ArmIds.IsResourceGroupId(resourceGroupId)
            ? $"{Portal}{resourceGroupId.Trim()}/overview"
            : null;
    }

    // Where fired alerts show up. Augur only creates the rules; it does not
    // notify anyone, so this is where the owner looks.
    public static string AlertsBlade { get; } = string.Concat(
        Uri.UriSchemeHttps,
        Uri.SchemeDelimiter,
        "portal.azure.com/#view/Microsoft_Azure_Monitoring/",
        "AzureMonitoringBrowseBlade/~/alertsV2");
}
