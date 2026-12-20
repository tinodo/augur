using System.Text.Json;
using Azure;
using Azure.Core;
using Azure.ResourceManager;
using Azure.ResourceManager.Resources;

namespace Augur.Hands;

public interface IMetricAlertClient
{
    Task<string> UpsertAsync(
        RuleOperation operation,
        ExecutionScope scope,
        MetricAlertPlan plan,
        string alertRuleName,
        CancellationToken cancellationToken);

    Task<string> DeleteAsync(
        RuleOperation operation,
        ExecutionScope scope,
        string alertRuleName,
        CancellationToken cancellationToken);
}

public sealed class AzureMetricAlertClient(
    TokenCredential credential) : IMetricAlertClient
{
    private const string NamePrefix = "augur-";

    private static readonly ResourceType MetricAlertType =
        new("Microsoft.Insights/metricAlerts");

    public async Task<string> UpsertAsync(
        RuleOperation operation,
        ExecutionScope scope,
        MetricAlertPlan plan,
        string alertRuleName,
        CancellationToken cancellationToken)
    {
        ArmClient client = CreateClient(scope.AlertResourceGroupId);
        ResourceIdentifier identifier = AlertIdentifier(
            scope.AlertResourceGroupId,
            alertRuleName);
        string targetKey = TargetKeyOf(alertRuleName);

        GenericResource? existing = await TryGetAsync(
            client,
            identifier,
            cancellationToken);
        if (existing is not null
            && !RuleMarkers.IsOwned(existing.Data.Tags, targetKey))
        {
            throw new RuleNotOwnedException(
                "A rule with this name exists and was not created by Augur.");
        }

        // Even a rule Augur made is only replaced while it watches the same
        // resource, so one resource's approval can never rewrite another's.
        if (existing is not null
            && !WatchesOnly(existing, plan.AzureResourceId))
        {
            throw new RuleNotOwnedException(
                "The rule with this name watches a different resource.");
        }

        var data = new GenericResourceData(
            new AzureLocation(scope.AlertLocation))
        {
            Properties = BinaryData.FromObjectAsJson(
                CreateProperties(operation, plan),
                new JsonSerializerOptions
                {
                    PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
                }),
        };
        data.Tags[RuleMarkers.Managed] = "true";
        data.Tags[RuleMarkers.Target] = targetKey;
        data.Tags[RuleMarkers.Operation] = operation.Id;
        data.Tags[RuleMarkers.Plan] = plan.ContentHash[..32];

        ArmOperation<GenericResource> result =
            await client.GetGenericResources().CreateOrUpdateAsync(
                WaitUntil.Completed,
                identifier,
                data,
                cancellationToken);
        return result.Value.Id.ToString();
    }

    public async Task<string> DeleteAsync(
        RuleOperation operation,
        ExecutionScope scope,
        string alertRuleName,
        CancellationToken cancellationToken)
    {
        ArmClient client = CreateClient(scope.AlertResourceGroupId);
        ResourceIdentifier identifier = AlertIdentifier(
            scope.AlertResourceGroupId,
            alertRuleName);

        GenericResource? existing = await TryGetAsync(
            client,
            identifier,
            cancellationToken);
        if (existing is null)
        {
            // Replayed cleanup is successful when the alert is absent.
            return identifier.ToString();
        }

        if (!RuleMarkers.IsOwned(
            existing.Data.Tags,
            TargetKeyOf(alertRuleName)))
        {
            throw new RuleNotOwnedException(
                "The rule was not created by Augur and is left alone.");
        }

        // The absence that was proven is the resource this rule watches; a
        // rule that watches anything else is never deleted on its account.
        if (!WatchesOnly(existing, scope.AzureResourceId))
        {
            throw new RuleNotOwnedException(
                "The rule watches a different resource and is left alone.");
        }

        try
        {
            await existing.DeleteAsync(
                WaitUntil.Completed,
                cancellationToken);
        }
        catch (RequestFailedException exception)
            when (exception.Status == 404)
        {
            // Deleted between the read and the delete.
        }

        return identifier.ToString();
    }

    private static bool WatchesOnly(
        GenericResource rule,
        string azureResourceId)
    {
        try
        {
            if (rule.Data.Properties is null)
            {
                return false;
            }

            using JsonDocument document =
                JsonDocument.Parse(rule.Data.Properties);
            return document.RootElement.TryGetProperty(
                    "scopes",
                    out JsonElement scopes)
                && scopes.ValueKind == JsonValueKind.Array
                && scopes.GetArrayLength() == 1
                && scopes[0].ValueKind == JsonValueKind.String
                && string.Equals(
                    scopes[0].GetString(),
                    azureResourceId,
                    StringComparison.OrdinalIgnoreCase);
        }
        catch (JsonException)
        {
            return false;
        }
    }

    private static string TargetKeyOf(string alertRuleName)
    {
        return alertRuleName.StartsWith(
            NamePrefix,
            StringComparison.Ordinal)
            ? alertRuleName[NamePrefix.Length..]
            : alertRuleName;
    }

    private static async Task<GenericResource?> TryGetAsync(
        ArmClient client,
        ResourceIdentifier identifier,
        CancellationToken cancellationToken)
    {
        try
        {
            return (await client
                .GetGenericResource(identifier)
                .GetAsync(cancellationToken)).Value;
        }
        catch (RequestFailedException exception)
            when (exception.Status == 404)
        {
            return null;
        }
    }

    private ArmClient CreateClient(string resourceGroupId)
    {
        string[] segments = resourceGroupId[1..].Split('/');
        var options = new ArmClientOptions();
        options.SetApiVersion(
            MetricAlertType,
            "2018-03-01");
        return new ArmClient(
            credential,
            segments[1],
            options);
    }

    private static ResourceIdentifier AlertIdentifier(
        string resourceGroupId,
        string alertRuleName)
    {
        return new ResourceIdentifier(
            $"{resourceGroupId}/providers/" +
            $"Microsoft.Insights/metricAlerts/{alertRuleName}");
    }

    private static Dictionary<string, object?> CreateProperties(
        RuleOperation operation,
        MetricAlertPlan plan)
    {
        var criterion = new Dictionary<string, object?>
        {
            ["criterionType"] = "StaticThresholdCriterion",
            ["name"] = "metric-1",
            ["metricName"] = plan.MetricName,
            ["metricNamespace"] = plan.MetricNamespace,
            ["operator"] = plan.Operator,
            ["timeAggregation"] = plan.TimeAggregation,
            ["threshold"] = plan.Value,
        };
        var criteria = new Dictionary<string, object?>
        {
            ["odata.type"] =
                "Microsoft.Azure.Monitor." +
                "SingleResourceMultipleMetricCriteria",
            ["allOf"] = new[] { criterion },
        };
        return new Dictionary<string, object?>
        {
            ["description"] =
                $"Approved Augur operation {operation.Id}",
            ["severity"] = plan.Severity,
            ["enabled"] = plan.Enabled,
            ["scopes"] = new[] { plan.AzureResourceId },
            ["evaluationFrequency"] = plan.EvaluationFrequency,
            ["windowSize"] = plan.WindowSize,
            ["criteria"] = criteria,
            ["actions"] = Array.Empty<object>(),
        };
    }
}
