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
        GenericResource resource = client.GetGenericResource(identifier);
        try
        {
            await resource.DeleteAsync(
                WaitUntil.Completed,
                cancellationToken);
        }
        catch (RequestFailedException exception)
            when (exception.Status == 404)
        {
            // Replayed cleanup is successful when the alert is absent.
        }

        return identifier.ToString();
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
