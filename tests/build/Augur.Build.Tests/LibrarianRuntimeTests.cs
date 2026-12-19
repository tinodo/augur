using System.Text.Json;
using Augur.Librarian;
using Xunit;

namespace Augur.Build.Tests;

public sealed class LibrarianRuntimeTests
{
    [Fact]
    public void FactualProviderEvidenceIsAdmittedWithoutThresholds()
    {
        byte[] document = BuildEvidence();
        var parser = new ProviderEvidenceParser();

        bool valid = parser.TryParse(
            document,
            out ProviderEvidence? evidence);

        Assert.True(valid);
        Assert.Equal(
            "Microsoft.Storage/storageAccounts",
            evidence!.ResourceType);
        Assert.All(
            evidence.Signals,
            signal => Assert.NotNull(signal.Dimensions));
    }

    [Fact]
    public void ThresholdOrAlertMappingFieldsAreRejected()
    {
        byte[] evidence = BuildEvidence(
            extraProperty: ("recommendedThreshold", 80));
        bool valid = new ProviderEvidenceParser().TryParse(
            evidence,
            out ProviderEvidence? result);

        Assert.False(valid);
        Assert.Null(result);
    }

    [Fact]
    public void ContentHashMustBindExactEvidence()
    {
        string json = System.Text.Encoding.UTF8.GetString(
            BuildEvidence());
        using JsonDocument document = JsonDocument.Parse(json);
        var tampered = new Dictionary<string, object?>();
        foreach (JsonProperty property in document
            .RootElement
            .EnumerateObject())
        {
            tampered[property.Name] = property.Name == "provider"
                ? "tampered"
                : JsonSerializer.Deserialize<object>(
                    property.Value.GetRawText());
        }

        bool valid = new ProviderEvidenceParser().TryParse(
            RuntimeJson.Serialize(tampered),
            out ProviderEvidence? result);

        Assert.False(valid);
        Assert.Null(result);
    }

    private static byte[] BuildEvidence(
        (string Name, object Value)? extraProperty = null)
    {
        var unsignedDocument = new Dictionary<string, object?>
        {
            ["schemaVersion"] = 1,
            ["kind"] = "provider_evidence",
            ["id"] = "evidence-storage-requests",
            ["provider"] = "microsoft-azure",
            ["resourceType"] =
                "Microsoft.Storage/storageAccounts",
            ["signals"] = new[]
            {
                new
                {
                    name = "Transactions",
                    @namespace =
                        "Microsoft.Storage.storageAccounts",
                    unit = "Count",
                    dimensions = Array.Empty<object>(),
                },
            },
            ["provenance"] = "provider_metadata",
            ["sourceReference"] =
                "urn:provider-metadata:storage:fixture",
            ["limitations"] = new[] { "provider_metadata_only" },
            ["collectedAt"] = "2026-12-18T21:00:00Z",
            ["expiresAt"] = "2026-12-18T23:00:00Z",
        };
        if (extraProperty is { } extra)
        {
            unsignedDocument[extra.Name] = extra.Value;
        }

        JsonElement unsignedElement =
            RuntimeJson.Element(unsignedDocument);
        unsignedDocument["contentHash"] =
            RuntimeJson.Hash(unsignedElement);
        return RuntimeJson.Serialize(unsignedDocument);
    }
}
