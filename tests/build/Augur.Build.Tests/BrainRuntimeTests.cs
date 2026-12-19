using System.Text.Json;
using Augur.Brain;
using Xunit;

namespace Augur.Build.Tests;

public sealed class BrainRuntimeTests
{
    [Fact]
    public void ChangedEventCreatesOnlyAConservativeCandidate()
    {
        HeraldParseResult result = new HeraldEventParser().Parse(
            RuntimeFixtures.HeraldChangedEvent());

        Assert.True(result.IsValid, result.RejectionReason);
        Assert.NotNull(result.Candidate);
        Assert.Equal("upsert", result.Candidate.ProposedOperation);
        Assert.Equal(
            RuntimeFixtures.ResourceId,
            result.Candidate.AzureResourceId);
        Assert.Equal(
            "resource_change_event",
            result.Candidate.SourceEventType
                == "feed.resource.changed.v2"
                ? "resource_change_event"
                : string.Empty);

        string serialized = JsonSerializer.Serialize(
            result.Candidate);
        Assert.DoesNotContain(
            "threshold",
            serialized,
            StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(
            "alert_kind",
            serialized,
            StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void DeletedEventCreatesCleanupCandidateWithoutThresholds()
    {
        HeraldParseResult result = new HeraldEventParser().Parse(
            RuntimeFixtures.HeraldDeletedEvent());

        Assert.True(result.IsValid, result.RejectionReason);
        Assert.Equal(
            "cleanup",
            result.Candidate!.ProposedOperation);
        Assert.Equal(
            "feed.resource.deleted.v2",
            result.Candidate.SourceEventType);
    }

    [Theory]
    [InlineData("not-json")]
    [InlineData("""{"type":"feed.unknown.v2"}""")]
    public void UnknownOrMalformedEventsAreRejected(string eventJson)
    {
        HeraldParseResult result =
            new HeraldEventParser().Parse(eventJson);

        Assert.False(result.IsValid);
        Assert.Null(result.Candidate);
        Assert.NotEmpty(result.RejectionReason!);
    }

    [Fact]
    public void AdditionalEnvelopeFieldsAreRejected()
    {
        using JsonDocument document = JsonDocument.Parse(
            RuntimeFixtures.HeraldChangedEvent());
        var payload = new Dictionary<string, object?>();
        foreach (JsonProperty property in document
            .RootElement
            .EnumerateObject())
        {
            payload[property.Name] =
                JsonSerializer.Deserialize<object>(
                    property.Value.GetRawText());
        }
        payload["recommendedThreshold"] = 90;

        HeraldParseResult result = new HeraldEventParser().Parse(
            JsonSerializer.Serialize(payload));

        Assert.False(result.IsValid);
    }

    [Fact]
    public void CanonicalSubscriptionEventIsAcceptedAsControlOnly()
    {
        string connectedAt = "2026-12-18T22:01:00Z";
        string eventId =
            "subscription-" +
            RuntimeJson.Hash(
                $"{RuntimeFixtures.SubscriptionId}|1|{connectedAt}")[..32];
        string json = JsonSerializer.Serialize(
            new
            {
                specversion = "1.0",
                id = eventId,
                source =
                    $"urn:herald:subscription:{RuntimeFixtures.SubscriptionId}",
                type = "feed.subscription.connected.v2",
                time = connectedAt,
                datacontenttype = "application/json",
                data = new
                {
                    subscriptionId = RuntimeFixtures.SubscriptionId,
                    connectionGeneration = 1,
                    connectedAt,
                },
            });

        HeraldParseResult result =
            new HeraldEventParser().Parse(json);

        Assert.True(result.IsValid, result.RejectionReason);
        Assert.Null(result.Candidate);
    }

    [Fact]
    public void ResourceTypeMustMatchCanonicalArmSubject()
    {
        string json = RuntimeFixtures.HeraldChangedEvent()
            .Replace(
                "\"resourceType\":\"" +
                "Microsoft.Storage/storageAccounts\"",
                "\"resourceType\":\"Microsoft.Web/sites\"",
                StringComparison.Ordinal);

        HeraldParseResult result =
            new HeraldEventParser().Parse(json);

        Assert.False(result.IsValid);
    }
}
