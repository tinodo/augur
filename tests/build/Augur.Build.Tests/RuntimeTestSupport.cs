using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Options;

namespace Augur.Build.Tests;

internal sealed class FixedTimeProvider(
    DateTimeOffset utcNow) : TimeProvider
{
    public override DateTimeOffset GetUtcNow()
    {
        return utcNow;
    }
}

internal sealed class MemoryScopeStore(
    ReadOnlyMemory<byte>? value = null)
    : Augur.ScopeController.IScopeRecordStore
{
    public Task<ReadOnlyMemory<byte>?> GetAsync(
        string scopeId,
        CancellationToken cancellationToken)
    {
        return Task.FromResult(value);
    }
}

internal static class RuntimeJson
{
    public static byte[] Serialize(object value)
    {
        return JsonSerializer.SerializeToUtf8Bytes(
            value,
            new JsonSerializerOptions(JsonSerializerDefaults.Web));
    }

    public static JsonElement Element(object value)
    {
        return JsonDocument.Parse(Serialize(value))
            .RootElement
            .Clone();
    }

    public static string Hash(JsonElement element)
    {
        using var buffer = new MemoryStream();
        using (var writer = new Utf8JsonWriter(buffer))
        {
            WriteCanonical(writer, element);
        }

        return Convert.ToHexString(
            SHA256.HashData(buffer.ToArray())).ToLowerInvariant();
    }

    public static string Hash(string value)
    {
        return Convert.ToHexString(
            SHA256.HashData(Encoding.UTF8.GetBytes(value)))
            .ToLowerInvariant();
    }

    private static void WriteCanonical(
        Utf8JsonWriter writer,
        JsonElement value)
    {
        switch (value.ValueKind)
        {
            case JsonValueKind.Object:
                writer.WriteStartObject();
                foreach (JsonProperty property in value
                    .EnumerateObject()
                    .OrderBy(
                        property => property.Name,
                        StringComparer.Ordinal))
                {
                    writer.WritePropertyName(property.Name);
                    WriteCanonical(writer, property.Value);
                }
                writer.WriteEndObject();
                break;
            case JsonValueKind.Array:
                writer.WriteStartArray();
                foreach (JsonElement item in value.EnumerateArray())
                {
                    WriteCanonical(writer, item);
                }
                writer.WriteEndArray();
                break;
            default:
                value.WriteTo(writer);
                break;
        }
    }

    public static IOptions<T> Options<T>(T value)
        where T : class
    {
        return Microsoft.Extensions.Options.Options.Create(value);
    }
}

internal static class RuntimeFixtures
{
    public const string SubscriptionId =
        "11111111" + "-1111-1111-1111-" + "111111111111";

    public static string ResourceId =>
        $"/subscriptions/{SubscriptionId}" +
        "/resourceGroups/rg-augur/providers/" +
        "Microsoft.Storage/storageAccounts/storage-one";

    public static string ResourceGroupId =>
        $"/subscriptions/{SubscriptionId}" +
        "/resourceGroups/rg-augur";

    public static string HeraldChangedEvent()
    {
        return JsonSerializer.Serialize(
            new
            {
                specversion = "1.0",
                id = "event-0001",
                source = $"urn:herald:subscription:{SubscriptionId}",
                type = "feed.resource.changed.v2",
                subject = ResourceId,
                time = "2026-12-18T22:01:00Z",
                datacontenttype = "application/json",
                data = new
                {
                    subscriptionId = SubscriptionId,
                    resourceType =
                        "Microsoft.Storage/storageAccounts",
                    operation = "write",
                    outcome = "Succeeded",
                    occurredAt = "2026-12-18T22:00:00Z",
                    observedAt = "2026-12-18T22:01:00Z",
                },
            });
    }

    public static string HeraldDeletedEvent()
    {
        return JsonSerializer.Serialize(
            new
            {
                specversion = "1.0",
                id = "event-0002",
                source = $"urn:herald:subscription:{SubscriptionId}",
                type = "feed.resource.deleted.v2",
                subject = ResourceId,
                time = "2026-12-18T22:01:00Z",
                datacontenttype = "application/json",
                data = new
                {
                    subscriptionId = SubscriptionId,
                    resourceType =
                        "Microsoft.Storage/storageAccounts",
                    operation = "delete",
                    outcome = "Succeeded",
                    occurredAt = "2026-12-18T22:00:00Z",
                    observedAt = "2026-12-18T22:01:00Z",
                },
            });
    }

    public static byte[] ScopeDocument(
        string scopeId = "scope-fixture",
        bool enabled = true)
    {
        return RuntimeJson.Serialize(
            new
            {
                schemaVersion = 1,
                kind = "scope",
                id = scopeId,
                generation = 8,
                scopeClass = "resource",
                enabled,
                target = new
                {
                    resourceId = "resource:fixture",
                    incarnation = "incarnation:fixture",
                    azureResourceId = ResourceId,
                },
                alertResourceGroupId = ResourceGroupId,
                alertLocation = "global",
                allowedOperations = new[] { "upsert", "cleanup" },
                expiresAt = "2026-12-18T23:00:00Z",
            });
    }
}
