using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Augur.Registrar;

public static class CanonicalJson
{
    private static readonly JsonSerializerOptions SerializerOptions =
        new(JsonSerializerDefaults.Web);

    public static string Hash(string value)
    {
        return Convert.ToHexString(
            SHA256.HashData(Encoding.UTF8.GetBytes(value)))
            .ToLowerInvariant();
    }

    public static string HashObject<T>(T value)
    {
        string json = JsonSerializer.Serialize(
            value,
            SerializerOptions);
        using JsonDocument document = JsonDocument.Parse(json);
        return HashElement(document.RootElement);
    }

    public static string HashObjectWithout<T>(
        T value,
        string omittedProperty)
    {
        string json = JsonSerializer.Serialize(
            value,
            SerializerOptions);
        using JsonDocument document = JsonDocument.Parse(json);
        using var buffer = new MemoryStream();
        using (var writer = new Utf8JsonWriter(buffer))
        {
            writer.WriteStartObject();
            foreach (JsonProperty property in document
                .RootElement
                .EnumerateObject()
                .Where(
                    property => property.Name != omittedProperty)
                .OrderBy(
                    property => property.Name,
                    StringComparer.Ordinal))
            {
                writer.WritePropertyName(property.Name);
                Write(writer, property.Value);
            }
            writer.WriteEndObject();
        }

        return Convert.ToHexString(
            SHA256.HashData(buffer.ToArray())).ToLowerInvariant();
    }

    public static string HashElement(JsonElement value)
    {
        using var buffer = new MemoryStream();
        using (var writer = new Utf8JsonWriter(buffer))
        {
            Write(writer, value);
        }

        return Convert.ToHexString(
            SHA256.HashData(buffer.ToArray())).ToLowerInvariant();
    }

    public static byte[] Serialize<T>(T value)
    {
        return JsonSerializer.SerializeToUtf8Bytes(
            value,
            SerializerOptions);
    }

    private static void Write(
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
                    Write(writer, property.Value);
                }
                writer.WriteEndObject();
                break;
            case JsonValueKind.Array:
                writer.WriteStartArray();
                foreach (JsonElement item in value.EnumerateArray())
                {
                    Write(writer, item);
                }
                writer.WriteEndArray();
                break;
            default:
                value.WriteTo(writer);
                break;
        }
    }
}
