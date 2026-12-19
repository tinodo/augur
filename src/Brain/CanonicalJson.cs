using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Augur.Brain;

internal static class CanonicalJson
{
    public static string Hash(JsonElement value)
    {
        using var buffer = new MemoryStream();
        WriteCanonicalValue(value, buffer);
        return Convert.ToHexString(
            SHA256.HashData(buffer.ToArray())).ToLowerInvariant();
    }

    public static string Hash(string value)
    {
        return Convert.ToHexString(
            SHA256.HashData(Encoding.UTF8.GetBytes(value)))
            .ToLowerInvariant();
    }

    private static void WriteCanonicalValue(
        JsonElement value,
        Stream destination)
    {
        using var writer = new Utf8JsonWriter(destination);
        WriteCanonicalValue(writer, value);
        writer.Flush();
    }

    private static void WriteCanonicalValue(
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
                    WriteCanonicalValue(writer, property.Value);
                }
                writer.WriteEndObject();
                break;
            case JsonValueKind.Array:
                writer.WriteStartArray();
                foreach (JsonElement item in value.EnumerateArray())
                {
                    WriteCanonicalValue(writer, item);
                }
                writer.WriteEndArray();
                break;
            default:
                value.WriteTo(writer);
                break;
        }
    }
}
