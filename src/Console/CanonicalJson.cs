using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Augur.OperatorConsole;

// The console re-derives every hash it approves. It keeps its own copy of the
// canonical form (sorted keys, compact UTF-8) that the executor uses, so what
// the owner approves is byte-for-byte what Hands will verify.
public static class CanonicalJson
{
    public static string Hash(string value)
    {
        return Convert.ToHexString(
            SHA256.HashData(Encoding.UTF8.GetBytes(value)))
            .ToLowerInvariant();
    }

    public static string Hash(JsonElement value)
    {
        using var buffer = new MemoryStream();
        using (var writer = new Utf8JsonWriter(buffer))
        {
            Write(writer, value);
        }

        return Convert.ToHexString(
            SHA256.HashData(buffer.ToArray())).ToLowerInvariant();
    }

    public static string HashWithout(
        JsonElement value,
        string omittedProperty)
    {
        if (value.ValueKind != JsonValueKind.Object)
        {
            throw new ArgumentException(
                "A JSON object is required.",
                nameof(value));
        }

        using var buffer = new MemoryStream();
        using (var writer = new Utf8JsonWriter(buffer))
        {
            writer.WriteStartObject();
            foreach (JsonProperty property in value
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
