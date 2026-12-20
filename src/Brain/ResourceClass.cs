using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Augur.Brain;

public sealed record ClassFact(string Path, string Value);

// What kind of resource this is within its type: the values of at most two
// bounded properties, such as a size or a tier. Which properties count is
// chosen once per type from a redacted sample, so nothing about any type, size
// or tier is written in code. A resource whose facts are not known is
// unclassified and is treated as the type as a whole, never guessed.
public sealed record ResourceClass(string Key, IReadOnlyList<ClassFact> Facts)
{
    public const int MaximumFacts = 2;

    public static ResourceClass Unknown { get; } = new("unclassified", []);

    public bool IsKnown => Facts.Count > 0;

    public static ResourceClass Of(IEnumerable<ClassFact> facts)
    {
        ClassFact[] ordered = facts
            .OrderBy(fact => fact.Path, StringComparer.Ordinal)
            .Take(MaximumFacts)
            .ToArray();
        return ordered.Length == 0
            ? Unknown
            : new ResourceClass(
                string.Join(
                    ';',
                    ordered.Select(fact => $"{fact.Path}={fact.Value}")),
                ordered);
    }
}

// A redacted view of one resource: the paths and values of the properties
// that could say how big or capable it is, and nothing that identifies it.
// Names, identifiers, addresses, secrets, times and states never enter it.
// The view is built here, from what Azure returned, and only this view is
// ever shown to the model or read for a class.
public static partial class ResourceShape
{
    public const int MaximumPaths = 80;

    private const int MaximumDepth = 5;
    private const int MaximumValueLength = 48;
    private const int MaximumPathLength = 120;
    private const int MaximumWords = 4;
    private const int LongestPart = 19;

    // Words in a property's name that make it an identifier, a secret, an
    // address, a time, a state or free text. Matched whole, after splitting
    // the name at capitals, digits, dashes and underscores.
    private static readonly HashSet<string> DeniedWords =
        new(StringComparer.Ordinal)
        {
            "id", "ids", "guid", "uuid", "key", "keys", "secret", "secrets",
            "password", "passwd", "pwd", "token", "tokens", "credential",
            "credentials", "connection", "connections", "string", "uri",
            "uris", "url", "urls", "endpoint", "endpoints", "address",
            "addresses", "ip", "ips", "host", "hosts", "hostname", "fqdn",
            "domain", "domains", "tenant", "principal", "principals",
            "certificate", "certificates", "cert", "thumbprint", "signature",
            "sas", "ssh", "user", "users", "username", "login", "email",
            "mail", "phone", "tag", "tags", "name", "names", "label",
            "labels", "description", "comment", "comments", "time", "times",
            "date", "dates", "created", "modified", "updated", "state",
            "status", "version", "identity", "identities", "subscription",
            "group", "location", "owner", "contact", "server",
        };

    // Whatever else a name holds, one of these inside it, in any case and
    // however it is joined to other words, makes it a credential. No size or
    // tier is written with one, and no exception is made for the SKU.
    private static readonly string[] DeniedStems =
    [
        "key", "secret", "pass", "token", "credential", "connection", "cert",
        "thumbprint", "signature",
    ];

    // One name in a path: a plain camel-case word. A name with a space, a
    // quote, a line break or any other character, or a long one, is text
    // somebody wrote into the resource and never goes any further.
    [GeneratedRegex(
        "^[A-Za-z][A-Za-z0-9]{0,31}\\z",
        RegexOptions.CultureInvariant)]
    private static partial Regex Segment();

    // A bounded plain value: letters, digits, dots, dashes, underscores and
    // spaces. Anything that is shaped like a unique name is left out.
    [GeneratedRegex(
        "^[A-Za-z0-9][A-Za-z0-9._ -]{0,47}\\z",
        RegexOptions.CultureInvariant)]
    private static partial Regex Plain();

    [GeneratedRegex(
        "[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}",
        RegexOptions.CultureInvariant)]
    private static partial Regex Identifier();

    [GeneratedRegex(
        @"^\d{1,3}(\.\d{1,3}){3}$|^\d{4}-\d{2}-\d{2}",
        RegexOptions.CultureInvariant)]
    private static partial Regex AddressOrDate();

    // A date written out with a month name.
    [GeneratedRegex(
        @"\b(jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\.? +\d{1,2}\b|\b\d{1,2} +(jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)",
        RegexOptions.CultureInvariant | RegexOptions.IgnoreCase)]
    private static partial Regex DateText();

    // A long number in a text, such as an account, a phone or a date without
    // separators. A size or a tier is not written with one.
    [GeneratedRegex(@"\d{6,}", RegexOptions.CultureInvariant)]
    private static partial Regex LongNumber();

    [GeneratedRegex(
        "[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+",
        RegexOptions.CultureInvariant)]
    private static partial Regex Words();

    public static IReadOnlyDictionary<string, string> From(JsonElement resource)
    {
        var shape = new SortedDictionary<string, string>(
            StringComparer.Ordinal);
        if (resource.ValueKind != JsonValueKind.Object)
        {
            return shape;
        }

        if (resource.TryGetProperty("kind", out JsonElement kind))
        {
            Add(shape, "kind", kind);
        }

        if (resource.TryGetProperty("sku", out JsonElement sku)
            && sku.ValueKind == JsonValueKind.Object)
        {
            Walk(shape, "sku", sku, 1, true);
        }

        if (resource.TryGetProperty("properties", out JsonElement properties)
            && properties.ValueKind == JsonValueKind.Object)
        {
            Walk(shape, "properties", properties, 1, false);
        }

        return shape;
    }

    // Whether a value may be a fact of a class or be shown to the model.
    public static bool IsClassValue(string? value)
    {
        if (value is null
            || value.Length is 0 or > MaximumValueLength
            || !Plain().IsMatch(value)
            || Identifier().IsMatch(value)
            || AddressOrDate().IsMatch(value)
            || DateText().IsMatch(value)
            || value.Split(' ', StringSplitOptions.RemoveEmptyEntries).Length
                > MaximumWords)
        {
            return false;
        }

        // One long unbroken run of letters and digits is a key, a hash or a
        // sentence, not a size or a tier. Separators do not break one up for
        // this purpose, because a key can carry dashes and underscores.
        return !value
            .Split(
                [' ', '_', '-', '.'],
                StringSplitOptions.RemoveEmptyEntries)
            .Any(part => part.Length > LongestPart);
    }

    internal static bool AllowedKey(string key, bool insideSku)
    {
        if (!Segment().IsMatch(key))
        {
            return false;
        }

        string lower = key.ToLowerInvariant();
        if (DeniedStems.Any(
            stem => lower.Contains(stem, StringComparison.Ordinal)))
        {
            return false;
        }

        if (insideSku)
        {
            return true;
        }

        string[] words = Words()
            .Matches(key)
            .Select(match => match.Value.ToLowerInvariant())
            .ToArray();
        // A size or a tier published as a name is a product name, not an
        // identifier, so a property that says it is about the SKU may be one.
        return words.Length > 0
            && (words.Contains("sku", StringComparer.Ordinal)
                || !words.Any(DeniedWords.Contains));
    }

    private static void Walk(
        SortedDictionary<string, string> shape,
        string path,
        JsonElement element,
        int depth,
        bool insideSku)
    {
        foreach (JsonProperty property in element.EnumerateObject())
        {
            if (shape.Count >= MaximumPaths)
            {
                return;
            }

            string next = path + "." + property.Name;
            if (next.Length > MaximumPathLength
                || !AllowedKey(property.Name, insideSku))
            {
                continue;
            }

            if (property.Value.ValueKind == JsonValueKind.Object)
            {
                if (depth < MaximumDepth)
                {
                    Walk(
                        shape,
                        next,
                        property.Value,
                        depth + 1,
                        insideSku
                            || string.Equals(
                                property.Name,
                                "sku",
                                StringComparison.OrdinalIgnoreCase));
                }

                continue;
            }

            Add(shape, next, property.Value);
        }
    }

    private static void Add(
        SortedDictionary<string, string> shape,
        string path,
        JsonElement value)
    {
        string? text = value.ValueKind switch
        {
            JsonValueKind.String => value.GetString()?.Trim(),
            JsonValueKind.True => "true",
            JsonValueKind.False => "false",
            JsonValueKind.Number => Number(value),
            _ => null,
        };
        if (IsClassValue(text)
            && (value.ValueKind != JsonValueKind.String
                || !LongNumber().IsMatch(text!)))
        {
            shape[path] = text!;
        }
    }

    private static string? Number(JsonElement value)
    {
        if (!value.TryGetDouble(out double number)
            || !double.IsFinite(number)
            || Math.Abs(number) > 1_000_000_000)
        {
            return null;
        }

        return number == Math.Floor(number)
            ? ((long)number).ToString(CultureInfo.InvariantCulture)
            : number.ToString("0.###", CultureInfo.InvariantCulture);
    }
}
