using System.Reflection;

namespace Augur.OperatorConsole;

public static class ConsoleAssets
{
    private static readonly Lazy<IReadOnlyDictionary<string, Asset>> Items =
        new(Load);

    public static bool TryGet(
        string? path,
        out string contentType,
        out byte[] content)
    {
        string key = string.IsNullOrEmpty(path) ? "index.html" : path;
        if (Items.Value.TryGetValue(key, out Asset? asset))
        {
            contentType = asset.ContentType;
            content = asset.Content;
            return true;
        }

        contentType = string.Empty;
        content = [];
        return false;
    }

    private static Dictionary<string, Asset> Load()
    {
        var items = new Dictionary<string, Asset>(
            StringComparer.Ordinal)
        {
            ["index.html"] = Read(
                "console/index.html",
                "text/html; charset=utf-8"),
            ["assets/console.css"] = Read(
                "console/console.css",
                "text/css; charset=utf-8"),
            ["assets/console.js"] = Read(
                "console/console.js",
                "text/javascript; charset=utf-8"),
            ["assets/favicon.svg"] = Read(
                "console/favicon.svg",
                "image/svg+xml"),
        };
        return items;
    }

    private static Asset Read(string resource, string contentType)
    {
        using Stream stream = Assembly
            .GetExecutingAssembly()
            .GetManifestResourceStream(resource)
            ?? throw new InvalidOperationException(
                "A console asset is missing from the package.");
        using var buffer = new MemoryStream();
        stream.CopyTo(buffer);
        return new Asset(contentType, buffer.ToArray());
    }

    private sealed record Asset(string ContentType, byte[] Content);
}
