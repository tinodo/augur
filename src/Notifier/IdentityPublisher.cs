using System.Buffers.Text;
using System.Text.Json;
using Azure.Core;

namespace Augur.Notifier;

// Tells the console who the Notifier is, so that an operator can let exactly
// this identity start a Workflows flow, and when it last ran. The details are
// read from the token the Notifier already holds for its own work.
public sealed class IdentityPublisher(
    NotifierOptions options,
    TokenCredential credential,
    IDeliveryStore store)
{
    private static readonly TimeSpan Refresh = TimeSpan.FromHours(24);

    public async Task PublishAsync(
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        NotifierIdentity? known = await store.ReadIdentityAsync(
            cancellationToken);
        string principal = known?.PrincipalId ?? string.Empty;
        string client = known?.ClientId ?? string.Empty;
        string name = known?.Name ?? string.Empty;
        if (known is null
            || principal.Length == 0
            || now - known.WrittenAt >= Refresh)
        {
            (principal, client, name) = await ReadTokenAsync(
                cancellationToken)
                ?? (principal, client, name);
        }

        await store.WriteIdentityAsync(
            new NotifierIdentity(
                principal,
                client,
                name,
                principal.Length > 0 && known is not null
                    && known.PrincipalId == principal
                    && now - known.WrittenAt < Refresh
                        ? known.WrittenAt
                        : now,
                now),
            cancellationToken);
    }

    private async Task<(string, string, string)?> ReadTokenAsync(
        CancellationToken cancellationToken)
    {
        string scope = options.GraphScope.Length > 0
            ? options.GraphScope
            : options.FlowScope;
        if (scope.Length == 0)
        {
            return null;
        }

        try
        {
            AccessToken token = await credential.GetTokenAsync(
                new TokenRequestContext([scope]),
                cancellationToken);
            return Claims(token.Token);
        }
        catch (Exception exception)
            when (exception is Azure.Identity.CredentialUnavailableException
                or Azure.Identity.AuthenticationFailedException)
        {
            return null;
        }
    }

    internal static (string, string, string)? Claims(string token)
    {
        string[] parts = token.Split('.');
        if (parts.Length != 3)
        {
            return null;
        }

        try
        {
            using JsonDocument document = JsonDocument.Parse(
                Base64Url.DecodeFromChars(parts[1]),
                new JsonDocumentOptions { MaxDepth = 8 });
            JsonElement root = document.RootElement;
            string oid = Text(root, "oid");
            if (!Guid.TryParse(oid, out Guid principal))
            {
                return null;
            }

            string appId = Text(root, "appid");
            string client = Guid.TryParse(appId, out Guid parsed)
                ? parsed.ToString("D")
                : string.Empty;
            string resource = Text(root, "xms_mirid");
            string name = resource.Length > 0
                ? resource[(resource.LastIndexOf('/') + 1)..]
                : string.Empty;
            return (
                principal.ToString("D"),
                client,
                name.Length <= 128
                    && name.All(
                        character => char.IsAsciiLetterOrDigit(character)
                            || character is '-' or '_' or '.')
                        ? name
                        : string.Empty);
        }
        catch (Exception exception)
            when (exception is JsonException or FormatException)
        {
            return null;
        }
    }

    private static string Text(JsonElement element, string name)
    {
        return element.TryGetProperty(name, out JsonElement value)
            && value.ValueKind == JsonValueKind.String
                ? value.GetString() ?? string.Empty
                : string.Empty;
    }
}
