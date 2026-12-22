using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Net.Mail;
using System.Text.Json;
using Azure.Core;

namespace Augur.Notifier;

public sealed record SendResult(string Status, string Detail)
{
    public static SendResult Refused(string detail)
    {
        return new SendResult(DeliveryStatus.Refused, detail);
    }
}

public interface IChannel
{
    string Kind { get; }

    bool Ready { get; }

    // What a passed test is tied to, or null when routine messages need no
    // test first. A destination whose fingerprint has not passed a test gets
    // nothing, and changing the address changes the fingerprint.
    string? Fingerprint(RouteDestination destination);

    Task<SendResult> SendAsync(
        RouteDestination destination,
        NotificationMessage message,
        CancellationToken cancellationToken);

    // What an operator's test does. For mail it is a send. For Teams it first
    // proves that the flow does not accept anyone.
    Task<SendResult> TestAsync(
        RouteDestination destination,
        NotificationMessage message,
        CancellationToken cancellationToken);
}

// Microsoft Graph application mail, from the one mailbox the Exchange
// application role is scoped to. Recipients are limited here to the domains
// the deployment names, and an Exchange mail-flow rule limits them again.
public sealed class MailChannel(
    NotifierOptions options,
    TokenCredential credential,
    HttpClient http) : IChannel
{
    public string Kind => "email";

    public bool Ready => options.MailReady;

    public string? Fingerprint(RouteDestination destination)
    {
        return null;
    }

    public static bool TryRecipient(
        string? value,
        IReadOnlyList<string> domains,
        out string address,
        out string reason)
    {
        address = string.Empty;
        reason = string.Empty;
        string text = (value ?? string.Empty).Trim();
        if (domains.Count == 0)
        {
            reason = "Email destinations are not enabled.";
            return false;
        }

        if (text.Length is 0 or > 254
            || !MailAddress.TryCreate(text, out MailAddress? parsed)
            || !string.Equals(
                parsed.Address,
                text,
                StringComparison.OrdinalIgnoreCase)
            || !string.IsNullOrEmpty(parsed.DisplayName))
        {
            reason = "The address is not a plain email address.";
            return false;
        }

        if (!domains.Contains(
            parsed.Host.ToLowerInvariant(),
            StringComparer.Ordinal))
        {
            reason = "The domain is not one this deployment may mail.";
            return false;
        }

        address = parsed.Address.ToLowerInvariant();
        return true;
    }

    public Task<SendResult> TestAsync(
        RouteDestination destination,
        NotificationMessage message,
        CancellationToken cancellationToken)
    {
        return SendAsync(destination, message, cancellationToken);
    }

    public async Task<SendResult> SendAsync(
        RouteDestination destination,
        NotificationMessage message,
        CancellationToken cancellationToken)
    {
        if (!Ready)
        {
            return SendResult.Refused("Email is not set up for this Augur.");
        }

        if (!TryRecipient(
            destination.Address,
            options.MailDomains,
            out string recipient,
            out string why))
        {
            return SendResult.Refused(why);
        }

        AccessToken token;
        try
        {
            token = await credential.GetTokenAsync(
                new TokenRequestContext([options.GraphScope]),
                cancellationToken);
        }
        catch (Exception exception)
            when (exception is Azure.Identity.CredentialUnavailableException
                or Azure.Identity.AuthenticationFailedException)
        {
            return new SendResult(
                DeliveryStatus.Failed,
                "The Notifier could not get a token for Microsoft Graph.");
        }

        var address = new Uri(
            options.GraphEndpoint
            + "v1.0/users/"
            + Uri.EscapeDataString(options.MailSender)
            + "/sendMail");
        using var request = new HttpRequestMessage(HttpMethod.Post, address)
        {
            Content = JsonContent.Create(
                new
                {
                    message = new
                    {
                        subject = message.Subject,
                        body = new
                        {
                            contentType = "HTML",
                            content = MailLayout.Render(message),
                        },
                        toRecipients = new[]
                        {
                            new { emailAddress = new { address = recipient } },
                        },
                    },
                    saveToSentItems = false,
                }),
        };
        request.Headers.Authorization =
            new AuthenticationHeaderValue("Bearer", token.Token);
        try
        {
            using HttpResponseMessage response = await http.SendAsync(
                request,
                HttpCompletionOption.ResponseHeadersRead,
                cancellationToken);
            return response.StatusCode == HttpStatusCode.Accepted
                ? new SendResult(
                    DeliveryStatus.Accepted,
                    "Microsoft Graph accepted the message for sending. " +
                    "That is not proof that it was delivered.")
                : new SendResult(
                    DeliveryStatus.Failed,
                    await Describe(response, cancellationToken));
        }
        catch (TaskCanceledException)
            when (!cancellationToken.IsCancellationRequested)
        {
            return new SendResult(
                DeliveryStatus.Unknown,
                "Microsoft Graph did not answer in time, so it is not " +
                "known whether the message went.");
        }
        catch (HttpRequestException)
        {
            return new SendResult(
                DeliveryStatus.Failed,
                "Microsoft Graph could not be reached.");
        }
    }

    private static async Task<string> Describe(
        HttpResponseMessage response,
        CancellationToken cancellationToken)
    {
        string code = await ErrorCode.ReadAsync(response, cancellationToken);
        string suffix = code.Length > 0 ? $" ({code})" : string.Empty;
        return response.StatusCode switch
        {
            HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden =>
                "Microsoft Graph did not let the Notifier send as the " +
                "mailbox. Check the Exchange role assignment and its " +
                $"scope{suffix}.",
            HttpStatusCode.NotFound =>
                $"The sender mailbox was not found{suffix}.",
            HttpStatusCode.TooManyRequests =>
                "Microsoft Graph asked the Notifier to slow down.",
            HttpStatusCode.BadRequest =>
                $"Microsoft Graph refused the message{suffix}.",
            _ =>
                $"Microsoft Graph answered with an error ({(int)response.StatusCode}).",
        };
    }
}

// A Workflows webhook that the Notifier calls with its own Microsoft Entra
// token. The flow accepts only the Notifier's identity; nothing in the
// address is a credential.
public sealed class TeamsChannel(
    NotifierOptions options,
    TokenCredential credential,
    HttpClient http) : IChannel
{
    public string Kind => "teams";

    public bool Ready => options.TeamsReady;

    // The token only ever goes to a flow that refused a call without one, and
    // only to the address that was tested.
    public string? Fingerprint(RouteDestination destination)
    {
        return TeamsEndpoint.TryValidate(
            destination.Address,
            options.TeamsHosts,
            out Uri? endpoint,
            out _)
                ? "teams:" + Convert.ToHexStringLower(
                    System.Security.Cryptography.SHA256.HashData(
                        System.Text.Encoding.UTF8.GetBytes(
                            endpoint!.AbsoluteUri)))[..24]
                : null;
    }

    public async Task<SendResult> TestAsync(
        RouteDestination destination,
        NotificationMessage message,
        CancellationToken cancellationToken)
    {
        if (!Ready)
        {
            return SendResult.Refused("Teams is not set up for this Augur.");
        }

        if (!TeamsEndpoint.TryValidate(
            destination.Address,
            options.TeamsHosts,
            out Uri? endpoint,
            out string why))
        {
            return SendResult.Refused(why);
        }

        // First without any token: a flow that accepts this accepts anyone
        // who knows its address, and then no token must be sent to it.
        try
        {
            using var probe = new HttpRequestMessage(
                HttpMethod.Post,
                endpoint)
            {
                Content = Card(
                    new NotificationMessage(
                        message.Kind,
                        "Augur is checking this flow",
                        "Augur sends a request with no token to confirm " +
                        "that the flow refuses callers that are not the " +
                        "Notifier. If you can read this, the flow accepts " +
                        "anyone and must be changed.",
                        message.Url)),
            };
            using HttpResponseMessage answer = await http.SendAsync(
                probe,
                HttpCompletionOption.ResponseHeadersRead,
                cancellationToken);
            if ((int)answer.StatusCode is >= 200 and < 300)
            {
                return SendResult.Refused(
                    "The flow accepted a request with no token, so it " +
                    "accepts anyone who knows its address. In the flow, " +
                    "set who can start it to the Notifier as a specific " +
                    "user, then test again.");
            }

            if (answer.StatusCode is not (HttpStatusCode.Unauthorized
                or HttpStatusCode.Forbidden))
            {
                return new SendResult(
                    DeliveryStatus.Failed,
                    "The flow answered a request with no token in a way " +
                    $"that cannot be trusted ({(int)answer.StatusCode}).");
            }
        }
        catch (Exception exception)
            when (exception is HttpRequestException or TaskCanceledException
                && !cancellationToken.IsCancellationRequested)
        {
            return new SendResult(
                DeliveryStatus.Failed,
                "The flow could not be reached.");
        }

        return await SendAsync(destination, message, cancellationToken);
    }

    public async Task<SendResult> SendAsync(
        RouteDestination destination,
        NotificationMessage message,
        CancellationToken cancellationToken)
    {
        if (!Ready)
        {
            return SendResult.Refused("Teams is not set up for this Augur.");
        }

        if (!TeamsEndpoint.TryValidate(
            destination.Address,
            options.TeamsHosts,
            out Uri? endpoint,
            out string why))
        {
            return SendResult.Refused(why);
        }

        AccessToken token;
        try
        {
            token = await credential.GetTokenAsync(
                new TokenRequestContext([options.FlowScope]),
                cancellationToken);
        }
        catch (Exception exception)
            when (exception is Azure.Identity.CredentialUnavailableException
                or Azure.Identity.AuthenticationFailedException)
        {
            return new SendResult(
                DeliveryStatus.Failed,
                "The Notifier could not get a token for the flow service.");
        }

        using var request = new HttpRequestMessage(HttpMethod.Post, endpoint)
        {
            Content = Card(message),
        };
        request.Headers.Authorization =
            new AuthenticationHeaderValue("Bearer", token.Token);
        try
        {
            using HttpResponseMessage response = await http.SendAsync(
                request,
                HttpCompletionOption.ResponseHeadersRead,
                cancellationToken);
            return (int)response.StatusCode is >= 200 and < 300
                ? new SendResult(
                    DeliveryStatus.Accepted,
                    "The flow answered that it started.")
                : new SendResult(
                    DeliveryStatus.Failed,
                    Describe(response.StatusCode));
        }
        catch (TaskCanceledException)
            when (!cancellationToken.IsCancellationRequested)
        {
            return new SendResult(
                DeliveryStatus.Unknown,
                "The flow did not answer in time, so it is not known " +
                "whether the message went.");
        }
        catch (HttpRequestException)
        {
            return new SendResult(
                DeliveryStatus.Failed,
                "The flow could not be reached.");
        }
    }

    public static JsonContent Card(NotificationMessage message)
    {
        // One Adaptive Card with a headline, the words of the message, the
        // closing note and one Open button. A webhook card cannot carry a
        // decision, so the button only opens the console. The words come from
        // a route name an operator typed, and Teams reads the text of a
        // TextBlock as Markdown, so a name that looks like a link would turn
        // into one. A TextRun is shown as it is.
        (string body, string footer) = message.Split();
        var blocks = new List<object>
        {
            new
            {
                type = "Container",
                style = "emphasis",
                items = new object[]
                {
                    new
                    {
                        type = "TextBlock",
                        text = "AUGUR",
                        size = "Small",
                        weight = "Bolder",
                        isSubtle = true,
                    },
                    Words(message.Subject, size: "Medium", weight: "Bolder"),
                },
            },
            Words(body, spacing: "Medium"),
        };
        if (footer.Length > 0)
        {
            blocks.Add(
                Words(footer, size: "Small", subtle: true, spacing: "Medium"));
        }

        return JsonContent.Create(
            new
            {
                type = "message",
                attachments = new[]
                {
                    new
                    {
                        contentType = "application/vnd.microsoft.card.adaptive",
                        contentUrl = (string?)null,
                        content = new
                        {
                            type = "AdaptiveCard",
                            version = "1.4",
                            msteams = new { width = "Full" },
                            body = blocks,
                            actions = new[]
                            {
                                new
                                {
                                    type = "Action.OpenUrl",
                                    title = "Open Augur",
                                    url = message.Url,
                                },
                            },
                        },
                    },
                },
            });
    }

    private static Dictionary<string, object> Words(
        string text,
        string? size = null,
        string? weight = null,
        bool subtle = false,
        string? spacing = null)
    {
        var run = new Dictionary<string, object>
        {
            ["type"] = "TextRun",
            ["text"] = text,
        };
        if (size is not null)
        {
            run["size"] = size;
        }

        if (weight is not null)
        {
            run["weight"] = weight;
        }

        if (subtle)
        {
            run["isSubtle"] = true;
        }

        var block = new Dictionary<string, object>
        {
            ["type"] = "RichTextBlock",
            ["inlines"] = new object[] { run },
        };
        if (spacing is not null)
        {
            block["spacing"] = spacing;
        }

        return block;
    }

    private static string Describe(HttpStatusCode status)
    {
        return status switch
        {
            HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden =>
                "The flow did not accept the Notifier. In the flow, set " +
                "who can start it to the Notifier as a specific user.",
            HttpStatusCode.NotFound =>
                "The flow was not found. It may have been deleted or turned " +
                "off.",
            HttpStatusCode.TooManyRequests =>
                "The flow asked the Notifier to slow down.",
            _ =>
                $"The flow answered with an error ({(int)status}).",
        };
    }
}

internal static class ErrorCode
{
    // The code Microsoft Graph gives for a refusal, cut down to letters,
    // digits and dots so nothing else from the body is ever repeated.
    public static async Task<string> ReadAsync(
        HttpResponseMessage response,
        CancellationToken cancellationToken)
    {
        try
        {
            using JsonDocument document = JsonDocument.Parse(
                await response.Content.ReadAsByteArrayAsync(
                    cancellationToken),
                new JsonDocumentOptions { MaxDepth = 8 });
            if (document.RootElement.TryGetProperty(
                    "error",
                    out JsonElement error)
                && error.ValueKind == JsonValueKind.Object
                && error.TryGetProperty("code", out JsonElement code)
                && code.ValueKind == JsonValueKind.String
                && code.GetString() is { Length: > 0 and <= 64 } text
                && text.All(
                    character => char.IsAsciiLetterOrDigit(character)
                        || character is '.' or '_'))
            {
                return text;
            }
        }
        catch (Exception exception)
            when (exception is JsonException or HttpRequestException)
        {
        }

        return string.Empty;
    }
}
