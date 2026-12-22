using System.Net;
using System.Text;

namespace Augur.Notifier;

// The one email layout. It is a small page that holds no image, no script and
// nothing that reports back: the words of the message, one button and the same
// address as text, because the button may be blocked. Everything that can vary
// is encoded for HTML. Styles are written into each element, because mail
// programs drop a style sheet.
public static class MailLayout
{
    private const string Accent = "#4f46b8";
    private const string Ink = "#1b2430";
    private const string Muted = "#5a6878";
    private const string Line = "#dfe4ea";

    public static string Render(NotificationMessage message)
    {
        (string body, string footer) = message.Split();
        string subject = WebUtility.HtmlEncode(message.Subject);
        string url = WebUtility.HtmlEncode(message.Url);
        var html = new StringBuilder();
        html.Append("<!doctype html><html lang=\"en\"><head>")
            .Append("<meta charset=\"utf-8\">")
            .Append("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">")
            .Append("<title>").Append(subject).Append("</title></head>")
            .Append("<body style=\"margin:0;padding:0;background:#f4f5f7;\">");

        // Shown by the inbox next to the subject, and by nothing else.
        html.Append("<div style=\"display:none;max-height:0;overflow:hidden;opacity:0;\">")
            .Append(Encode(Summary(body)))
            .Append("</div>");

        html.Append("<table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" ")
            .Append("style=\"background:#f4f5f7;padding:24px 12px;\"><tr><td align=\"center\">")
            .Append("<table role=\"presentation\" width=\"560\" cellpadding=\"0\" cellspacing=\"0\" ")
            .Append("style=\"width:560px;max-width:100%;background:#ffffff;border:1px solid ").Append(Line)
            .Append(";border-radius:12px;font-family:'Segoe UI',Arial,sans-serif;color:").Append(Ink).Append(";\">");

        html.Append("<tr><td style=\"padding:16px 24px;border-bottom:1px solid ").Append(Line).Append(";\">")
            .Append("<span style=\"display:inline-block;width:28px;height:28px;line-height:28px;text-align:center;")
            .Append("border-radius:7px;background:").Append(Accent).Append(";color:#ffffff;font-weight:700;\">A</span>")
            .Append("<span style=\"font-size:15px;font-weight:600;margin-left:10px;vertical-align:middle;\">Augur</span>")
            .Append("</td></tr>");

        html.Append("<tr><td style=\"padding:24px;\">")
            .Append("<h1 style=\"margin:0 0 14px;font-size:20px;line-height:1.3;font-weight:650;\">")
            .Append(subject).Append("</h1>");
        foreach (string paragraph in body.Split("\n\n", StringSplitOptions.RemoveEmptyEntries))
        {
            html.Append("<p style=\"margin:0 0 14px;font-size:15px;line-height:1.55;\">")
                .Append(Encode(paragraph)).Append("</p>");
        }

        html.Append("<p style=\"margin:20px 0 0;\"><a href=\"").Append(url)
            .Append("\" style=\"display:inline-block;background:").Append(Accent)
            .Append(";color:#ffffff;text-decoration:none;font-weight:600;font-size:15px;padding:12px 22px;border-radius:8px;\">")
            .Append("Open Augur</a></p>")
            .Append("<p style=\"margin:16px 0 0;font-size:12px;line-height:1.5;color:").Append(Muted).Append(";\">")
            .Append("If the button does not work, copy this address into your browser:<br>")
            .Append(url).Append("</p></td></tr>");

        if (footer.Length > 0)
        {
            html.Append("<tr><td style=\"padding:16px 24px;border-top:1px solid ").Append(Line)
                .Append(";font-size:12px;line-height:1.5;color:").Append(Muted).Append(";\">")
                .Append(Encode(footer)).Append("</td></tr>");
        }

        html.Append("</table></td></tr></table></body></html>");
        return html.ToString();
    }

    // The first sentences, short enough for an inbox preview and cut at a word.
    private static string Summary(string body)
    {
        string first = body.Split("\n\n", StringSplitOptions.RemoveEmptyEntries)
            .FirstOrDefault() ?? string.Empty;
        if (first.Length <= 140)
        {
            return first;
        }

        int space = first.LastIndexOf(' ', 139);
        return first[..(space > 0 ? space : 140)];
    }

    private static string Encode(string text)
    {
        return WebUtility.HtmlEncode(text).Replace("\n", "<br>", StringComparison.Ordinal);
    }
}
