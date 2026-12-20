using System.Net;
using System.Text;
using System.Text.Json;
using Microsoft.Azure.Functions.Worker.Http;

namespace Augur.OperatorConsole;

public static class ConsoleResponses
{
    public const string ContentSecurityPolicy =
        "default-src 'none'; script-src 'self'; style-src 'self'; " +
        "img-src 'self' data:; connect-src 'self'; base-uri 'none'; " +
        "form-action 'none'; frame-ancestors 'none'";

    private static readonly JsonSerializerOptions WebOptions =
        new(JsonSerializerDefaults.Web);

    public static IReadOnlyDictionary<string, string> SecurityHeaders { get; } =
        new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["Cache-Control"] = "no-store",
            ["Pragma"] = "no-cache",
            ["X-Content-Type-Options"] = "nosniff",
            ["Referrer-Policy"] = "no-referrer",
            ["Cross-Origin-Opener-Policy"] = "same-origin",
            ["Cross-Origin-Resource-Policy"] = "same-origin",
            ["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()",
            ["Strict-Transport-Security"] = "max-age=31536000",
            ["Content-Security-Policy"] = ContentSecurityPolicy,
        };

    public static HttpResponseData Status(
        HttpRequestData request,
        HttpStatusCode status)
    {
        HttpResponseData response = request.CreateResponse(status);
        ApplySecurityHeaders(response);
        return response;
    }

    public static async Task<HttpResponseData> JsonAsync(
        HttpRequestData request,
        HttpStatusCode status,
        object value,
        CancellationToken cancellationToken)
    {
        byte[] body = JsonSerializer.SerializeToUtf8Bytes(
            value,
            WebOptions);
        return await BytesAsync(
            request,
            status,
            "application/json; charset=utf-8",
            body,
            cancellationToken);
    }

    public static async Task<HttpResponseData> BytesAsync(
        HttpRequestData request,
        HttpStatusCode status,
        string contentType,
        ReadOnlyMemory<byte> body,
        CancellationToken cancellationToken)
    {
        HttpResponseData response = request.CreateResponse(status);
        ApplySecurityHeaders(response);
        response.Headers.Add("Content-Type", contentType);
        await response.Body.WriteAsync(body, cancellationToken);
        return response;
    }

    public static Task<HttpResponseData> MessageAsync(
        HttpRequestData request,
        HttpStatusCode status,
        string message,
        CancellationToken cancellationToken)
    {
        return BytesAsync(
            request,
            status,
            "application/json; charset=utf-8",
            Encoding.UTF8.GetBytes(
                JsonSerializer.Serialize(
                    new { message },
                    WebOptions)),
            cancellationToken);
    }

    public static void ApplySecurityHeaders(HttpResponseData response)
    {
        foreach ((string name, string value) in SecurityHeaders)
        {
            response.Headers.Remove(name);
            response.Headers.Add(name, value);
        }
    }
}
