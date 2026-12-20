using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Azure.Core;

namespace Augur.Brain;

public sealed record ModelRequest(
    string System,
    string User,
    string SchemaName,
    string SchemaJson,
    int MaximumCompletionTokens);

// The model answered, but not with a usable result (blocked, cut short or
// empty). Repeating the same call would not help.
public sealed class ModelRefusedException(string message)
    : Exception(message);

public interface IModelClient
{
    Task<string> CompleteAsync(
        ModelRequest request,
        CancellationToken cancellationToken);
}

// Calls the Foundry deployment with the worker's own identity. The model
// receives only what the caller passes in, and its answer is data to be
// validated, never an instruction.
public sealed class AzureOpenAiModelClient(
    HttpClient http,
    TokenCredential credential,
    BrainOptions options) : IModelClient
{
    public async Task<string> CompleteAsync(
        ModelRequest request,
        CancellationToken cancellationToken)
    {
        AccessToken token = await credential.GetTokenAsync(
            new TokenRequestContext([options.ModelScope]),
            cancellationToken);
        using JsonDocument schema = JsonDocument.Parse(request.SchemaJson);
        string body = JsonSerializer.Serialize(
            new
            {
                messages = new object[]
                {
                    new { role = "system", content = request.System },
                    new { role = "user", content = request.User },
                },
                response_format = new
                {
                    type = "json_schema",
                    json_schema = new
                    {
                        name = request.SchemaName,
                        strict = true,
                        schema = schema.RootElement,
                    },
                },
                max_completion_tokens = request.MaximumCompletionTokens,
            });
        using var message = new HttpRequestMessage(
            HttpMethod.Post,
            $"{options.ModelEndpoint}/openai/deployments/" +
            $"{Uri.EscapeDataString(options.ModelDeployment)}" +
            $"/chat/completions?api-version={options.ModelApiVersion}")
        {
            Content = new StringContent(
                body,
                Encoding.UTF8,
                "application/json"),
        };
        message.Headers.Authorization = new AuthenticationHeaderValue(
            "Bearer",
            token.Token);

        HttpResponseMessage response;
        try
        {
            response = await http.SendAsync(message, cancellationToken);
        }
        catch (Exception exception)
            when (exception is HttpRequestException or TaskCanceledException
                && !cancellationToken.IsCancellationRequested)
        {
            throw new DependencyUnavailableException(
                "The model did not answer.");
        }

        using (response)
        {
            if (response.StatusCode is HttpStatusCode.TooManyRequests
                or HttpStatusCode.RequestTimeout
                or HttpStatusCode.Unauthorized
                or HttpStatusCode.Forbidden
                || (int)response.StatusCode >= 500)
            {
                throw new DependencyUnavailableException(
                    $"The model answered {(int)response.StatusCode}.");
            }

            if (!response.IsSuccessStatusCode)
            {
                throw new ModelRefusedException(
                    $"The model refused the request ({(int)response.StatusCode}).");
            }

            await using Stream stream = await response.Content
                .ReadAsStreamAsync(cancellationToken);
            using JsonDocument answer = await JsonDocument.ParseAsync(
                stream,
                new JsonDocumentOptions { MaxDepth = 32 },
                cancellationToken);
            return Content(answer.RootElement);
        }
    }

    internal static string Content(JsonElement root)
    {
        if (!root.TryGetProperty("choices", out JsonElement choices)
            || choices.ValueKind != JsonValueKind.Array
            || choices.GetArrayLength() == 0)
        {
            throw new ModelRefusedException("The model gave no choice.");
        }

        JsonElement choice = choices[0];
        string? finish = choice.TryGetProperty(
                "finish_reason",
                out JsonElement reason)
            && reason.ValueKind == JsonValueKind.String
            ? reason.GetString()
            : null;
        if (finish != "stop")
        {
            throw new ModelRefusedException(
                $"The model stopped early ({finish ?? "unknown"}).");
        }

        if (!choice.TryGetProperty("message", out JsonElement message)
            || !message.TryGetProperty("content", out JsonElement content)
            || content.ValueKind != JsonValueKind.String
            || string.IsNullOrWhiteSpace(content.GetString()))
        {
            throw new ModelRefusedException("The model gave no content.");
        }

        return content.GetString()!;
    }
}
