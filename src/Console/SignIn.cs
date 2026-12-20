using System.Buffers.Text;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Azure;
using Azure.Core;
using Azure.Storage.Blobs;
using Azure.Storage.Blobs.Models;

namespace Augur.OperatorConsole;

// How the console sends an approver to Microsoft Entra to sign in for Azure
// Resource Manager. The registration has no secret: the console proves who
// it is with a token of its own managed identity.
public sealed record SignInOptions(
    string Authority,
    string TenantId,
    string ClientId,
    string RedirectUri,
    string ArmEndpoint)
{
    public const string AssertionScope = "api://AzureADTokenExchange/.default";

    private static readonly Regex Host = new(
        "^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?" +
        "(?:\\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$",
        RegexOptions.CultureInvariant);

    // The sign-in address and the Azure Resource Manager address come from
    // the deployment, so they are never guessed here.
    public bool Configured =>
        Guid.TryParse(TenantId, out _)
        && Guid.TryParse(ClientId, out _)
        && RedirectUri.Length > 0
        && Authority.Length > 0
        && ArmEndpoint.Length > 0;

    // Azure Resource Manager accepts the token for this scope, which belongs
    // to the older Azure Service Management application.
    public string ArmScope =>
        ArmEndpoint.TrimEnd('/') + "/user_impersonation";

    public string Scopes => "openid profile " + ArmScope;

    public static SignInOptions FromSettings(
        string? authority,
        string? tenantId,
        string? clientId,
        string? publicHost,
        string? armEndpoint)
    {
        string host = (publicHost ?? string.Empty).Trim().ToLowerInvariant();
        string redirect = Host.IsMatch(host)
            ? string.Concat(
                Uri.UriSchemeHttps,
                Uri.SchemeDelimiter,
                host,
                "/arm/return")
            : string.Empty;
        return new SignInOptions(
            Https(authority),
            (tenantId ?? string.Empty).Trim(),
            (clientId ?? string.Empty).Trim(),
            redirect,
            Https(armEndpoint));
    }

    public static SignInOptions NotConfigured { get; } =
        new(string.Empty, string.Empty, string.Empty, string.Empty,
            string.Empty);

    private static string Https(string? value)
    {
        return Uri.TryCreate(value?.Trim(), UriKind.Absolute, out Uri? uri)
            && uri.Scheme == Uri.UriSchemeHttps
            && uri.IsDefaultPort
            && string.IsNullOrEmpty(uri.UserInfo)
            && (uri.AbsolutePath == "/" || uri.AbsolutePath.Length == 0)
            && string.IsNullOrEmpty(uri.Query)
                ? uri.GetLeftPart(UriPartial.Authority)
                : string.Empty;
    }
}

public sealed record SignInItem(string Id, string Hash);

// What the console remembers between sending the person to Microsoft Entra
// and the return. It is read and deleted in one step, so a return can use it
// once.
public sealed record SignInRecord(
    string State,
    string Nonce,
    string CodeVerifier,
    string BindingHash,
    string ObjectId,
    string? Name,
    IReadOnlyList<SignInItem> Items,
    IReadOnlyList<DecisionResult> Refused,
    DateTimeOffset CreatedAt,
    DateTimeOffset ExpiresAt);

public sealed record SignInResult(
    string Id,
    string ObjectId,
    IReadOnlyList<DecisionResult> Results,
    DateTimeOffset CreatedAt);

public sealed record SignInRequest(
    Approver Approver,
    IReadOnlyList<SignInItem> Items,
    IReadOnlyList<DecisionResult> Refused);

public sealed record SignInStart(string AuthorizeUrl, string Binding);

// What came back from Microsoft Entra: the person's own Azure token, held in
// memory for the one request that uses it, and what the ID token says about
// the person.
public sealed record SignInGrant(
    string AccessToken,
    string ObjectId,
    IReadOnlySet<string> Groups,
    bool GroupsOverflow);

public sealed class SignInException(string message) : Exception(message);

public interface IApprovalSignIn
{
    bool Configured { get; }

    Task<SignInStart> StartAsync(
        SignInRequest request,
        CancellationToken cancellationToken);

    Task<SignInRecord?> TakeAsync(
        string state,
        CancellationToken cancellationToken);

    bool BindingMatches(SignInRecord record, string? binding);

    Task<SignInGrant> RedeemAsync(
        SignInRecord record,
        string code,
        CancellationToken cancellationToken);

    Task PutResultAsync(
        SignInResult result,
        CancellationToken cancellationToken);

    Task<SignInResult?> TakeResultAsync(
        string id,
        CancellationToken cancellationToken);
}

public interface ISignInStore
{
    Task CreateAsync(
        SignInRecord record,
        CancellationToken cancellationToken);

    Task<SignInRecord?> TakeAsync(
        string state,
        CancellationToken cancellationToken);

    Task PutResultAsync(
        SignInResult result,
        CancellationToken cancellationToken);

    Task<SignInResult?> TakeResultAsync(
        string id,
        CancellationToken cancellationToken);
}

public sealed partial class BlobSignInStore(BlobContainerClient container)
    : ISignInStore
{
    private static readonly JsonSerializerOptions Json =
        new(JsonSerializerDefaults.Web);

    [GeneratedRegex("^[A-Za-z0-9_-]{16,128}$")]
    private static partial Regex Token();

    public async Task CreateAsync(
        SignInRecord record,
        CancellationToken cancellationToken)
    {
        await PurgeAsync(record.CreatedAt, cancellationToken);
        await container.GetBlobClient($"signin/{record.State}.json")
            .UploadAsync(
                new BinaryData(
                    JsonSerializer.SerializeToUtf8Bytes(record, Json)),
                new BlobUploadOptions
                {
                    Conditions = new BlobRequestConditions
                    {
                        IfNoneMatch = ETag.All,
                    },
                },
                cancellationToken);
    }

    public Task<SignInRecord?> TakeAsync(
        string state,
        CancellationToken cancellationToken)
    {
        return TakeAsync<SignInRecord>(
            $"signin/{state}.json",
            state,
            cancellationToken);
    }

    public async Task PutResultAsync(
        SignInResult result,
        CancellationToken cancellationToken)
    {
        await container.GetBlobClient($"result/{result.Id}.json")
            .UploadAsync(
                new BinaryData(
                    JsonSerializer.SerializeToUtf8Bytes(result, Json)),
                overwrite: true,
                cancellationToken);
    }

    public Task<SignInResult?> TakeResultAsync(
        string id,
        CancellationToken cancellationToken)
    {
        return TakeAsync<SignInResult>(
            $"result/{id}.json",
            id,
            cancellationToken);
    }

    // Read, then delete only if nobody else did in between: the one caller
    // whose delete succeeds is the one that gets the record.
    private async Task<T?> TakeAsync<T>(
        string name,
        string key,
        CancellationToken cancellationToken)
        where T : class
    {
        if (!Token().IsMatch(key))
        {
            return null;
        }

        BlobClient blob = container.GetBlobClient(name);
        try
        {
            Response<BlobDownloadResult> response =
                await blob.DownloadContentAsync(cancellationToken);
            await blob.DeleteAsync(
                DeleteSnapshotsOption.None,
                new BlobRequestConditions
                {
                    IfMatch = response.Value.Details.ETag,
                },
                cancellationToken);
            return JsonSerializer.Deserialize<T>(
                response.Value.Content.ToMemory().Span,
                Json);
        }
        catch (RequestFailedException exception)
            when (exception.Status is 404 or 409 or 412)
        {
            return null;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    // Flows that were started and never finished leave a record behind.
    private async Task PurgeAsync(
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        int removed = 0;
        try
        {
            await foreach (BlobItem item in container.GetBlobsAsync(
                BlobTraits.None,
                BlobStates.None,
                "signin/",
                cancellationToken))
            {
                if (item.Properties.CreatedOn is { } created
                    && now - created > TimeSpan.FromHours(1))
                {
                    await container.GetBlobClient(item.Name)
                        .DeleteIfExistsAsync(
                            cancellationToken: cancellationToken);
                    if (++removed >= 20)
                    {
                        return;
                    }
                }
            }
        }
        catch (RequestFailedException)
        {
            // Tidying is best effort and never blocks a sign-in.
        }
    }
}

public sealed class DelegatedSignIn(
    SignInOptions options,
    TokenCredential credential,
    HttpClient http,
    ISignInStore store,
    TimeProvider timeProvider) : IApprovalSignIn
{
    public static readonly TimeSpan StateLifetime = TimeSpan.FromMinutes(10);

    private const int MaximumResponseBytes = 256 * 1024;

    public bool Configured => options.Configured;

    public async Task<SignInStart> StartAsync(
        SignInRequest request,
        CancellationToken cancellationToken)
    {
        if (!Configured)
        {
            throw new SignInException("Sign-in for approvals is not set up.");
        }

        string state = Random(32);
        string nonce = Random(24);
        string verifier = Random(32);
        string binding = Random(24);
        DateTimeOffset now = timeProvider.GetUtcNow();
        await store.CreateAsync(
            new SignInRecord(
                state,
                nonce,
                verifier,
                Hash(binding),
                request.Approver.ObjectId,
                request.Approver.Name,
                request.Items,
                request.Refused,
                now,
                now + StateLifetime),
            cancellationToken);

        string challenge = Base64Url.EncodeToString(
            SHA256.HashData(Encoding.ASCII.GetBytes(verifier)));
        string url =
            $"{options.Authority}/{options.TenantId}/oauth2/v2.0/authorize" +
            $"?client_id={options.ClientId}" +
            "&response_type=code" +
            "&response_mode=query" +
            $"&redirect_uri={Uri.EscapeDataString(options.RedirectUri)}" +
            $"&scope={Uri.EscapeDataString(options.Scopes)}" +
            $"&state={state}" +
            $"&nonce={nonce}" +
            $"&code_challenge={challenge}" +
            "&code_challenge_method=S256";
        return new SignInStart(url, binding);
    }

    public async Task<SignInRecord?> TakeAsync(
        string state,
        CancellationToken cancellationToken)
    {
        SignInRecord? record = await store.TakeAsync(
            state,
            cancellationToken);
        return record is not null
            && timeProvider.GetUtcNow() < record.ExpiresAt
                ? record
                : null;
    }

    public bool BindingMatches(SignInRecord record, string? binding)
    {
        return !string.IsNullOrEmpty(binding)
            && Same(Hash(binding), record.BindingHash);
    }

    public async Task<SignInGrant> RedeemAsync(
        SignInRecord record,
        string code,
        CancellationToken cancellationToken)
    {
        AccessToken assertion = await credential.GetTokenAsync(
            new TokenRequestContext([SignInOptions.AssertionScope]),
            cancellationToken);
        using var content = new FormUrlEncodedContent(
            new Dictionary<string, string>
            {
                ["client_id"] = options.ClientId,
                ["scope"] = options.Scopes,
                ["code"] = code,
                ["redirect_uri"] = options.RedirectUri,
                ["grant_type"] = "authorization_code",
                ["code_verifier"] = record.CodeVerifier,
                ["client_assertion_type"] =
                    "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                ["client_assertion"] = assertion.Token,
            });
        (HttpStatusCode status, byte[] body) = await PostTokenAsync(
            content,
            cancellationToken);
        if (status != HttpStatusCode.OK)
        {
            throw new SignInException(
                "Microsoft Entra did not accept the sign-in.");
        }

        JsonDocument document;
        try
        {
            document = JsonDocument.Parse(
                body,
                new JsonDocumentOptions { MaxDepth = 8 });
        }
        catch (JsonException)
        {
            throw new SignInException(
                "Microsoft Entra answered in a shape Augur does not know.");
        }

        using (document)
        {
            JsonElement root = document.RootElement;
            string? type = Text(root, "token_type");
            string? access = Text(root, "access_token");
            string? id = Text(root, "id_token");
            string scope = Text(root, "scope") ?? string.Empty;
            if (!string.Equals(
                    type,
                    "Bearer",
                    StringComparison.OrdinalIgnoreCase)
                || string.IsNullOrEmpty(access)
                || string.IsNullOrEmpty(id)
                || !scope.Contains(
                    "user_impersonation",
                    StringComparison.OrdinalIgnoreCase))
            {
                throw new SignInException(
                    "Microsoft Entra did not return the Azure sign-in.");
            }

            (string objectId, IReadOnlySet<string> groups, bool overflow) =
                CheckIdToken(id, record);
            return new SignInGrant(access, objectId, groups, overflow);
        }
    }

    public Task PutResultAsync(
        SignInResult result,
        CancellationToken cancellationToken)
    {
        return store.PutResultAsync(result, cancellationToken);
    }

    public Task<SignInResult?> TakeResultAsync(
        string id,
        CancellationToken cancellationToken)
    {
        return store.TakeResultAsync(id, cancellationToken);
    }

    // The ID token comes straight from the token endpoint over TLS, so its
    // signature is not checked again (OpenID Connect Core, 3.1.3.7). Every
    // claim that ties it to this request and this person is.
    private (string, IReadOnlySet<string>, bool) CheckIdToken(
        string token,
        SignInRecord record)
    {
        string[] parts = token.Split('.');
        if (parts.Length != 3)
        {
            throw new SignInException("The sign-in answer is not valid.");
        }

        JsonDocument claims;
        try
        {
            claims = JsonDocument.Parse(
                Base64Url.DecodeFromChars(parts[1]),
                new JsonDocumentOptions { MaxDepth = 8 });
        }
        catch (Exception exception)
            when (exception is JsonException or FormatException)
        {
            throw new SignInException("The sign-in answer is not valid.");
        }

        using (claims)
        {
            JsonElement root = claims.RootElement;
            DateTimeOffset now = timeProvider.GetUtcNow();
            string expectedIssuer =
                $"{options.Authority}/{options.TenantId}/v2.0";
            if (root.ValueKind != JsonValueKind.Object
                || !string.Equals(
                    Text(root, "iss"),
                    expectedIssuer,
                    StringComparison.OrdinalIgnoreCase)
                || !string.Equals(
                    Text(root, "aud"),
                    options.ClientId,
                    StringComparison.OrdinalIgnoreCase)
                || !string.Equals(
                    Text(root, "tid"),
                    options.TenantId,
                    StringComparison.OrdinalIgnoreCase)
                || !Same(Text(root, "nonce") ?? string.Empty, record.Nonce)
                || !root.TryGetProperty("exp", out JsonElement exp)
                || !exp.TryGetInt64(out long expires)
                || DateTimeOffset.FromUnixTimeSeconds(expires)
                    < now - TimeSpan.FromMinutes(5))
            {
                throw new SignInException(
                    "The sign-in answer does not belong to this request.");
            }

            if (!Guid.TryParse(Text(root, "oid"), out Guid oid)
                || !string.Equals(
                    oid.ToString("D"),
                    record.ObjectId,
                    StringComparison.OrdinalIgnoreCase))
            {
                throw new SignInException(
                    "You signed in as a different account than the one " +
                    "that asked to approve.");
            }

            var groups = new HashSet<string>(
                StringComparer.OrdinalIgnoreCase);
            if (root.TryGetProperty("groups", out JsonElement list)
                && list.ValueKind == JsonValueKind.Array)
            {
                foreach (JsonElement group in list.EnumerateArray())
                {
                    if (group.ValueKind == JsonValueKind.String
                        && Guid.TryParse(group.GetString(), out Guid id))
                    {
                        groups.Add(id.ToString("D"));
                    }
                }
            }

            bool overflow = root.TryGetProperty(
                    "_claim_names",
                    out JsonElement names)
                && names.ValueKind == JsonValueKind.Object
                && names.TryGetProperty("groups", out _);
            return (oid.ToString("D"), groups, overflow);
        }
    }

    private async Task<(HttpStatusCode, byte[])> PostTokenAsync(
        HttpContent content,
        CancellationToken cancellationToken)
    {
        try
        {
            using HttpResponseMessage response = await http.PostAsync(
                $"{options.Authority}/{options.TenantId}/oauth2/v2.0/token",
                content,
                cancellationToken);
            return (
                response.StatusCode,
                await ReadAsync(response, cancellationToken));
        }
        catch (HttpRequestException)
        {
            throw new SignInException(
                "Microsoft Entra could not be reached.");
        }
        catch (TaskCanceledException)
            when (!cancellationToken.IsCancellationRequested)
        {
            throw new SignInException(
                "Microsoft Entra did not answer in time.");
        }
    }

    private static async Task<byte[]> ReadAsync(
        HttpResponseMessage response,
        CancellationToken cancellationToken)
    {
        await using Stream stream = await response.Content
            .ReadAsStreamAsync(cancellationToken);
        using var buffer = new MemoryStream();
        byte[] chunk = new byte[8 * 1024];
        int read;
        while ((read = await stream.ReadAsync(chunk, cancellationToken)) > 0)
        {
            buffer.Write(chunk, 0, read);
            if (buffer.Length > MaximumResponseBytes)
            {
                throw new SignInException(
                    "Microsoft Entra answered with too much data.");
            }
        }

        return buffer.ToArray();
    }

    private static string? Text(JsonElement element, string name)
    {
        return element.ValueKind == JsonValueKind.Object
            && element.TryGetProperty(name, out JsonElement value)
            && value.ValueKind == JsonValueKind.String
                ? value.GetString()
                : null;
    }

    private static string Random(int bytes)
    {
        return Base64Url.EncodeToString(
            RandomNumberGenerator.GetBytes(bytes));
    }

    private static string Hash(string value)
    {
        return Convert.ToHexString(
            SHA256.HashData(Encoding.UTF8.GetBytes(value)));
    }

    private static bool Same(string left, string right)
    {
        return CryptographicOperations.FixedTimeEquals(
            Encoding.UTF8.GetBytes(left),
            Encoding.UTF8.GetBytes(right));
    }
}

public static class SignInHttp
{
    // A redirect would carry the person's token or the console's assertion
    // to another address, so none is followed.
    public static HttpClient Create()
    {
        return new HttpClient(
            new SocketsHttpHandler
            {
                AllowAutoRedirect = false,
                UseCookies = false,
                ConnectTimeout = TimeSpan.FromSeconds(10),
            })
        {
            Timeout = TimeSpan.FromSeconds(20),
        };
    }
}

// What the platform sign-in says about the person, read from the principal
// header that App Service sets after Microsoft Entra signed them in.
public static class ClientPrincipal
{
    public static (IReadOnlySet<string> Groups, bool Overflow) Groups(
        string? header)
    {
        var groups = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (string.IsNullOrWhiteSpace(header) || header.Length > 64 * 1024)
        {
            return (groups, false);
        }

        try
        {
            using JsonDocument document = JsonDocument.Parse(
                Convert.FromBase64String(header),
                new JsonDocumentOptions { MaxDepth = 8 });
            bool overflow = false;
            if (!document.RootElement.TryGetProperty(
                    "claims",
                    out JsonElement claims)
                || claims.ValueKind != JsonValueKind.Array)
            {
                return (groups, false);
            }

            foreach (JsonElement claim in claims.EnumerateArray())
            {
                string? type = claim.TryGetProperty("typ", out JsonElement t)
                    ? t.GetString()
                    : null;
                string? value = claim.TryGetProperty("val", out JsonElement v)
                    ? v.GetString()
                    : null;
                if (type == "groups" && Guid.TryParse(value, out Guid id))
                {
                    groups.Add(id.ToString("D"));
                }
                else if (type == "_claim_names"
                    && value?.Contains("groups", StringComparison.Ordinal) == true)
                {
                    overflow = true;
                }
            }

            return (groups, overflow);
        }
        catch (Exception exception)
            when (exception is JsonException or FormatException)
        {
            return (groups, false);
        }
    }
}
