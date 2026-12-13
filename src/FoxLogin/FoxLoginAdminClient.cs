using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net.Http;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using FoxLogin.Internal;
using FoxLogin.Models;

namespace FoxLogin;

public sealed record CreateApplicationRequest
{
    public required string Name { get; init; }
    public required string Region { get; init; }
    public string? Sector { get; init; }
    public List<string>? UserCountries { get; init; }
    public CountryRestriction? CountryRestriction { get; init; }

    /// <summary>The signature algorithm of the application's session tokens: <c>EdDSA</c> (the server's default when null) or <c>ML-DSA-44</c>.</summary>
    public string? TokenAlg { get; init; }
}

/// <summary>The payload of <see cref="FoxLoginAdminClient.UpdateApplicationAsync"/>. Null leaves a value as it is.</summary>
public sealed record UpdateApplicationRequest
{
    public string? Name { get; init; }

    /// <summary>Sign-in settings to change.</summary>
    public UpdateSignInSettings? SignIn { get; init; }
}

/// <summary>The <c>sign_in</c> settings of <see cref="UpdateApplicationRequest"/>. Null leaves a value as it is.</summary>
public sealed record UpdateSignInSettings
{
    /// <summary>
    /// Lets people sign in with their username instead of their email. Needs the <c>username</c>
    /// user field on (<c>400 username_field_off</c> otherwise).
    /// </summary>
    public bool? Username { get; init; }
}

public sealed record CreateUserRequest
{
    public required string Email { get; init; }
    public required string Country { get; init; }
    public string? Name { get; init; }
    /// <summary>Each value is a string or a list of strings; a <c>Dictionary&lt;string, string&gt;</c> converts implicitly.</summary>
    public Labels? Labels { get; init; }
    public string? Password { get; init; }
    public bool EmailVerified { get; init; }
}

/// <summary>The payload of <see cref="FoxLoginAdminClient.CreateInvitationAsync"/>. Only <see cref="Email"/> and <see cref="Country"/> are required.</summary>
public sealed record CreateInvitationRequest
{
    public required string Email { get; init; }

    /// <summary>ISO 3166-1 alpha-2. Decides the region that stores the invitation and the account.</summary>
    public required string Country { get; init; }

    public string? Name { get; init; }
    public IReadOnlyDictionary<string, object?>? Profile { get; init; }
    /// <summary>Each value is a string or a list of strings; a <c>Dictionary&lt;string, string&gt;</c> converts implicitly.</summary>
    public Labels? Labels { get; init; }

    /// <summary>One of the application's redirect URLs; the email links to it with the <c>fit_…</c> token.</summary>
    public string? RedirectUrl { get; init; }

    /// <summary>1-30, default 7.</summary>
    public int? ExpiresInDays { get; init; }

    public string? InviterName { get; init; }
}

/// <summary>The payload of <see cref="FoxLoginAdminClient.BulkInvitationsAsync"/>: the same settings for many addresses.</summary>
public sealed record BulkInvitationsRequest
{
    public required IReadOnlyList<string> Emails { get; init; }
    public required string Country { get; init; }
    /// <summary>Each value is a string or a list of strings; a <c>Dictionary&lt;string, string&gt;</c> converts implicitly.</summary>
    public Labels? Labels { get; init; }
    public string? RedirectUrl { get; init; }
    public int? ExpiresInDays { get; init; }
    public string? InviterName { get; init; }
}

/// <summary>
/// The credentials of your own app at a provider (mode <c>custom</c>). Write-only. Apple uses
/// <see cref="ServicesId"/>, <see cref="TeamId"/>, <see cref="KeyId"/> and
/// <see cref="PrivateKey"/> (the text of the <c>.p8</c> file); the others <see cref="ClientId"/>
/// and <see cref="ClientSecret"/>.
/// </summary>
public sealed record ProviderCredentials
{
    public string? ClientId { get; init; }
    public string? ClientSecret { get; init; }
    public string? ServicesId { get; init; }
    public string? TeamId { get; init; }
    public string? KeyId { get; init; }
    public string? PrivateKey { get; init; }
}

/// <summary>The payload of <see cref="FoxLoginAdminClient.UpdateProviderAsync"/>. Null leaves a value as it is.</summary>
public sealed record UpdateProviderRequest
{
    public bool? Enabled { get; init; }

    /// <summary><c>platform</c> or <c>custom</c>.</summary>
    public string? Mode { get; init; }

    public ProviderCredentials? Credentials { get; init; }
}

/// <summary>
/// Management API client for your backend. Pass a secret key (<c>sk_live_…</c>) for one
/// application, or an organization API key (<c>fk_live_…</c>) for all applications.
/// </summary>
public sealed class FoxLoginAdminClient
{
    private readonly string _base;
    private readonly string _key;
    private readonly HttpClient _httpClient;
    private readonly Discovery _discovery;

    /// <exception cref="FoxLoginError">
    /// Code <c>invalid_api_key</c> when the key starts with neither <c>sk_</c> nor <c>fk_</c>.
    /// </exception>
    public FoxLoginAdminClient(FoxLoginAdminClientOptions options)
    {
        if (options is null) throw new ArgumentNullException(nameof(options));
        var key = options.SecretKey ?? options.ApiKey;
        if (string.IsNullOrEmpty(key)
            || !(key.StartsWith("sk_", StringComparison.Ordinal) || key.StartsWith("fk_", StringComparison.Ordinal)))
        {
            throw new FoxLoginError(
                0,
                "invalid_api_key",
                "Use a secret key (sk_live_…) or an organization API key (fk_live_…).");
        }

        _key = key;
        // Explicit BaseUrl / DiscoveryUrl win; then FOXLOGIN_BASE_URL; then the built-in host.
        var env = FoxLoginEnvironment.BaseUrlUnless(options.GetEnvironmentVariable, options.BaseUrl, options.DiscoveryUrl);
        _base = (options.BaseUrl ?? env ?? DiscoveryDefaults.ManagementApi).TrimEnd('/');
        _httpClient = options.HttpClient ?? new HttpClient();
        var policy = new HostPolicy(options.AllowedHosts, new[] { options.BaseUrl, options.DiscoveryUrl, env });
        _discovery = new Discovery(DiscoveryDefaults.DocumentUrl(options.DiscoveryUrl ?? _base), _httpClient, policy, store: null, options.Clock);
    }

    /// <summary>
    /// The Management API host calls go to: the <c>management_api</c> of the discovery document,
    /// else <see cref="FoxLoginAdminClientOptions.BaseUrl"/> (<c>https://api.foxlogin.app</c>).
    /// </summary>
    public async Task<string> ManagementHostAsync(CancellationToken cancellationToken = default) =>
        (await _discovery.CurrentAsync(cancellationToken).ConfigureAwait(false))?.ManagementApi ?? _base;

    /// <summary>Reads the discovery document now (the client otherwise reads it on first use and caches it). Null when it could not be read.</summary>
    public Task<DiscoveryDocument?> RefreshDiscoveryAsync(CancellationToken cancellationToken = default) =>
        _discovery.RefreshAsync(respectCooldown: false, cancellationToken);

    internal Discovery Discovery => _discovery;

    /// <summary>
    /// Sends any Management API operation of the discovery document by its <c>operationId</c>
    /// (<c>users.sessions.revoke_all</c>, <c>webhooks.list</c>, …), with the same key, error type
    /// and host as the typed methods: operations newer than this package work without an update.
    /// <paramref name="pathParams"/> fill the <c>{name}</c> placeholders of the path (encoded);
    /// <paramref name="query"/> is appended. Returns the JSON answer, or null for an empty one.
    /// Throws <c>unknown_operation</c> for a name neither the document nor this SDK knows, and
    /// <c>operation_not_callable</c> for an operation of another kind of server.
    /// </summary>
    public async Task<JsonElement?> RequestAsync(string operationId, IReadOnlyDictionary<string, string>? pathParams = null,
        IReadOnlyDictionary<string, string>? query = null, object? body = null, CancellationToken cancellationToken = default)
    {
        var element = await CallAsync<JsonElement>(operationId, pathParams, query, body, cancellationToken).ConfigureAwait(false);
        return element.ValueKind == JsonValueKind.Undefined ? null : element;
    }

    private static Dictionary<string, string> P(params (string Key, string Value)[] values) => values.ToDictionary(v => v.Key, v => v.Value);

    private async Task<T?> CallAsync<T>(string operationId, IReadOnlyDictionary<string, string>? pathParams, IReadOnlyDictionary<string, string>? query, object? body, CancellationToken cancellationToken)
    {
        var doc = await _discovery.CurrentAsync(cancellationToken).ConfigureAwait(false);
        var op = Operations.Find(doc, Operations.Management, operationId) ?? throw Operations.Unknown(operationId);
        if (op.Server != "management") throw Operations.NotCallable(operationId, op.Server);
        var host = doc?.ManagementApi ?? _base;
        return await JsonHttp.SendAsync<T>(
            _httpClient,
            Operations.Method(op),
            host + Operations.Fill(operationId, op.Path, pathParams, query),
            new Dictionary<string, string> { ["Authorization"] = "Bearer " + _key },
            body,
            cancellationToken).ConfigureAwait(false);
    }

    public async Task<Application> CreateApplicationAsync(CreateApplicationRequest input, CancellationToken cancellationToken = default)
    {
        var body = new Dictionary<string, object?>
        {
            ["name"] = input.Name,
            ["region"] = input.Region,
            ["sector"] = input.Sector,
            ["user_countries"] = input.UserCountries ?? new List<string>(),
            ["country_restriction"] = input.CountryRestriction,
        };
        if (input.TokenAlg is not null) body["token_alg"] = input.TokenAlg;
        return await CallAsync<Application>("applications.create", null, null, body, cancellationToken).ConfigureAwait(false)
            ?? throw new FoxLoginError(0, "empty_response", "The server returned an empty response.");
    }

    public async Task<IReadOnlyList<Application>> ListApplicationsAsync(CancellationToken cancellationToken = default)
    {
        var result = await CallAsync<ApplicationList>("applications.list", null, null, null, cancellationToken).ConfigureAwait(false);
        return result?.Data ?? new List<Application>();
    }

    public async Task<Application> GetApplicationAsync(string appId, CancellationToken cancellationToken = default)
    {
        return await CallAsync<Application>("applications.get", P(("app_id", appId)), null, null, cancellationToken).ConfigureAwait(false)
            ?? throw new FoxLoginError(0, "empty_response", "The server returned an empty response.");
    }

    /// <summary>
    /// Changes an application's settings (<c>PATCH /v1/applications/{appId}</c>); only the values
    /// set in <paramref name="input"/> are sent. Turning <see cref="UpdateSignInSettings.Username"/>
    /// on needs the <c>username</c> user field on (<c>400 username_field_off</c> otherwise).
    /// </summary>
    public async Task<Application> UpdateApplicationAsync(string appId, UpdateApplicationRequest input, CancellationToken cancellationToken = default)
    {
        if (input is null) throw new ArgumentNullException(nameof(input));
        var body = new Dictionary<string, object?>();
        if (input.Name is not null) body["name"] = input.Name;
        if (input.SignIn is { } signIn)
        {
            var settings = new Dictionary<string, object?>();
            if (signIn.Username is not null) settings["username"] = signIn.Username;
            body["sign_in"] = settings;
        }
        return await CallAsync<Application>("applications.update", P(("app_id", appId)), null, body, cancellationToken).ConfigureAwait(false)
            ?? throw EmptyResponse();
    }

    /// <summary>
    /// Asks Fox Login to verify a session token (<c>POST /v1/applications/{appId}/tokens/verify</c>,
    /// scope <c>users:read</c>). A fallback for platforms that cannot verify an algorithm locally:
    /// <see cref="FoxLoginTokenVerifier"/> stays the default and needs no call. Server only: the
    /// request is refused with <c>403 secret_key_in_browser</c> when it carries <c>Origin</c> or
    /// <c>Sec-Fetch-Site</c>, so never call it from a browser or an app. An invalid token throws
    /// <see cref="FoxLoginError"/> with status 401. Like local verification it does not check
    /// whether the session was revoked.
    /// </summary>
    public async Task<TokenVerification> VerifyTokenAsync(string appId, string token, CancellationToken cancellationToken = default) =>
        await CallAsync<TokenVerification>("applications.tokens.verify", P(("app_id", appId)), null, new { token }, cancellationToken).ConfigureAwait(false)
        ?? throw EmptyResponse();

    /// <summary>
    /// For an organization an AI agent opened over MCP: a link a person opens to claim it
    /// (<c>POST /v1/claim-link</c>). Organization API key (<c>fk_live_…</c>) only. Errors
    /// <c>409 already_claimed</c> and <c>404 not_agent_account</c>.
    /// </summary>
    public async Task<ClaimLink> CreateClaimLinkAsync(CancellationToken cancellationToken = default) =>
        await CallAsync<ClaimLink>("organization.claim_link", null, null, new { }, cancellationToken).ConfigureAwait(false)
        ?? throw EmptyResponse();

    public async Task<User> CreateUserAsync(string appId, CreateUserRequest input, CancellationToken cancellationToken = default)
    {
        var body = new
        {
            email = input.Email,
            country = input.Country,
            name = input.Name,
            labels = input.Labels ?? new Labels(),
            password = input.Password,
            email_verified = input.EmailVerified,
        };
        return await CallAsync<User>("users.create", P(("app_id", appId)), null, body, cancellationToken).ConfigureAwait(false)
            ?? throw new FoxLoginError(0, "empty_response", "The server returned an empty response.");
    }

    public async Task<User> GetUserAsync(string appId, string userId, CancellationToken cancellationToken = default)
    {
        return await CallAsync<User>("users.get", P(("app_id", appId), ("user_id", userId)), null, null, cancellationToken).ConfigureAwait(false)
            ?? throw new FoxLoginError(0, "empty_response", "The server returned an empty response.");
    }

    private static FoxLoginError EmptyResponse() => new(0, "empty_response", "The server returned an empty response.");

    /// <summary>
    /// Fetches up to 100 users by id in one call, across regions. Ids that belong to no user of
    /// the application are in <see cref="UserBatch.NotFound"/>; <see cref="UserBatch.Partial"/>
    /// is true when a region could not be asked.
    /// </summary>
    public async Task<UserBatch> BatchUsersAsync(string appId, IEnumerable<string> ids, CancellationToken cancellationToken = default) =>
        await CallAsync<UserBatch>("users.batch", P(("app_id", appId)), null, new { ids = ids.ToList() }, cancellationToken).ConfigureAwait(false)
        ?? throw EmptyResponse();

    /// <summary>The passkeys of a user.</summary>
    public async Task<IReadOnlyList<Passkey>> ListUserPasskeysAsync(string appId, string userId, CancellationToken cancellationToken = default)
    {
        var list = await CallAsync<PasskeyList>("users.passkeys.list", P(("app_id", appId), ("user_id", userId)), null, null, cancellationToken).ConfigureAwait(false);
        return list?.Data ?? new List<Passkey>();
    }

    /// <summary>Removes a passkey of a user.</summary>
    public async Task DeleteUserPasskeyAsync(string appId, string userId, string passkeyId, CancellationToken cancellationToken = default) =>
        await CallAsync<JsonElement>("users.passkeys.delete", P(("app_id", appId), ("user_id", userId), ("passkey_id", passkeyId)), null, null, cancellationToken).ConfigureAwait(false);

    /// <summary>Invites one person; Fox Login emails the link.</summary>
    public async Task<UserInvitation> CreateInvitationAsync(string appId, CreateInvitationRequest input, CancellationToken cancellationToken = default)
    {
        var body = new Dictionary<string, object?> { ["email"] = input.Email, ["country"] = input.Country };
        if (input.Name is not null) body["name"] = input.Name;
        if (input.Profile is not null) body["profile"] = input.Profile;
        AddInvitationSettings(body, input.Labels, input.RedirectUrl, input.ExpiresInDays, input.InviterName);
        return await CallAsync<UserInvitation>("invitations.create", P(("app_id", appId)), null, body, cancellationToken).ConfigureAwait(false)
            ?? throw EmptyResponse();
    }

    /// <summary>Invites many addresses with the same settings. One address failing does not fail the call: see each item's <see cref="BulkInvitationItem.Status"/>.</summary>
    public async Task<BulkInvitationsResult> BulkInvitationsAsync(string appId, BulkInvitationsRequest input, CancellationToken cancellationToken = default)
    {
        var body = new Dictionary<string, object?> { ["emails"] = input.Emails, ["country"] = input.Country };
        AddInvitationSettings(body, input.Labels, input.RedirectUrl, input.ExpiresInDays, input.InviterName);
        return await CallAsync<BulkInvitationsResult>("invitations.create_bulk", P(("app_id", appId)), null, body, cancellationToken).ConfigureAwait(false)
            ?? throw EmptyResponse();
    }

    private static void AddInvitationSettings(Dictionary<string, object?> body, Labels? labels, string? redirectUrl, int? expiresInDays, string? inviterName)
    {
        if (labels is not null) body["labels"] = labels;
        if (redirectUrl is not null) body["redirect_url"] = redirectUrl;
        if (expiresInDays is not null) body["expires_in_days"] = expiresInDays;
        if (inviterName is not null) body["inviter_name"] = inviterName;
    }

    /// <summary>
    /// The application's invitations, newest first. <paramref name="status"/>: <c>pending</c>,
    /// <c>accepted</c>, <c>revoked</c> or <c>expired</c>; pass <see cref="InvitationList.NextCursor"/>
    /// as <paramref name="cursor"/> for the next page.
    /// </summary>
    public async Task<InvitationList> ListInvitationsAsync(string appId, string? status = null, string? email = null, int? limit = null, string? cursor = null,
        CancellationToken cancellationToken = default)
    {
        var query = new Dictionary<string, string>();
        if (status is not null) query["status"] = status;
        if (email is not null) query["email"] = email;
        if (limit is not null) query["limit"] = limit.Value.ToString(CultureInfo.InvariantCulture);
        if (cursor is not null) query["cursor"] = cursor;
        return await CallAsync<InvitationList>("invitations.list", P(("app_id", appId)), query, null, cancellationToken).ConfigureAwait(false)
            ?? throw EmptyResponse();
    }

    /// <summary>Fetches one invitation.</summary>
    public async Task<UserInvitation> GetInvitationAsync(string appId, string invitationId, CancellationToken cancellationToken = default) =>
        await CallAsync<UserInvitation>("invitations.get", P(("app_id", appId), ("invitation_id", invitationId)), null, null, cancellationToken).ConfigureAwait(false)
        ?? throw EmptyResponse();

    /// <summary>Revokes a pending invitation: its link stops working.</summary>
    public async Task<UserInvitation> RevokeInvitationAsync(string appId, string invitationId, CancellationToken cancellationToken = default) =>
        await CallAsync<UserInvitation>("invitations.revoke", P(("app_id", appId), ("invitation_id", invitationId)), null, null, cancellationToken).ConfigureAwait(false)
        ?? throw EmptyResponse();

    /// <summary>Sends the invitation email again.</summary>
    public async Task<UserInvitation> ResendInvitationAsync(string appId, string invitationId, CancellationToken cancellationToken = default) =>
        await CallAsync<UserInvitation>("invitations.resend", P(("app_id", appId), ("invitation_id", invitationId)), null, null, cancellationToken).ConfigureAwait(false)
        ?? throw EmptyResponse();

    /// <summary>The social login providers of an application and their state.</summary>
    public async Task<IReadOnlyList<SocialProvider>> ListProvidersAsync(string appId, CancellationToken cancellationToken = default)
    {
        var list = await CallAsync<SocialProviderList>("applications.providers.list", P(("app_id", appId)), null, null, cancellationToken).ConfigureAwait(false);
        return list?.Data ?? new List<SocialProvider>();
    }

    /// <summary>One provider: <c>google</c>, <c>microsoft</c>, <c>github</c> or <c>apple</c>.</summary>
    public async Task<SocialProvider> GetProviderAsync(string appId, string provider, CancellationToken cancellationToken = default) =>
        await CallAsync<SocialProvider>("applications.providers.get", P(("app_id", appId), ("provider", provider)), null, null, cancellationToken).ConfigureAwait(false)
        ?? throw EmptyResponse();

    /// <summary>
    /// Turns a provider on or off and sets its mode (<c>platform</c>: Fox Login's own app,
    /// <c>custom</c>: yours, with credentials). Secrets are write-only: they are never returned.
    /// </summary>
    public async Task<SocialProvider> UpdateProviderAsync(string appId, string provider, UpdateProviderRequest input, CancellationToken cancellationToken = default)
    {
        var body = new Dictionary<string, object?>();
        if (input.Enabled is not null) body["enabled"] = input.Enabled;
        if (input.Mode is not null) body["mode"] = input.Mode;
        if (input.Credentials is { } c)
        {
            var credentials = new Dictionary<string, object?>();
            if (c.ClientId is not null) credentials["client_id"] = c.ClientId;
            if (c.ClientSecret is not null) credentials["client_secret"] = c.ClientSecret;
            if (c.ServicesId is not null) credentials["services_id"] = c.ServicesId;
            if (c.TeamId is not null) credentials["team_id"] = c.TeamId;
            if (c.KeyId is not null) credentials["key_id"] = c.KeyId;
            if (c.PrivateKey is not null) credentials["private_key"] = c.PrivateKey;
            body["credentials"] = credentials;
        }
        return await CallAsync<SocialProvider>("applications.providers.set", P(("app_id", appId), ("provider", provider)), null, body, cancellationToken).ConfigureAwait(false)
            ?? throw EmptyResponse();
    }
}
