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

namespace FoxLogin.Server;

/// <summary>
/// The server entry point: the Management API client for your backend only. Pass a secret key
/// (<c>sk_live_…</c>) for one application, or an organization API key (<c>fk_live_…</c>) for all
/// applications. Verify end-user tokens with <see cref="FoxLoginTokens"/>.
/// <see cref="FoxLogin.FoxLoginAdminClient"/>, the name of earlier versions, is a subclass with the same API.
///
/// <code>
/// using FoxLogin.Server;
///
/// var claims = await FoxLoginTokens.VerifyAsync(bearer, new VerifyOptions { ApplicationId = "app_…" });
/// var fox = new FoxLoginServer(new FoxLoginAdminClientOptions { SecretKey = secretKey });
/// </code>
/// </summary>
public class FoxLoginServer
{
    private readonly string _base;
    private readonly string _key;
    private readonly HttpClient _httpClient;
    private readonly Discovery _discovery;

    /// <exception cref="FoxLoginError">
    /// Code <c>invalid_api_key</c> when the key starts with neither <c>sk_</c> nor <c>fk_</c>.
    /// </exception>
    public FoxLoginServer(FoxLoginAdminClientOptions options)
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

    private async Task<T?> CallAsync<T>(string operationId, IReadOnlyDictionary<string, string>? pathParams, IReadOnlyDictionary<string, string>? query, object? body, CancellationToken cancellationToken,
        string? rawQuery = null)
    {
        var doc = await _discovery.CurrentAsync(cancellationToken).ConfigureAwait(false);
        var op = Operations.Find(doc, Operations.Management, operationId) ?? throw Operations.Unknown(operationId);
        if (op.Server != "management") throw Operations.NotCallable(operationId, op.Server);
        var host = doc?.ManagementApi ?? _base;
        return await JsonHttp.SendAsync<T>(
            _httpClient,
            Operations.Method(op),
            host + Operations.Fill(operationId, op.Path, pathParams, query) + (rawQuery is null ? "" : (op.Path.Contains('?') ? "&" : "?") + rawQuery),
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

    /// <summary>
    /// Creates a user with an email, a phone number and/or a username (at least one;
    /// <c>400 missing_identifier</c> otherwise). Identifiers cannot be changed with a user update
    /// later (<c>409 identifier_change_required</c>): use <see cref="AddUserIdentifierAsync"/> and its siblings.
    /// </summary>
    public async Task<User> CreateUserAsync(string appId, CreateUserRequest input, CancellationToken cancellationToken = default)
    {
        if (input is null) throw new ArgumentNullException(nameof(input));
        var body = new Dictionary<string, object?>
        {
            ["country"] = input.Country,
            ["labels"] = input.Labels ?? new Labels(),
            ["email_verified"] = input.EmailVerified,
        };
        if (input.Email is not null) body["email"] = input.Email;
        if (input.Phone is not null) body["phone"] = input.Phone;
        if (input.Username is not null) body["username"] = input.Username;
        if (input.Name is not null) body["name"] = input.Name;
        if (input.Password is not null) body["password"] = input.Password;
        if (input.PhoneVerified is not null) body["phone_verified"] = input.PhoneVerified;
        if (input.Profile is not null) body["profile"] = input.Profile;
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
    /// Lists users, newest first by default, across regions (<c>GET /v1/applications/{appId}/users</c>).
    /// <see cref="ListUsersQuery.EmailVerified"/> / <see cref="ListUsersQuery.PhoneVerified"/>
    /// <c>false</c> find users whose email / phone is not verified.
    /// </summary>
    public async Task<UserPage> ListUsersAsync(string appId, ListUsersQuery? query = null, CancellationToken cancellationToken = default)
    {
        var q = new List<KeyValuePair<string, string>>();
        if (query is not null)
        {
            if (query.Q is not null) q.Add(new("q", query.Q));
            if (query.Email is not null) q.Add(new("email", query.Email));
            foreach (var label in query.Labels ?? Array.Empty<string>()) q.Add(new("label", label));
            if (query.EmailVerified is { } ev) q.Add(new("email_verified", ev ? "true" : "false"));
            if (query.PhoneVerified is { } pv) q.Add(new("phone_verified", pv ? "true" : "false"));
            if (query.Sort is not null) q.Add(new("sort", query.Sort));
            if (query.Limit is { } limit) q.Add(new("limit", limit.ToString(CultureInfo.InvariantCulture)));
            if (query.Cursor is not null) q.Add(new("cursor", query.Cursor));
            if (query.Count) q.Add(new("count", "true"));
        }
        // Several label filters repeat the key: the query is built here, not from a dictionary.
        var suffix = q.Count == 0 ? null : string.Join("&", q.Select(kv => Uri.EscapeDataString(kv.Key) + "=" + Uri.EscapeDataString(kv.Value)));
        return await CallAsync<UserPage>("users.list", P(("app_id", appId)), null, null, cancellationToken, suffix).ConfigureAwait(false)
            ?? throw EmptyResponse();
    }

    /// <summary>
    /// Replaces a user's labels (<c>PUT /v1/applications/{appId}/users/{userId}/labels</c>); the
    /// next session token carries them. End users cannot pick labels at sign-up: when your app
    /// lets people choose one, your backend calls this with the choice. Returns the stored labels.
    /// </summary>
    public async Task<Labels> SetLabelsAsync(string appId, string userId, Labels labels, CancellationToken cancellationToken = default) =>
        await CallAsync<Labels>("users.labels.set", P(("app_id", appId), ("user_id", userId)), null, labels ?? new Labels(), cancellationToken).ConfigureAwait(false)
        ?? throw EmptyResponse();

    /// <summary>A user's identifiers (emails, phones, usernames) with their verified state, primary flag, source and state.</summary>
    public async Task<IReadOnlyList<Identifier>> ListUserIdentifiersAsync(string appId, string userId, CancellationToken cancellationToken = default)
    {
        var answer = await CallAsync<JsonElement>("users.identifiers.list", P(("app_id", appId), ("user_id", userId)), null, null, cancellationToken).ConfigureAwait(false);
        if (answer.ValueKind == JsonValueKind.Array) return answer.Deserialize<List<Identifier>>() ?? new List<Identifier>();
        if (answer.ValueKind == JsonValueKind.Object)
        {
            foreach (var name in new[] { "identifiers", "data" })
            {
                if (answer.TryGetProperty(name, out var list) && list.ValueKind == JsonValueKind.Array) return list.Deserialize<List<Identifier>>() ?? new List<Identifier>();
            }
        }
        return new List<Identifier>();
    }

    /// <summary>
    /// Adds an identifier to a user as the owner (<c>source=owner</c>, unverified unless set);
    /// the user's existing channels are notified. A Support-role member's call answers
    /// <c>202 approval_requested</c> (<see cref="IdentifierWriteResult.IsApprovalRequested"/>).
    /// </summary>
    public async Task<IdentifierWriteResult> AddUserIdentifierAsync(string appId, string userId, AddIdentifierRequest input, CancellationToken cancellationToken = default)
    {
        var body = new Dictionary<string, object?> { ["kind"] = input.Kind, ["value"] = input.Value };
        if (input.Verified is not null) body["verified"] = input.Verified;
        if (input.Primary is not null) body["primary"] = input.Primary;
        return await CallAsync<IdentifierWriteResult>("users.identifiers.create", P(("app_id", appId), ("user_id", userId)), null, body, cancellationToken).ConfigureAwait(false)
            ?? new IdentifierWriteResult();
    }

    /// <summary>Changes a user's identifier as the owner (<c>PATCH …/identifiers/{identifierId}</c>). May answer <c>approval_requested</c>.</summary>
    public async Task<IdentifierWriteResult> UpdateUserIdentifierAsync(string appId, string userId, string identifierId, UpdateIdentifierRequest input,
        CancellationToken cancellationToken = default)
    {
        var body = new Dictionary<string, object?>();
        if (input.Value is not null) body["value"] = input.Value;
        if (input.Verified is not null) body["verified"] = input.Verified;
        if (input.Primary is not null) body["primary"] = input.Primary;
        return await CallAsync<IdentifierWriteResult>("users.identifiers.update", P(("app_id", appId), ("user_id", userId), ("identifier_id", identifierId)), null, body, cancellationToken).ConfigureAwait(false)
            ?? new IdentifierWriteResult();
    }

    /// <summary>
    /// Removes a user's identifier as the owner. The last identifier (<c>409 last_identifier</c>)
    /// and the last of a required kind (<c>409 required_identifier</c>) stay. May answer <c>approval_requested</c>.
    /// </summary>
    public async Task<IdentifierWriteResult> DeleteUserIdentifierAsync(string appId, string userId, string identifierId, CancellationToken cancellationToken = default) =>
        await CallAsync<IdentifierWriteResult>("users.identifiers.delete", P(("app_id", appId), ("user_id", userId), ("identifier_id", identifierId)), null, null, cancellationToken).ConfigureAwait(false)
        ?? new IdentifierWriteResult();

    /// <summary>Lifts the freeze a dispute put on a user's identifier changes. May answer <c>approval_requested</c>.</summary>
    public async Task<IdentifierWriteResult> UnfreezeUserAsync(string appId, string userId, CancellationToken cancellationToken = default) =>
        await CallAsync<IdentifierWriteResult>("users.unfreeze", P(("app_id", appId), ("user_id", userId)), null, new { }, cancellationToken).ConfigureAwait(false)
        ?? new IdentifierWriteResult();

    /// <summary>
    /// Checks a Fox Login link token (magic link, password reset, verification, invitation)
    /// before acting on it in your backend (<c>POST /v1/links/verify</c>, secret key only): the
    /// identifier it was sent to must still belong to the same user, and, when given, to
    /// <see cref="LinkExpectations.ExpectEmail"/> / <see cref="LinkExpectations.ExpectUserId"/>.
    /// A link whose identifier changed or whose user is gone throws <c>410 link_stale</c>.
    /// </summary>
    public async Task<LinkVerification> VerifyLinkAsync(string token, LinkExpectations? expect = null, CancellationToken cancellationToken = default)
    {
        var body = new Dictionary<string, object?> { ["token"] = token };
        if (expect?.ExpectEmail is not null) body["expect_email"] = expect.ExpectEmail;
        if (expect?.ExpectUserId is not null) body["expect_user_id"] = expect.ExpectUserId;
        return await CallAsync<LinkVerification>("links.verify", null, null, body, cancellationToken).ConfigureAwait(false)
            ?? throw EmptyResponse();
    }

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
