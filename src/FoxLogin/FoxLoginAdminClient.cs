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
        _base = (options.BaseUrl ?? FoxLoginTokenVerifier.Issuer).TrimEnd('/');
        _httpClient = options.HttpClient ?? new HttpClient();
    }

    private Task<T?> CallAsync<T>(HttpMethod method, string path, object? body, CancellationToken cancellationToken) =>
        JsonHttp.SendAsync<T>(
            _httpClient,
            method,
            _base + "/v1" + path,
            new Dictionary<string, string> { ["Authorization"] = "Bearer " + _key },
            body,
            cancellationToken);

    public async Task<Application> CreateApplicationAsync(CreateApplicationRequest input, CancellationToken cancellationToken = default)
    {
        var body = new
        {
            name = input.Name,
            region = input.Region,
            sector = input.Sector,
            user_countries = input.UserCountries ?? new List<string>(),
            country_restriction = input.CountryRestriction,
        };
        return await CallAsync<Application>(HttpMethod.Post, "/applications", body, cancellationToken).ConfigureAwait(false)
            ?? throw new FoxLoginError(0, "empty_response", "The server returned an empty response.");
    }

    public async Task<IReadOnlyList<Application>> ListApplicationsAsync(CancellationToken cancellationToken = default)
    {
        var result = await CallAsync<ApplicationList>(HttpMethod.Get, "/applications", null, cancellationToken).ConfigureAwait(false);
        return result?.Data ?? new List<Application>();
    }

    public async Task<Application> GetApplicationAsync(string appId, CancellationToken cancellationToken = default)
    {
        return await CallAsync<Application>(HttpMethod.Get, $"/applications/{Uri.EscapeDataString(appId)}", null, cancellationToken).ConfigureAwait(false)
            ?? throw new FoxLoginError(0, "empty_response", "The server returned an empty response.");
    }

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
        return await CallAsync<User>(HttpMethod.Post, $"/applications/{Uri.EscapeDataString(appId)}/users", body, cancellationToken).ConfigureAwait(false)
            ?? throw new FoxLoginError(0, "empty_response", "The server returned an empty response.");
    }

    public async Task<User> GetUserAsync(string appId, string userId, CancellationToken cancellationToken = default)
    {
        var path = $"/applications/{Uri.EscapeDataString(appId)}/users/{Uri.EscapeDataString(userId)}";
        return await CallAsync<User>(HttpMethod.Get, path, null, cancellationToken).ConfigureAwait(false)
            ?? throw new FoxLoginError(0, "empty_response", "The server returned an empty response.");
    }

    private static string App(string appId, string rest = "") => $"/applications/{Uri.EscapeDataString(appId)}{rest}";

    private static FoxLoginError EmptyResponse() => new(0, "empty_response", "The server returned an empty response.");

    /// <summary>
    /// Fetches up to 100 users by id in one call, across regions. Ids that belong to no user of
    /// the application are in <see cref="UserBatch.NotFound"/>; <see cref="UserBatch.Partial"/>
    /// is true when a region could not be asked.
    /// </summary>
    public async Task<UserBatch> BatchUsersAsync(string appId, IEnumerable<string> ids, CancellationToken cancellationToken = default) =>
        await CallAsync<UserBatch>(HttpMethod.Post, App(appId, "/users/batch"), new { ids = ids.ToList() }, cancellationToken).ConfigureAwait(false)
        ?? throw EmptyResponse();

    /// <summary>The passkeys of a user.</summary>
    public async Task<IReadOnlyList<Passkey>> ListUserPasskeysAsync(string appId, string userId, CancellationToken cancellationToken = default)
    {
        var list = await CallAsync<PasskeyList>(HttpMethod.Get, App(appId, $"/users/{Uri.EscapeDataString(userId)}/passkeys"), null, cancellationToken).ConfigureAwait(false);
        return list?.Data ?? new List<Passkey>();
    }

    /// <summary>Removes a passkey of a user.</summary>
    public async Task DeleteUserPasskeyAsync(string appId, string userId, string passkeyId, CancellationToken cancellationToken = default) =>
        await CallAsync<JsonElement>(HttpMethod.Delete, App(appId, $"/users/{Uri.EscapeDataString(userId)}/passkeys/{Uri.EscapeDataString(passkeyId)}"), null, cancellationToken).ConfigureAwait(false);

    /// <summary>Invites one person; Fox Login emails the link.</summary>
    public async Task<UserInvitation> CreateInvitationAsync(string appId, CreateInvitationRequest input, CancellationToken cancellationToken = default)
    {
        var body = new Dictionary<string, object?> { ["email"] = input.Email, ["country"] = input.Country };
        if (input.Name is not null) body["name"] = input.Name;
        if (input.Profile is not null) body["profile"] = input.Profile;
        AddInvitationSettings(body, input.Labels, input.RedirectUrl, input.ExpiresInDays, input.InviterName);
        return await CallAsync<UserInvitation>(HttpMethod.Post, App(appId, "/invitations"), body, cancellationToken).ConfigureAwait(false)
            ?? throw EmptyResponse();
    }

    /// <summary>Invites many addresses with the same settings. One address failing does not fail the call: see each item's <see cref="BulkInvitationItem.Status"/>.</summary>
    public async Task<BulkInvitationsResult> BulkInvitationsAsync(string appId, BulkInvitationsRequest input, CancellationToken cancellationToken = default)
    {
        var body = new Dictionary<string, object?> { ["emails"] = input.Emails, ["country"] = input.Country };
        AddInvitationSettings(body, input.Labels, input.RedirectUrl, input.ExpiresInDays, input.InviterName);
        return await CallAsync<BulkInvitationsResult>(HttpMethod.Post, App(appId, "/invitations/bulk"), body, cancellationToken).ConfigureAwait(false)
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
        var query = new List<string>();
        if (status is not null) query.Add("status=" + Uri.EscapeDataString(status));
        if (email is not null) query.Add("email=" + Uri.EscapeDataString(email));
        if (limit is not null) query.Add("limit=" + limit.Value.ToString(CultureInfo.InvariantCulture));
        if (cursor is not null) query.Add("cursor=" + Uri.EscapeDataString(cursor));
        var path = App(appId, "/invitations") + (query.Count == 0 ? "" : "?" + string.Join("&", query));
        return await CallAsync<InvitationList>(HttpMethod.Get, path, null, cancellationToken).ConfigureAwait(false)
            ?? throw EmptyResponse();
    }

    /// <summary>Fetches one invitation.</summary>
    public async Task<UserInvitation> GetInvitationAsync(string appId, string invitationId, CancellationToken cancellationToken = default) =>
        await CallAsync<UserInvitation>(HttpMethod.Get, App(appId, $"/invitations/{Uri.EscapeDataString(invitationId)}"), null, cancellationToken).ConfigureAwait(false)
        ?? throw EmptyResponse();

    /// <summary>Revokes a pending invitation: its link stops working.</summary>
    public async Task<UserInvitation> RevokeInvitationAsync(string appId, string invitationId, CancellationToken cancellationToken = default) =>
        await CallAsync<UserInvitation>(HttpMethod.Post, App(appId, $"/invitations/{Uri.EscapeDataString(invitationId)}/revoke"), null, cancellationToken).ConfigureAwait(false)
        ?? throw EmptyResponse();

    /// <summary>Sends the invitation email again.</summary>
    public async Task<UserInvitation> ResendInvitationAsync(string appId, string invitationId, CancellationToken cancellationToken = default) =>
        await CallAsync<UserInvitation>(HttpMethod.Post, App(appId, $"/invitations/{Uri.EscapeDataString(invitationId)}/resend"), null, cancellationToken).ConfigureAwait(false)
        ?? throw EmptyResponse();

    /// <summary>The social login providers of an application and their state.</summary>
    public async Task<IReadOnlyList<SocialProvider>> ListProvidersAsync(string appId, CancellationToken cancellationToken = default)
    {
        var list = await CallAsync<SocialProviderList>(HttpMethod.Get, App(appId, "/providers"), null, cancellationToken).ConfigureAwait(false);
        return list?.Data ?? new List<SocialProvider>();
    }

    /// <summary>One provider: <c>google</c>, <c>microsoft</c>, <c>github</c> or <c>apple</c>.</summary>
    public async Task<SocialProvider> GetProviderAsync(string appId, string provider, CancellationToken cancellationToken = default) =>
        await CallAsync<SocialProvider>(HttpMethod.Get, App(appId, $"/providers/{Uri.EscapeDataString(provider)}"), null, cancellationToken).ConfigureAwait(false)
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
        return await CallAsync<SocialProvider>(HttpMethod.Put, App(appId, $"/providers/{Uri.EscapeDataString(provider)}"), body, cancellationToken).ConfigureAwait(false)
            ?? throw EmptyResponse();
    }
}
