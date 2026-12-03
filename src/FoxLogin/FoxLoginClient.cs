using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using FoxLogin.Internal;
using FoxLogin.Models;

namespace FoxLogin;

/// <summary>
/// End-user client: sign-up, sign-in, sessions. One instance per application.
///
/// <code>
/// var fox = new FoxLoginClient(new FoxLoginClientOptions { PublishableKey = "pk_live_eu_..." });
/// await fox.SignUpAsync("a@b.com", "password", "TR"); // sent to the TR region
/// await fox.VerifySignUpAsync("a@b.com", "123456");
/// var token = await fox.GetTokenAsync(); // send to your backend as Bearer
/// </code>
/// </summary>
public sealed class FoxLoginClient
{
    private static readonly Regex RegionPattern = new(@"^pk_(?:live|test)_([a-z]{2})_", RegexOptions.Compiled);

    /// <summary><c>pk_live_eu_...</c> -&gt; <c>eu</c>.</summary>
    public static string RegionFromPublishableKey(string key)
    {
        var match = RegionPattern.Match(key ?? "");
        if (!match.Success)
        {
            throw new FoxLoginError(0, "invalid_publishable_key", "The publishable key must look like pk_live_<region>_...");
        }
        return match.Groups[1].Value;
    }

    /// <summary><see cref="Host"/>: host of the user's region; refresh, sign-out and profile calls go there.</summary>
    private sealed record StoredSession(User User, string RefreshToken, string AccessToken, DateTimeOffset ExpiresAt, string? Host);

    public string BaseUrl { get; }
    private readonly string _key;
    private readonly ISessionStore _store;
    private readonly HttpClient _httpClient;
    private readonly string _storageKey;

    private readonly object _sessionGate = new();
    private StoredSession? _session;

    private readonly SemaphoreSlim _refreshGate = new(1, 1);
    private Task<string?>? _refreshTask;

    private readonly object _listenersGate = new();
    private readonly List<Action<AuthState>> _listeners = new();

    private readonly Task _loaded;

    private readonly IReadOnlyDictionary<string, string> _hostOverrides;
    private readonly object _configGate = new();
    private Task<AppConfig>? _configTask;

    /// <summary>Email -> host of its region (from sign-up or locate), so codes are checked where they were sent.</summary>
    private readonly ConcurrentDictionary<string, string> _emailHosts = new();
    private readonly ConcurrentDictionary<string, string> _mfaHosts = new();

    public FoxLoginClient(FoxLoginClientOptions options)
    {
        if (options is null) throw new ArgumentNullException(nameof(options));
        if (string.IsNullOrEmpty(options.PublishableKey)) throw new ArgumentException("PublishableKey is required.", nameof(options));

        _key = options.PublishableKey;
        BaseUrl = (options.BaseUrl ?? $"https://{RegionFromPublishableKey(_key)}.auth.foxlogin.app").TrimEnd('/');
        _store = options.SessionStore ?? new MemorySessionStore();
        _httpClient = options.HttpClient ?? new HttpClient();
        _storageKey = "foxlogin:" + _key[..Math.Min(24, _key.Length)];
        _hostOverrides = (options.RegionHosts ?? new Dictionary<string, string>())
            .ToDictionary(kv => kv.Key.ToUpperInvariant(), kv => kv.Value.TrimEnd('/'));

        _loaded = LoadAsync();
    }

    /// <summary>Resolves once the stored session has been read.</summary>
    public Task ReadyAsync() => _loaded;

    private async Task LoadAsync()
    {
        var raw = await _store.GetAsync(_storageKey).ConfigureAwait(false);
        if (raw is null) return;

        try
        {
            var data = JsonSerializer.Deserialize<StoredSessionJson>(raw);
            if (data is null) throw new JsonException("empty");
            lock (_sessionGate)
            {
                _session = new StoredSession(data.User, data.RefreshToken, data.AccessToken, DateTimeOffset.FromUnixTimeMilliseconds(data.ExpiresAtUnixMs), data.Host);
            }
        }
        catch (JsonException)
        {
            await _store.RemoveAsync(_storageKey).ConfigureAwait(false);
        }
    }

    private sealed record StoredSessionJson(User User, string RefreshToken, string AccessToken, long ExpiresAtUnixMs, string? Host = null);

    private Task<T?> PostAsync<T>(string path, object body, CancellationToken cancellationToken, string? host = null) =>
        JsonHttp.SendAsync<T>(
            _httpClient,
            HttpMethod.Post,
            (host ?? BaseUrl) + path,
            new Dictionary<string, string> { ["X-Fox-Publishable-Key"] = _key },
            body,
            cancellationToken);

    /// <summary>Host of a region: an override, the application's map, or <c>https://&lt;region&gt;.auth.foxlogin.app</c>.</summary>
    private async Task<string> HostOfAsync(string region, CancellationToken cancellationToken)
    {
        var r = region.ToUpperInvariant();
        if (_hostOverrides.TryGetValue(r, out var overridden)) return overridden;
        var config = await TryGetAppConfigAsync(cancellationToken).ConfigureAwait(false);
        if (config?.Regions?.Hosts is { } hosts && hosts.TryGetValue(r, out var host) && !string.IsNullOrEmpty(host))
        {
            return host.TrimEnd('/');
        }
        return $"https://{r.ToLowerInvariant()}.auth.foxlogin.app";
    }

    private async Task<AppConfig?> TryGetAppConfigAsync(CancellationToken cancellationToken)
    {
        try
        {
            return await GetAppConfigAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (FoxLoginError)
        {
            return null;
        }
    }

    /// <summary>
    /// Which region a country's users are stored in: from the application's map
    /// (<see cref="AppConfig.Regions"/>), else <c>TR</c> for Türkiye and <c>EU</c> for every other country.
    /// </summary>
    public async Task<string> RegionForCountryAsync(string country, CancellationToken cancellationToken = default)
    {
        var config = await TryGetAppConfigAsync(cancellationToken).ConfigureAwait(false);
        var c = (country ?? "").Trim().ToUpperInvariant();
        if (config?.Regions is { } regions)
        {
            if (regions.Countries.TryGetValue(c, out var mapped) && !string.IsNullOrEmpty(mapped)) return mapped;
            if (!string.IsNullOrEmpty(regions.Default)) return regions.Default;
        }
        return c == "TR" ? "TR" : "EU";
    }

    private static string EmailKey(string email) => (email ?? "").Trim().ToLowerInvariant();

    /// <summary>
    /// The region host where this address signs in (asks Fox Login once per address and caches
    /// it). Fox Login answers without telling whether the address has an account.
    /// </summary>
    private async Task<string> HostForEmailAsync(string email, CancellationToken cancellationToken)
    {
        var key = EmailKey(email);
        if (_emailHosts.TryGetValue(key, out var known)) return known;

        LocateResponse? located;
        try
        {
            located = await PostAsync<LocateResponse>("/v1/client/locate", new { email }, cancellationToken).ConfigureAwait(false);
        }
        catch (FoxLoginError e) when (e.Code is not ("rate_limited" or "invalid_publishable_key"))
        {
            return BaseUrl; // older servers: single region
        }
        if (located is null || string.IsNullOrEmpty(located.Host)) return BaseUrl;

        var host = _hostOverrides.TryGetValue(located.Region.ToUpperInvariant(), out var overridden) ? overridden : located.Host.TrimEnd('/');
        _emailHosts[key] = host;
        return host;
    }

    private async Task<string> SessionHostAsync(StoredSession? session, CancellationToken cancellationToken)
    {
        if (session is null) return BaseUrl;
        if (session.Host is not null) return session.Host;
        return string.IsNullOrEmpty(session.User.Region) ? BaseUrl : await HostOfAsync(session.User.Region, cancellationToken).ConfigureAwait(false);
    }

    private StoredSession? CurrentSession()
    {
        lock (_sessionGate)
        {
            return _session;
        }
    }

    private async Task SaveAsync(User user, TokenPair tokens, CancellationToken cancellationToken, string? host = null)
    {
        var expiresAt = DateTimeOffset.UtcNow.AddSeconds(tokens.ExpiresIn);
        lock (_sessionGate)
        {
            _session = new StoredSession(user, tokens.RefreshToken, tokens.AccessToken, expiresAt, host ?? _session?.Host);
        }
        await PersistAsync(cancellationToken).ConfigureAwait(false);
        Emit();
    }

    private async Task PersistAsync(CancellationToken cancellationToken)
    {
        StoredSession? s = CurrentSession();
        if (s is null) return;
        var json = JsonSerializer.Serialize(new StoredSessionJson(s.User, s.RefreshToken, s.AccessToken, s.ExpiresAt.ToUnixTimeMilliseconds(), s.Host));
        await _store.SetAsync(_storageKey, json, cancellationToken).ConfigureAwait(false);
    }

    private async Task UpdateStoredUserAsync(User user, CancellationToken cancellationToken)
    {
        lock (_sessionGate)
        {
            if (_session is null) return;
            _session = _session with { User = user };
        }
        await PersistAsync(cancellationToken).ConfigureAwait(false);
        Emit();
    }

    private async Task ClearAsync(CancellationToken cancellationToken)
    {
        bool had;
        lock (_sessionGate)
        {
            had = _session is not null;
            _session = null;
        }
        await _store.RemoveAsync(_storageKey, cancellationToken).ConfigureAwait(false);
        if (had) Emit();
    }

    private void Emit()
    {
        var state = State;
        Action<AuthState>[] listeners;
        lock (_listenersGate)
        {
            listeners = _listeners.ToArray();
        }
        foreach (var listener in listeners)
        {
            listener(state);
        }
    }

    public AuthState State
    {
        get
        {
            lock (_sessionGate)
            {
                return _session is null ? AuthState.SignedOut() : AuthState.SignedIn(_session.User);
            }
        }
    }

    /// <summary>The signed-in user, or null. Await <see cref="ReadyAsync"/> first after start-up.</summary>
    public User? User
    {
        get
        {
            lock (_sessionGate)
            {
                return _session?.User;
            }
        }
    }

    /// <summary>Called on sign-in, refresh, profile changes and sign-out. Returns an unsubscribe action.</summary>
    public Action OnChange(Action<AuthState> listener)
    {
        lock (_listenersGate)
        {
            _listeners.Add(listener);
        }
        return () =>
        {
            lock (_listenersGate)
            {
                _listeners.Remove(listener);
            }
        };
    }

    /// <summary>
    /// Always resolves to <c>verification_sent</c>, also when the address already has an account.
    /// </summary>
    public Task<StatusResult> SignUpAsync(string email, string password, string country, string? name = null, CancellationToken cancellationToken = default) =>
        SignUpAsync(email, password, country, name, profile: null, cancellationToken);

    /// <summary>
    /// Same as <see cref="SignUpAsync(string, string, string, string?, CancellationToken)"/> with
    /// <paramref name="profile"/>: the values of the application's user fields (see
    /// <see cref="GetAppConfigAsync"/>). Null sends none.
    /// </summary>
    /// <remarks>
    /// The user is stored in the region of <paramref name="country"/>, so the request goes to that
    /// region's host (see <see cref="RegionForCountryAsync"/>). A malformed email throws
    /// <c>invalid_email</c> and a <c>phone</c> profile value that isn't an international number
    /// throws <c>invalid_field</c> (both with <see cref="FoxLoginError.Status"/> 0) before anything is sent.
    /// </remarks>
    public async Task<StatusResult> SignUpAsync(string email, string password, string country, string? name, IReadOnlyDictionary<string, object?>? profile, CancellationToken cancellationToken = default)
    {
        if (!FoxLoginValidators.IsValidEmail(email))
        {
            throw new FoxLoginError(0, "invalid_email", "Enter a valid email address.", details: new Dictionary<string, object?> { ["field"] = "email" });
        }
        if (profile is not null && profile.TryGetValue("phone", out var phone) && phone is string p && p.Trim().Length > 0 && FoxLoginValidators.NormalizePhone(p) is null)
        {
            throw new FoxLoginError(0, "invalid_field", "phone: an international number such as +905321234567.", details: new Dictionary<string, object?> { ["field"] = "phone" });
        }

        var body = new Dictionary<string, object?> { ["email"] = email, ["password"] = password, ["country"] = country, ["name"] = name };
        if (profile is not null) body["profile"] = profile;

        // The user is stored in their country's region: send the sign-up to that region's host.
        var host = await HostOfAsync(await RegionForCountryAsync(country, cancellationToken).ConfigureAwait(false), cancellationToken).ConfigureAwait(false);
        StatusResult? result;
        try
        {
            result = await PostAsync<StatusResult>("/v1/client/sign_up", body, cancellationToken, host).ConfigureAwait(false);
        }
        catch (FoxLoginError e) when (e.Code == "wrong_region" && e.Details.TryGetValue("host", out var h) && h is string wrongRegionHost)
        {
            var region = (e.Details.TryGetValue("region", out var r) ? r?.ToString() : null) ?? "";
            host = _hostOverrides.TryGetValue(region.ToUpperInvariant(), out var overridden) ? overridden : wrongRegionHost.TrimEnd('/');
            result = await PostAsync<StatusResult>("/v1/client/sign_up", body, cancellationToken, host).ConfigureAwait(false);
        }
        _emailHosts[EmailKey(email)] = host;
        return result ?? new StatusResult { Status = "verification_sent" };
    }

    /// <summary>
    /// Is this username or phone number valid and still free in the application (all regions)?
    /// <paramref name="field"/> is <c>username</c> or <c>phone</c>. Use it while the user types in
    /// a sign-up or profile form. Email addresses can't be checked (that would reveal which
    /// addresses have accounts); a bad field answers <c>invalid_field</c> (400).
    /// </summary>
    public async Task<AvailabilityResult> CheckAvailabilityAsync(string field, string value, CancellationToken cancellationToken = default) =>
        await PostAsync<AvailabilityResult>("/v1/client/check", new { field, value }, cancellationToken).ConfigureAwait(false)
        ?? throw new FoxLoginError(0, "empty_response", "The server returned an empty response.");

    /// <summary>
    /// The application's public configuration: name, region, which sign-in methods are on, the
    /// providers, the user fields the sign-up form should show (off / optional / required) and the
    /// regions. Fetched once and cached; a failed fetch is not cached.
    /// </summary>
    public async Task<AppConfig> GetAppConfigAsync(CancellationToken cancellationToken = default)
    {
        Task<AppConfig> task;
        lock (_configGate)
        {
            task = _configTask ??= FetchAppConfigAsync();
        }
        try
        {
            return await task.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (Exception) when (task.IsFaulted || task.IsCanceled)
        {
            lock (_configGate)
            {
                if (_configTask == task) _configTask = null;
            }
            throw;
        }
    }

    private async Task<AppConfig> FetchAppConfigAsync() =>
        await JsonHttp.SendAsync<AppConfig>(
            _httpClient,
            HttpMethod.Get,
            BaseUrl + "/v1/client/app",
            new Dictionary<string, string> { ["X-Fox-Publishable-Key"] = _key },
            null,
            CancellationToken.None).ConfigureAwait(false)
        ?? throw new FoxLoginError(0, "empty_response", "The server returned an empty response.");

    /// <summary>
    /// The URL that starts Google sign-in; redirect the browser to it. <paramref name="redirectUri"/>
    /// must be one of the application's redirect URLs. Fox Login picks the Google app itself (its
    /// own, or the application's own when set up in the dashboard), so the URL is the same in both
    /// modes. Keep <paramref name="state"/> in the user's session and compare it on return;
    /// <paramref name="country"/> is used when Google sign-in creates a new user.
    /// </summary>
    public string GoogleSignInUrl(string redirectUri, string? state = null, string? country = null)
    {
        var url = $"{BaseUrl}/v1/oauth/google/start?publishable_key={Uri.EscapeDataString(_key)}&redirect_uri={Uri.EscapeDataString(redirectUri)}";
        if (!string.IsNullOrEmpty(state)) url += "&state=" + Uri.EscapeDataString(state);
        if (!string.IsNullOrEmpty(country)) url += "&country=" + Uri.EscapeDataString(country);
        return url;
    }

    /// <summary>
    /// On the redirect URI: exchanges the <c>fox_code</c> query parameter for a session, with the
    /// same result as <see cref="SignInAsync"/>. When the return carries
    /// <c>fox_status=country_required</c> and <c>fox_ticket</c> instead, ask the user's country and
    /// call <see cref="CompleteGoogleSignUpAsync"/>; <c>fox_error</c> means the sign-in did not finish.
    /// Pass the <c>fox_region</c> query parameter too, with the overload that takes a region.
    /// </summary>
    public Task<SignInResult> ExchangeGoogleCodeAsync(string code, CancellationToken cancellationToken = default) =>
        ExchangeGoogleCodeAsync(code, region: null, cancellationToken);

    /// <summary>
    /// Same as <see cref="ExchangeGoogleCodeAsync(string, CancellationToken)"/>, at the host of
    /// <paramref name="region"/>: the <c>fox_region</c> query parameter (<c>eu</c>, <c>tr</c>) of
    /// the redirect URI, the region that issued the code. Null uses the entry host.
    /// </summary>
    public async Task<SignInResult> ExchangeGoogleCodeAsync(string code, string? region, CancellationToken cancellationToken = default)
    {
        var host = string.IsNullOrEmpty(region) ? BaseUrl : await HostOfAsync(region, cancellationToken).ConfigureAwait(false);
        return await CompleteSignInAsync("/v1/client/oauth/token", new { code }, cancellationToken, host).ConfigureAwait(false);
    }

    /// <summary>New Google user: creates the account in the chosen country and signs in.</summary>
    public Task<SignInResult> CompleteGoogleSignUpAsync(string ticket, string country, CancellationToken cancellationToken = default) =>
        CompleteSignInAsync("/v1/client/oauth/complete", new { ticket, country }, cancellationToken);

    /// <summary>Checks the emailed sign-up code at the address's region and signs in.</summary>
    public async Task<SignInResult> VerifySignUpAsync(string email, string code, CancellationToken cancellationToken = default) =>
        await CompleteSignInAsync("/v1/client/sign_up/verify", new { email, code }, cancellationToken, await HostForEmailAsync(email, cancellationToken).ConfigureAwait(false)).ConfigureAwait(false);

    /// <summary>Signs in with email and password at the region that stores the address.</summary>
    public async Task<SignInResult> SignInAsync(string email, string password, CancellationToken cancellationToken = default) =>
        await CompleteSignInAsync("/v1/client/sign_in", new { email, password }, cancellationToken, await HostForEmailAsync(email, cancellationToken).ConfigureAwait(false)).ConfigureAwait(false);

    /// <summary>Emails a sign-in code. Always resolves to <c>code_sent</c>.</summary>
    public async Task<StatusResult> SendSignInCodeAsync(string email, CancellationToken cancellationToken = default)
    {
        var host = await HostForEmailAsync(email, cancellationToken).ConfigureAwait(false);
        var result = await PostAsync<StatusResult>("/v1/client/sign_in/email_code", new { email }, cancellationToken, host).ConfigureAwait(false);
        return result ?? new StatusResult();
    }

    /// <summary>Signs in with the emailed code (passwordless).</summary>
    public async Task<SignInResult> SignInWithCodeAsync(string email, string code, CancellationToken cancellationToken = default) =>
        await CompleteSignInAsync("/v1/client/sign_in/email_code/verify", new { email, code }, cancellationToken, await HostForEmailAsync(email, cancellationToken).ConfigureAwait(false)).ConfigureAwait(false);

    /// <summary>Emails a password reset code. Always resolves to <c>code_sent</c>.</summary>
    public async Task<StatusResult> StartPasswordResetAsync(string email, CancellationToken cancellationToken = default)
    {
        var host = await HostForEmailAsync(email, cancellationToken).ConfigureAwait(false);
        var result = await PostAsync<StatusResult>("/v1/client/password_reset", new { email }, cancellationToken, host).ConfigureAwait(false);
        return result ?? new StatusResult();
    }

    /// <summary>Sets the new password with the emailed code, ends all other sessions and signs in.</summary>
    public async Task<SignInResult> ConfirmPasswordResetAsync(string email, string code, string password, CancellationToken cancellationToken = default) =>
        await CompleteSignInAsync("/v1/client/password_reset/confirm", new { email, code, password }, cancellationToken, await HostForEmailAsync(email, cancellationToken).ConfigureAwait(false)).ConfigureAwait(false);

    /// <summary>
    /// Second step when a sign-in returned <see cref="SignInResult.IsMfaRequired"/>: a TOTP or
    /// recovery code, checked at the region that issued the MFA token.
    /// </summary>
    public async Task<User> VerifyMfaAsync(string mfaToken, string code, CancellationToken cancellationToken = default)
    {
        var host = _mfaHosts.TryGetValue(mfaToken, out var h) ? h : BaseUrl;
        var session = await PostAsync<Session>("/v1/client/sign_in/mfa", new { mfa_token = mfaToken, code }, cancellationToken, host).ConfigureAwait(false)
            ?? throw new FoxLoginError(0, "empty_response", "The server returned an empty response.");
        _mfaHosts.TryRemove(mfaToken, out _);
        await SaveAsync(session.User, session.ToTokenPair(), cancellationToken, host).ConfigureAwait(false);
        return session.User;
    }

    /// <summary>The signed-in user, fresh from the server, with their profile. Throws <c>signed_out</c> (401) without a session.</summary>
    public async Task<User> GetProfileAsync(CancellationToken cancellationToken = default) =>
        await ProfileRequestAsync(HttpMethod.Get, null, cancellationToken).ConfigureAwait(false);

    /// <summary>
    /// The signed-in user changes their own details: <paramref name="name"/> (null leaves it as
    /// it is, <c>""</c> removes it) and the application's user fields marked "user can edit" in
    /// <paramref name="profile"/> (a null or <c>""</c> value removes it unless the field is
    /// required). Errors: <c>field_not_editable</c>, <c>missing_field</c>, <c>invalid_field</c>
    /// (400), <c>field_taken</c> (409), with <c>Details["field"]</c>; <c>signed_out</c> (401)
    /// without a session.
    /// </summary>
    public async Task<User> UpdateProfileAsync(string? name = null, IReadOnlyDictionary<string, object?>? profile = null, CancellationToken cancellationToken = default)
    {
        var body = new Dictionary<string, object?>();
        if (name is not null) body["name"] = name;
        if (profile is not null) body["profile"] = profile;
        return await ProfileRequestAsync(HttpMethod.Patch, body, cancellationToken).ConfigureAwait(false);
    }

    private async Task<User> ProfileRequestAsync(HttpMethod method, object? body, CancellationToken cancellationToken)
    {
        var token = await GetTokenAsync(cancellationToken).ConfigureAwait(false)
            ?? throw new FoxLoginError(401, "signed_out", "Sign in first.");
        var host = await SessionHostAsync(CurrentSession(), cancellationToken).ConfigureAwait(false);
        var user = await JsonHttp.SendAsync<User>(
            _httpClient,
            method,
            host + "/v1/client/profile",
            new Dictionary<string, string> { ["Authorization"] = "Bearer " + token },
            body,
            cancellationToken).ConfigureAwait(false)
            ?? throw new FoxLoginError(0, "empty_response", "The server returned an empty response.");
        await UpdateStoredUserAsync(user, cancellationToken).ConfigureAwait(false);
        return user;
    }

    /// <summary>
    /// Posts a sign-in-shaped request and interprets the response: either a session (stored,
    /// a signed-in <see cref="SignInResult"/> returned) or
    /// <c>{"status":"mfa_required","mfa_token"}</c> (nothing stored, an mfa-required
    /// <see cref="SignInResult"/> returned).
    /// </summary>
    private async Task<SignInResult> CompleteSignInAsync(string path, object body, CancellationToken cancellationToken, string? host = null)
    {
        host ??= BaseUrl;
        var response = await PostAsync<SignInResponse>(path, body, cancellationToken, host).ConfigureAwait(false)
            ?? throw new FoxLoginError(0, "empty_response", "The server returned an empty response.");

        if (response.Status == "mfa_required")
        {
            var mfaToken = response.MfaToken ?? throw new FoxLoginError(0, "invalid_response", "mfa_required without mfa_token.");
            _mfaHosts[mfaToken] = host;
            return SignInResult.MfaRequired(mfaToken);
        }

        if (response.User is null || response.SessionId is null || response.AccessToken is null || response.RefreshToken is null)
        {
            throw new FoxLoginError(0, "invalid_response", "Expected a session in the response.");
        }

        var tokens = new TokenPair
        {
            SessionId = response.SessionId,
            AccessToken = response.AccessToken,
            RefreshToken = response.RefreshToken,
            TokenType = response.TokenType ?? "Bearer",
            ExpiresIn = response.ExpiresIn,
        };
        // The session belongs to the user's region (a Google sign-up may be created elsewhere).
        var sessionHost = string.IsNullOrEmpty(response.User.Region) ? host : await HostOfAsync(response.User.Region, cancellationToken).ConfigureAwait(false);
        await SaveAsync(response.User, tokens, cancellationToken, sessionHost).ConfigureAwait(false);
        return SignInResult.SignedIn(response.User);
    }

    /// <summary>
    /// A valid access token, refreshed first when it expires within 60 seconds; null when signed
    /// out. Concurrent callers share one refresh (refresh tokens rotate, so two parallel
    /// refreshes would end the session).
    /// </summary>
    public async Task<string?> GetTokenAsync(CancellationToken cancellationToken = default)
    {
        await _loaded.ConfigureAwait(false);

        StoredSession? session;
        lock (_sessionGate)
        {
            session = _session;
        }
        if (session is null) return null;

        if (session.ExpiresAt - DateTimeOffset.UtcNow > TimeSpan.FromSeconds(60))
        {
            return session.AccessToken;
        }

        return await RefreshAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Forces a refresh. Signs out on an invalid refresh token.</summary>
    public async Task<string?> RefreshAsync(CancellationToken cancellationToken = default)
    {
        Task<string?> task;
        await _refreshGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_refreshTask is null)
            {
                _refreshTask = DoRefreshAsync(cancellationToken);
            }
            task = _refreshTask;
        }
        finally
        {
            _refreshGate.Release();
        }

        try
        {
            return await task.ConfigureAwait(false);
        }
        finally
        {
            await _refreshGate.WaitAsync(CancellationToken.None).ConfigureAwait(false);
            try
            {
                if (_refreshTask == task)
                {
                    _refreshTask = null;
                }
            }
            finally
            {
                _refreshGate.Release();
            }
        }
    }

    private async Task<string?> DoRefreshAsync(CancellationToken cancellationToken)
    {
        await _loaded.ConfigureAwait(false);
        StoredSession? session;
        lock (_sessionGate)
        {
            session = _session;
        }
        if (session is null) return null;

        try
        {
            var host = await SessionHostAsync(session, cancellationToken).ConfigureAwait(false);
            var tokens = await PostAsync<TokenPair>("/v1/client/token", new { refresh_token = session.RefreshToken }, cancellationToken, host).ConfigureAwait(false)
                ?? throw new FoxLoginError(0, "empty_response", "The server returned an empty response.");
            await SaveAsync(session.User, tokens, cancellationToken).ConfigureAwait(false);
            return tokens.AccessToken;
        }
        catch (FoxLoginError e) when (e.Status == 401)
        {
            await ClearAsync(cancellationToken).ConfigureAwait(false);
            return null;
        }
    }

    /// <summary>Ends the session on the server and locally.</summary>
    public async Task SignOutAsync(CancellationToken cancellationToken = default)
    {
        await _loaded.ConfigureAwait(false);
        StoredSession? session;
        lock (_sessionGate)
        {
            session = _session;
        }

        var host = await SessionHostAsync(session, cancellationToken).ConfigureAwait(false);
        await ClearAsync(cancellationToken).ConfigureAwait(false);

        if (session is not null)
        {
            try
            {
                await PostAsync<object>("/v1/client/sign_out", new { refresh_token = session.RefreshToken }, cancellationToken, host).ConfigureAwait(false);
            }
            catch (FoxLoginError)
            {
                // Already signed out locally; the server session expires on its own.
            }
        }
    }
}
