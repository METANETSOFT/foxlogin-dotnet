using System;
using System.Collections.Generic;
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
/// await fox.SignUpAsync("a@b.com", "password", "TR");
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

    private sealed record StoredSession(User User, string RefreshToken, string AccessToken, DateTimeOffset ExpiresAt);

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

    public FoxLoginClient(FoxLoginClientOptions options)
    {
        if (options is null) throw new ArgumentNullException(nameof(options));
        if (string.IsNullOrEmpty(options.PublishableKey)) throw new ArgumentException("PublishableKey is required.", nameof(options));

        _key = options.PublishableKey;
        BaseUrl = (options.BaseUrl ?? $"https://{RegionFromPublishableKey(_key)}.auth.foxlogin.app").TrimEnd('/');
        _store = options.SessionStore ?? new MemorySessionStore();
        _httpClient = options.HttpClient ?? new HttpClient();
        _storageKey = "foxlogin:" + _key[..Math.Min(24, _key.Length)];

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
                _session = new StoredSession(data.User, data.RefreshToken, data.AccessToken, DateTimeOffset.FromUnixTimeMilliseconds(data.ExpiresAtUnixMs));
            }
        }
        catch (JsonException)
        {
            await _store.RemoveAsync(_storageKey).ConfigureAwait(false);
        }
    }

    private sealed record StoredSessionJson(User User, string RefreshToken, string AccessToken, long ExpiresAtUnixMs);

    private Task<T?> PostAsync<T>(string path, object body, CancellationToken cancellationToken) =>
        JsonHttp.SendAsync<T>(
            _httpClient,
            HttpMethod.Post,
            BaseUrl + path,
            new Dictionary<string, string> { ["X-Fox-Publishable-Key"] = _key },
            body,
            cancellationToken);

    private async Task SaveAsync(User user, TokenPair tokens, CancellationToken cancellationToken)
    {
        var expiresAt = DateTimeOffset.UtcNow.AddSeconds(tokens.ExpiresIn);
        lock (_sessionGate)
        {
            _session = new StoredSession(user, tokens.RefreshToken, tokens.AccessToken, expiresAt);
        }

        var json = JsonSerializer.Serialize(new StoredSessionJson(user, tokens.RefreshToken, tokens.AccessToken, expiresAt.ToUnixTimeMilliseconds()));
        await _store.SetAsync(_storageKey, json, cancellationToken).ConfigureAwait(false);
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

    /// <summary>Called on sign-in, refresh and sign-out. Returns an unsubscribe action.</summary>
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
    public async Task<StatusResult> SignUpAsync(string email, string password, string country, string? name, IReadOnlyDictionary<string, object?>? profile, CancellationToken cancellationToken = default)
    {
        var body = new Dictionary<string, object?> { ["email"] = email, ["password"] = password, ["country"] = country, ["name"] = name };
        if (profile is not null) body["profile"] = profile;
        var result = await PostAsync<StatusResult>("/v1/client/sign_up", body, cancellationToken).ConfigureAwait(false);
        return result ?? new StatusResult();
    }

    /// <summary>
    /// The application's public configuration: name, region, which sign-in methods are on, the
    /// providers and the user fields the sign-up form should show (off / optional / required).
    /// </summary>
    public async Task<AppConfig> GetAppConfigAsync(CancellationToken cancellationToken = default) =>
        await JsonHttp.SendAsync<AppConfig>(
            _httpClient,
            HttpMethod.Get,
            BaseUrl + "/v1/client/app",
            new Dictionary<string, string> { ["X-Fox-Publishable-Key"] = _key },
            null,
            cancellationToken).ConfigureAwait(false)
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
    /// </summary>
    public Task<SignInResult> ExchangeGoogleCodeAsync(string code, CancellationToken cancellationToken = default) =>
        CompleteSignInAsync("/v1/client/oauth/token", new { code }, cancellationToken);

    /// <summary>New Google user: creates the account in the chosen country and signs in.</summary>
    public Task<SignInResult> CompleteGoogleSignUpAsync(string ticket, string country, CancellationToken cancellationToken = default) =>
        CompleteSignInAsync("/v1/client/oauth/complete", new { ticket, country }, cancellationToken);

    public Task<SignInResult> VerifySignUpAsync(string email, string code, CancellationToken cancellationToken = default) =>
        CompleteSignInAsync("/v1/client/sign_up/verify", new { email, code }, cancellationToken);

    public Task<SignInResult> SignInAsync(string email, string password, CancellationToken cancellationToken = default) =>
        CompleteSignInAsync("/v1/client/sign_in", new { email, password }, cancellationToken);

    /// <summary>Emails a sign-in code. Always resolves to <c>code_sent</c>.</summary>
    public async Task<StatusResult> SendSignInCodeAsync(string email, CancellationToken cancellationToken = default)
    {
        var result = await PostAsync<StatusResult>("/v1/client/sign_in/email_code", new { email }, cancellationToken).ConfigureAwait(false);
        return result ?? new StatusResult();
    }

    /// <summary>Signs in with the emailed code (passwordless).</summary>
    public Task<SignInResult> SignInWithCodeAsync(string email, string code, CancellationToken cancellationToken = default) =>
        CompleteSignInAsync("/v1/client/sign_in/email_code/verify", new { email, code }, cancellationToken);

    /// <summary>Emails a password reset code. Always resolves to <c>code_sent</c>.</summary>
    public async Task<StatusResult> StartPasswordResetAsync(string email, CancellationToken cancellationToken = default)
    {
        var result = await PostAsync<StatusResult>("/v1/client/password_reset", new { email }, cancellationToken).ConfigureAwait(false);
        return result ?? new StatusResult();
    }

    /// <summary>Sets the new password with the emailed code, ends all other sessions and signs in.</summary>
    public Task<SignInResult> ConfirmPasswordResetAsync(string email, string code, string password, CancellationToken cancellationToken = default) =>
        CompleteSignInAsync("/v1/client/password_reset/confirm", new { email, code, password }, cancellationToken);

    /// <summary>Second step when a sign-in returned <see cref="SignInResult.IsMfaRequired"/>: a TOTP or recovery code.</summary>
    public async Task<User> VerifyMfaAsync(string mfaToken, string code, CancellationToken cancellationToken = default)
    {
        var session = await PostAsync<Session>("/v1/client/sign_in/mfa", new { mfa_token = mfaToken, code }, cancellationToken).ConfigureAwait(false)
            ?? throw new FoxLoginError(0, "empty_response", "The server returned an empty response.");
        await SaveAsync(session.User, session.ToTokenPair(), cancellationToken).ConfigureAwait(false);
        return session.User;
    }

    /// <summary>
    /// Posts a sign-in-shaped request and interprets the response: either a session (stored,
    /// a signed-in <see cref="SignInResult"/> returned) or
    /// <c>{"status":"mfa_required","mfa_token"}</c> (nothing stored, an mfa-required
    /// <see cref="SignInResult"/> returned).
    /// </summary>
    private async Task<SignInResult> CompleteSignInAsync(string path, object body, CancellationToken cancellationToken)
    {
        var response = await PostAsync<SignInResponse>(path, body, cancellationToken).ConfigureAwait(false)
            ?? throw new FoxLoginError(0, "empty_response", "The server returned an empty response.");

        if (response.Status == "mfa_required")
        {
            return SignInResult.MfaRequired(response.MfaToken ?? throw new FoxLoginError(0, "invalid_response", "mfa_required without mfa_token."));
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
        await SaveAsync(response.User, tokens, cancellationToken).ConfigureAwait(false);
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
            var tokens = await PostAsync<TokenPair>("/v1/client/token", new { refresh_token = session.RefreshToken }, cancellationToken).ConfigureAwait(false)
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

        await ClearAsync(cancellationToken).ConfigureAwait(false);

        if (session is not null)
        {
            try
            {
                await PostAsync<object>("/v1/client/sign_out", new { refresh_token = session.RefreshToken }, cancellationToken).ConfigureAwait(false);
            }
            catch (FoxLoginError)
            {
                // Already signed out locally; the server session expires on its own.
            }
        }
    }
}
