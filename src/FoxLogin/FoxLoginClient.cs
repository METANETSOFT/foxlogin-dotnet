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
public sealed partial class FoxLoginClient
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

    /// <summary><see cref="Host"/>: a host a region named for this account with <c>409 wrong_region</c>
    /// (<see cref="HostRegion"/> is set then). Without <see cref="HostRegion"/> it is the host the
    /// sign-in went to, kept by older versions and not used: calls after sign-in go to the host of
    /// the account's region.
    /// <see cref="SessionId"/>: for the hosted sign-out page (null for sessions stored before 0.10).</summary>
    private sealed record StoredSession(User User, string RefreshToken, string AccessToken, DateTimeOffset ExpiresAt, string? Host, string? SessionId = null, string? HostRegion = null);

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
    /// <summary>The region of the publishable key (<c>EU</c> for <c>pk_live_eu_…</c>), or <c>""</c>.</summary>
    private readonly string _entryRegion;
    private readonly object _configGate = new();
    private Task<AppConfig>? _configTask;

    /// <summary>Email -> host of its region (from sign-up or locate), so codes are checked where they were sent.</summary>
    private readonly ConcurrentDictionary<string, string> _emailHosts = new();
    private readonly ConcurrentDictionary<string, string> _mfaHosts = new();

    private readonly Discovery _discovery;
    /// <summary>The developer set <see cref="FoxLoginClientOptions.BaseUrl"/>: the entry host is fixed.</summary>
    private readonly bool _explicitBase;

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
        var entry = RegionPattern.Match(_key);
        _entryRegion = entry.Success ? entry.Groups[1].Value.ToUpperInvariant() : "";

        _explicitBase = !string.IsNullOrWhiteSpace(options.BaseUrl);
        // FOXLOGIN_BASE_URL names the deployment root: the document is read there and the region
        // hosts come from the document (it is not used as the entry host). Explicit options win.
        var env = FoxLoginEnvironment.BaseUrlUnless(options.GetEnvironmentVariable, options.BaseUrl, options.DiscoveryUrl);
        var policy = new HostPolicy(options.AllowedHosts,
            new[] { options.BaseUrl, options.DiscoveryUrl, env }.Concat(_hostOverrides.Values));
        _discovery = new Discovery(DiscoveryDefaults.DocumentUrl(options.DiscoveryUrl ?? env ?? BaseUrl), _httpClient, policy, _store, options.Clock);

        _loaded = LoadAsync();
    }

    internal Discovery Discovery => _discovery;

    /// <summary>
    /// Reads the discovery document now (the client otherwise reads it on first use, caches it for
    /// its <c>max-age</c> and revalidates it in the background). Null when it could not be read:
    /// the last good copy, else the built-in defaults, stay in use.
    /// </summary>
    public Task<DiscoveryDocument?> RefreshDiscoveryAsync(CancellationToken cancellationToken = default) =>
        _discovery.RefreshAsync(respectCooldown: false, cancellationToken);

    /// <summary>
    /// The entry host (the region of the publishable key): <see cref="FoxLoginClientOptions.BaseUrl"/>
    /// when set, else that region's host in the discovery document, else <see cref="BaseUrl"/>.
    /// </summary>
    private string EntryHost()
    {
        if (_explicitBase || _entryRegion.Length == 0) return BaseUrl;
        return _discovery.Snapshot is { } doc && doc.Regions.TryGetValue(_entryRegion, out var r) ? r.Host : BaseUrl;
    }

    /// <summary>Method and path (placeholders filled, query appended) of an operation: from the discovery document, else the built-in table.</summary>
    private async Task<(HttpMethod Method, string Path, DiscoveryOperation Op)> ResolveAsync(string operationId, IReadOnlyDictionary<string, string>? pathParams,
        IReadOnlyDictionary<string, string>? query, CancellationToken cancellationToken)
    {
        var doc = await _discovery.CurrentAsync(cancellationToken).ConfigureAwait(false);
        var op = Operations.Find(doc, Operations.Client, operationId) ?? throw Operations.Unknown(operationId);
        return (Operations.Method(op), Operations.Fill(operationId, op.Path, pathParams, query), op);
    }

    /// <summary>The same as <see cref="ResolveAsync"/> with the copy in hand (for the synchronous URL builders).</summary>
    private string PathNow(string operationId, IReadOnlyDictionary<string, string>? pathParams = null)
    {
        var op = Operations.Find(_discovery.Snapshot, Operations.Client, operationId) ?? throw Operations.Unknown(operationId);
        return Operations.Fill(operationId, op.Path, pathParams);
    }

    /// <summary>
    /// Sends any end-user operation of the discovery document by its <c>operationId</c>
    /// (<c>client.sessions.list</c>, …), with the same headers, error type and region rules as the
    /// typed methods: signed in, at the host of the account's region with the access token
    /// (following one <c>409 wrong_region</c>); signed out, at the entry host. Operations newer
    /// than this package work without an update. <paramref name="pathParams"/> fill the
    /// <c>{name}</c> placeholders (encoded); <paramref name="query"/> is appended. Returns the
    /// JSON answer, or null for an empty one. Throws <c>unknown_operation</c> for a name neither
    /// the document nor this SDK knows, and <c>operation_not_callable</c> for a page the browser
    /// opens (use <see cref="OperationUrlAsync"/>) or an operation of another kind of server.
    /// </summary>
    public async Task<JsonElement?> RequestAsync(string operationId, IReadOnlyDictionary<string, string>? pathParams = null,
        IReadOnlyDictionary<string, string>? query = null, object? body = null, CancellationToken cancellationToken = default)
    {
        var (_, _, op) = await ResolveAsync(operationId, pathParams, query, cancellationToken).ConfigureAwait(false);
        if (op.Server != "region") throw Operations.NotCallable(operationId, op.Server);
        await _loaded.ConfigureAwait(false);
        JsonElement element;
        if (CurrentSession() is not null)
        {
            var token = await GetTokenAsync(cancellationToken).ConfigureAwait(false);
            element = await AtAccountHostAsync<JsonElement>(operationId, pathParams, body, token, cancellationToken, query).ConfigureAwait(false);
        }
        else
        {
            element = await CallAsync<JsonElement>(operationId, body, cancellationToken, pathParams: pathParams, query: query).ConfigureAwait(false);
        }
        return element.ValueKind == JsonValueKind.Undefined ? null : element;
    }

    /// <summary>
    /// The full URL of an operation at the host it is sent to (the account's region when signed
    /// in, else the entry host), e.g. a <c>hosted</c> page to open in the browser. Throws
    /// <c>operation_not_callable</c> for operations of a <c>management</c> or <c>callback</c> server.
    /// </summary>
    public async Task<string> OperationUrlAsync(string operationId, IReadOnlyDictionary<string, string>? pathParams = null,
        IReadOnlyDictionary<string, string>? query = null, CancellationToken cancellationToken = default)
    {
        var (_, path, op) = await ResolveAsync(operationId, pathParams, query, cancellationToken).ConfigureAwait(false);
        if (op.Server is not ("region" or "hosted")) throw Operations.NotCallable(operationId, op.Server);
        await _loaded.ConfigureAwait(false);
        return await SessionHostAsync(CurrentSession(), cancellationToken).ConfigureAwait(false) + path;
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
                _session = new StoredSession(data.User, data.RefreshToken, data.AccessToken, DateTimeOffset.FromUnixTimeMilliseconds(data.ExpiresAtUnixMs), data.Host, data.SessionId,
                    string.IsNullOrEmpty(data.HostRegion) ? null : data.HostRegion);
            }
        }
        catch (JsonException)
        {
            await _store.RemoveAsync(_storageKey).ConfigureAwait(false);
        }
    }

    private sealed record StoredSessionJson(User User, string RefreshToken, string AccessToken, long ExpiresAtUnixMs, string? Host = null, string? SessionId = null, string? HostRegion = null);

    /// <summary>Sends an operation with the publishable key to <paramref name="host"/> (the entry host when null).</summary>
    private async Task<T?> CallAsync<T>(string operationId, object? body, CancellationToken cancellationToken, string? host = null,
        IReadOnlyDictionary<string, string>? pathParams = null, IReadOnlyDictionary<string, string>? query = null)
    {
        var (method, path, _) = await ResolveAsync(operationId, pathParams, query, cancellationToken).ConfigureAwait(false);
        return await JsonHttp.SendAsync<T>(
            _httpClient,
            method,
            (host ?? EntryHost()) + path,
            new Dictionary<string, string> { ["X-Fox-Publishable-Key"] = _key },
            body,
            cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Host of a region: an override, the discovery document, the application's map, or
    /// <c>https://&lt;region&gt;.auth.foxlogin.app</c>. For a new sign-up (<paramref name="newSignIn"/>)
    /// a region whose status the document gives as other than <c>active</c> is not used: the
    /// entry host takes it.
    /// </summary>
    private async Task<string> HostOfAsync(string region, CancellationToken cancellationToken, bool newSignIn = false)
    {
        var r = region.ToUpperInvariant();
        if (_hostOverrides.TryGetValue(r, out var overridden)) return overridden;
        var doc = await _discovery.CurrentAsync(cancellationToken).ConfigureAwait(false);
        if (doc is not null && doc.Regions.TryGetValue(r, out var known))
        {
            if (newSignIn && known.Status != "active") return EntryHost();
            if (r == _entryRegion && _explicitBase) return BaseUrl;
            return known.Host;
        }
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
            located = await CallAsync<LocateResponse>("client.locate", new { email }, cancellationToken).ConfigureAwait(false);
        }
        catch (FoxLoginError e) when (e.Code is not ("rate_limited" or "invalid_publishable_key"))
        {
            return EntryHost(); // older servers: single region
        }
        if (located is null || string.IsNullOrEmpty(located.Host)) return EntryHost();

        var host = _hostOverrides.TryGetValue(located.Region.ToUpperInvariant(), out var overridden) ? overridden : located.Host.TrimEnd('/');
        _emailHosts[key] = host;
        return host;
    }

    /// <summary>The region host of the user with this phone number (SMS sign-in), cached per number.</summary>
    private async Task<string> HostForPhoneAsync(string phone, CancellationToken cancellationToken)
    {
        var key = "phone:" + (FoxLoginValidators.NormalizePhone(phone) ?? (phone ?? "").Trim());
        if (_emailHosts.TryGetValue(key, out var known)) return known;

        LocateResponse? located;
        try
        {
            located = await CallAsync<LocateResponse>("client.locate", new { phone }, cancellationToken).ConfigureAwait(false);
        }
        catch (FoxLoginError e) when (e.Code is not ("rate_limited" or "invalid_publishable_key"))
        {
            return EntryHost();
        }
        if (located is null || string.IsNullOrEmpty(located.Host)) return EntryHost();

        var host = _hostOverrides.TryGetValue(located.Region.ToUpperInvariant(), out var overridden) ? overridden : located.Host.TrimEnd('/');
        _emailHosts[key] = host;
        return host;
    }

    /// <summary>The region host of the user with this username (contract 0.11), cached per username.</summary>
    private async Task<string> HostForUsernameAsync(string username, CancellationToken cancellationToken)
    {
        var key = "username:" + (username ?? "").Trim().ToLowerInvariant();
        if (_emailHosts.TryGetValue(key, out var known)) return known;

        LocateResponse? located;
        try
        {
            located = await CallAsync<LocateResponse>("client.locate", new { username }, cancellationToken).ConfigureAwait(false);
        }
        catch (FoxLoginError e) when (e.Code is not ("rate_limited" or "invalid_publishable_key"))
        {
            return EntryHost();
        }
        if (located is null || string.IsNullOrEmpty(located.Host)) return EntryHost();

        var host = _hostOverrides.TryGetValue(located.Region.ToUpperInvariant(), out var overridden) ? overridden : located.Host.TrimEnd('/');
        _emailHosts[key] = host;
        return host;
    }

    /// <summary>
    /// The region host for a sign-in identifier: an address with <c>@</c> is located as an email;
    /// otherwise, when the application has <c>sign_in.username</c> on, as a username; else the entry host.
    /// </summary>
    private async Task<string> HostForIdentifierAsync(string identifier, CancellationToken cancellationToken)
    {
        if ((identifier ?? "").Contains('@')) return await HostForEmailAsync(identifier!, cancellationToken).ConfigureAwait(false);
        var config = await TryGetAppConfigAsync(cancellationToken).ConfigureAwait(false);
        return config?.SignIn.Username == true
            ? await HostForUsernameAsync(identifier!, cancellationToken).ConfigureAwait(false)
            : EntryHost();
    }

    /// <summary>
    /// Host of the region the signed-in account lives in: every call after sign-in (refresh,
    /// sign-out, profile, password, sessions, MFA, step-up, passkeys, SMS) goes there, whichever
    /// host the sign-in went to. A host learned from <c>409 wrong_region</c> wins. The entry host
    /// when signed out.
    /// </summary>
    private async Task<string> SessionHostAsync(StoredSession? session, CancellationToken cancellationToken)
    {
        if (session is null) return EntryHost();
        if (session.Host is not null && session.HostRegion is not null) return session.Host;
        var region = AccountRegion(session);
        if (region is null) return session.Host ?? EntryHost();
        if (_hostOverrides.TryGetValue(region, out var overridden)) return overridden;
        // The entry region's host is the entry host (tests and self-hosting may override it).
        if (region == _entryRegion) { await _discovery.CurrentAsync(cancellationToken).ConfigureAwait(false); return EntryHost(); }
        return await HostOfAsync(region, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// The host of the region the signed-in user's account lives in (the entry host when signed
    /// out). For your own calls to the end-user API with <see cref="GetTokenAsync"/>.
    /// </summary>
    public async Task<string> AccountHostAsync(CancellationToken cancellationToken = default)
    {
        await _loaded.ConfigureAwait(false);
        return await SessionHostAsync(CurrentSession(), cancellationToken).ConfigureAwait(false);
    }

    private static readonly Regex UserRegionPattern = new(@"^usr_([a-z]{2})_", RegexOptions.Compiled);

    /// <summary>
    /// The region the signed-in account lives in: the user's <c>region</c>, else the <c>rgn</c>
    /// claim of the access token, else the region in the user id (<c>usr_tr_…</c>). Null when
    /// none names one.
    /// </summary>
    private static string? AccountRegion(StoredSession session)
    {
        if (!string.IsNullOrWhiteSpace(session.User.Region)) return session.User.Region.ToUpperInvariant();
        if (RgnOfToken(session.AccessToken) is { } rgn) return rgn;
        var m = UserRegionPattern.Match(session.User.Id ?? "");
        return m.Success ? m.Groups[1].Value.ToUpperInvariant() : null;
    }

    /// <summary>The <c>rgn</c> claim of a JWT (read, not verified); null when it has none.</summary>
    private static string? RgnOfToken(string token)
    {
        var parts = (token ?? "").Split('.');
        if (parts.Length < 2) return null;
        try
        {
            var b64 = parts[1].Replace('-', '+').Replace('_', '/').TrimEnd('=');
            b64 = b64.PadRight(b64.Length + (4 - b64.Length % 4) % 4, '=');
            using var doc = JsonDocument.Parse(Convert.FromBase64String(b64));
            return doc.RootElement.ValueKind == JsonValueKind.Object
                && doc.RootElement.TryGetProperty("rgn", out var rgn)
                && rgn.ValueKind == JsonValueKind.String
                && !string.IsNullOrWhiteSpace(rgn.GetString())
                ? rgn.GetString()!.ToUpperInvariant()
                : null;
        }
        catch (Exception e) when (e is FormatException or JsonException)
        {
            return null;
        }
    }

    /// <summary>
    /// A call after sign-in at the account's host (<paramref name="token"/> null sends no
    /// Authorization); follows one <c>409 wrong_region</c> and remembers the host it names.
    /// </summary>
    private async Task<T?> AtAccountHostAsync<T>(string operationId, IReadOnlyDictionary<string, string>? pathParams, object? body, string? token,
        CancellationToken cancellationToken, IReadOnlyDictionary<string, string>? query = null)
    {
        var (method, path, _) = await ResolveAsync(operationId, pathParams, query, cancellationToken).ConfigureAwait(false);
        var headers = new Dictionary<string, string> { ["X-Fox-Publishable-Key"] = _key };
        if (token is not null) headers["Authorization"] = "Bearer " + token;
        var host = await SessionHostAsync(CurrentSession(), cancellationToken).ConfigureAwait(false);
        try
        {
            return await JsonHttp.SendAsync<T>(_httpClient, method, host + path, headers, body, cancellationToken).ConfigureAwait(false);
        }
        catch (FoxLoginError e) when (WrongRegionHost(e) is { } next)
        {
            var region = ((e.Details.TryGetValue("region", out var r) ? r?.ToString() : null) ?? "").Trim().ToUpperInvariant();
            bool had;
            lock (_sessionGate)
            {
                had = _session is not null;
                if (had) _session = _session! with { Host = next, HostRegion = region.Length > 0 ? region : "?" };
            }
            if (had) await PersistAsync(cancellationToken).ConfigureAwait(false);
            return await JsonHttp.SendAsync<T>(_httpClient, method, next + path, headers, body, cancellationToken).ConfigureAwait(false);
        }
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
            var sessionId = string.IsNullOrEmpty(tokens.SessionId) ? _session?.SessionId : tokens.SessionId;
            // A new sign-in (host given) drops a host learned from wrong_region.
            _session = new StoredSession(user, tokens.RefreshToken, tokens.AccessToken, expiresAt, host ?? _session?.Host, sessionId,
                host is null ? _session?.HostRegion : null);
        }
        await PersistAsync(cancellationToken).ConfigureAwait(false);
        Emit();
    }

    private async Task PersistAsync(CancellationToken cancellationToken)
    {
        StoredSession? s = CurrentSession();
        if (s is null) return;
        var json = JsonSerializer.Serialize(new StoredSessionJson(s.User, s.RefreshToken, s.AccessToken, s.ExpiresAt.ToUnixTimeMilliseconds(), s.Host, s.SessionId, s.HostRegion));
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
        var host = await HostOfAsync(await RegionForCountryAsync(country, cancellationToken).ConfigureAwait(false), cancellationToken, newSignIn: true).ConfigureAwait(false);
        StatusResult? result;
        try
        {
            result = await CallAsync<StatusResult>("client.sign_up", body, cancellationToken, host).ConfigureAwait(false);
        }
        catch (FoxLoginError e) when (e.Code == "wrong_region" && e.Details.TryGetValue("host", out var h) && h is string wrongRegionHost)
        {
            var region = (e.Details.TryGetValue("region", out var r) ? r?.ToString() : null) ?? "";
            host = _hostOverrides.TryGetValue(region.ToUpperInvariant(), out var overridden) ? overridden : wrongRegionHost.TrimEnd('/');
            result = await CallAsync<StatusResult>("client.sign_up", body, cancellationToken, host).ConfigureAwait(false);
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
        await CallAsync<AvailabilityResult>("client.check", new { field, value }, cancellationToken).ConfigureAwait(false)
        ?? throw new FoxLoginError(0, "empty_response", "The server returned an empty response.");

    /// <summary>
    /// The visitor's IP country and whether the application lets them sign up / sign in from
    /// there (dashboard: Login settings › General › only listed countries + IP check). Use it to
    /// explain before the form; the server enforces it anyway (<c>ip_country_not_allowed</c>, 403).
    /// <see cref="IpCheckResult.Country"/> is null when unknown. Called from your backend, the IP
    /// is your server's, so call it from the visitor's device or pass the request through.
    /// </summary>
    public async Task<IpCheckResult> CheckIpAsync(CancellationToken cancellationToken = default) =>
        await CallAsync<IpCheckResult>("client.ip", null, cancellationToken).ConfigureAwait(false)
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
        await CallAsync<AppConfig>("client.app", null, CancellationToken.None).ConfigureAwait(false)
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
        var url = $"{EntryHost()}{PathNow("oauth.google.start")}?publishable_key={Uri.EscapeDataString(_key)}&redirect_uri={Uri.EscapeDataString(redirectUri)}";
        if (!string.IsNullOrEmpty(state)) url += "&state=" + Uri.EscapeDataString(state);
        if (!string.IsNullOrEmpty(country)) url += "&country=" + Uri.EscapeDataString(country);
        return url;
    }

    /// <summary>
    /// On the redirect URI: exchanges the <c>fox_code</c> query parameter for a session, with the
    /// same result as <see cref="SignInAsync"/>. When the return carries
    /// <c>fox_status=country_required</c> and <c>fox_ticket</c> instead, ask the user's country and
    /// call <see cref="CompleteGoogleSignUpAsync(string, string?, IReadOnlyDictionary{string, object?}?, CancellationToken)"/>; <c>fox_error</c> means the sign-in did not finish.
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
        var host = string.IsNullOrEmpty(region) ? null : await HostOfAsync(region, cancellationToken).ConfigureAwait(false);
        return await CompleteSignInAsync("client.oauth.token", new { code }, cancellationToken, host).ConfigureAwait(false);
    }

    /// <summary>
    /// On the redirect URI, with the full URL Google sign-in returned to: returns null when the URL
    /// is not a Fox Login return; otherwise exchanges <c>fox_code</c> at <c>fox_region</c>
    /// (<c>signed_in</c> / <c>mfa_required</c> / <c>mfa_setup_required</c>), or, for a new user,
    /// asks first: <c>country_required</c> (the country) or <c>profile_required</c> (the
    /// application's required fields in <see cref="GoogleRedirectResult.Fields"/>, plus the
    /// country when <see cref="GoogleRedirectResult.Country"/> is null). Then call
    /// <see cref="CompleteGoogleSignUpAsync(string, string?, IReadOnlyDictionary{string, object?}?, CancellationToken)"/>.
    /// Pass the <paramref name="expectedState"/> you kept for <see cref="GoogleSignInUrl"/>: a
    /// different <c>state</c> throws <c>invalid_state</c>. A <c>fox_error</c> throws
    /// <see cref="FoxLoginError"/> with that code. The same works for every provider of
    /// <see cref="OAuthSignInUrl"/>, and for a magic link (<c>fox_magic</c>, see
    /// <see cref="SendMagicLinkAsync"/>): that one signs in without a state check, because the
    /// link may be opened in another browser than the one that asked for it.
    /// </summary>
    public async Task<GoogleRedirectResult?> HandleRedirectAsync(string url, string? expectedState = null, CancellationToken cancellationToken = default)
    {
        var q = ParseQuery(new Uri(url).Query);
        if (!q.ContainsKey("fox_code") && !q.ContainsKey("fox_status") && !q.ContainsKey("fox_error") && !q.ContainsKey("fox_magic")) return null;

        if (q.TryGetValue("fox_magic", out var magic) && !string.IsNullOrEmpty(magic))
        {
            q.TryGetValue("fox_region", out var magicRegion);
            var signIn = await SignInWithMagicLinkAsync(magic, magicRegion, cancellationToken).ConfigureAwait(false);
            return new GoogleRedirectResult { Status = signIn.Status, SignIn = signIn };
        }

        if (!string.IsNullOrEmpty(expectedState) && (!q.TryGetValue("state", out var state) || state != expectedState))
        {
            throw new FoxLoginError(400, "invalid_state", "The sign-in did not start in this browser. Start again.");
        }
        if (q.TryGetValue("fox_error", out var err) && !string.IsNullOrEmpty(err))
        {
            throw new FoxLoginError(400, err, $"The sign-in did not finish ({err}).", retryable: err is not ("access_denied" or "email_not_verified"));
        }
        q.TryGetValue("fox_status", out var status);
        q.TryGetValue("fox_ticket", out var ticket);
        if (status == GoogleRedirectResult.CountryRequiredStatus)
        {
            return new GoogleRedirectResult { Status = status, Ticket = ticket ?? "" };
        }
        if (status == GoogleRedirectResult.ProfileRequiredStatus)
        {
            q.TryGetValue("fox_fields", out var fields);
            q.TryGetValue("fox_country", out var country);
            return new GoogleRedirectResult
            {
                Status = status,
                Ticket = ticket ?? "",
                Fields = (fields ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries).ToList(),
                Country = string.IsNullOrEmpty(country) ? null : country,
            };
        }
        q.TryGetValue("fox_code", out var code);
        q.TryGetValue("fox_region", out var region);
        var result = await ExchangeGoogleCodeAsync(code ?? "", region, cancellationToken).ConfigureAwait(false);
        return new GoogleRedirectResult { Status = result.Status, SignIn = result };
    }

    private static Dictionary<string, string> ParseQuery(string query)
    {
        var result = new Dictionary<string, string>();
        foreach (var part in query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var i = part.IndexOf('=');
            var key = Uri.UnescapeDataString((i < 0 ? part : part[..i]).Replace('+', ' '));
            var value = i < 0 ? "" : Uri.UnescapeDataString(part[(i + 1)..].Replace('+', ' '));
            result.TryAdd(key, value);
        }
        return result;
    }

    /// <summary>New Google user: creates the account in the chosen country and signs in.</summary>
    public Task<SignInResult> CompleteGoogleSignUpAsync(string ticket, string country, CancellationToken cancellationToken = default) =>
        CompleteGoogleSignUpAsync(ticket, country, profile: null, cancellationToken);

    /// <summary>
    /// New Google user: creates the account and signs in. <paramref name="country"/> is needed
    /// unless the redirect carried one (null leaves it out); <paramref name="profile"/> holds the
    /// required fields from <c>profile_required</c> (and optional ones). A <c>phone</c> value that
    /// isn't an international number throws <c>invalid_field</c> (status 0) before anything is
    /// sent. Field errors (<c>missing_field</c>, <c>invalid_field</c>, <c>field_taken</c>) can be
    /// fixed and sent again with the same ticket.
    /// </summary>
    public Task<SignInResult> CompleteGoogleSignUpAsync(string ticket, string? country, IReadOnlyDictionary<string, object?>? profile, CancellationToken cancellationToken = default)
    {
        if (profile is not null && profile.TryGetValue("phone", out var phone) && phone is string p && p.Trim().Length > 0 && FoxLoginValidators.NormalizePhone(p) is null)
        {
            throw InvalidPhone();
        }
        var body = new Dictionary<string, object?> { ["ticket"] = ticket };
        if (country is not null) body["country"] = country;
        if (profile is not null) body["profile"] = profile;
        return CompleteSignInAsync("client.oauth.complete", body, cancellationToken);
    }

    private static FoxLoginError InvalidPhone() =>
        new(0, "invalid_field", "phone: an international number such as +905321234567.", details: new Dictionary<string, object?> { ["field"] = "phone" });

    /// <summary>Checks the emailed sign-up code at the address's region and signs in.</summary>
    public async Task<SignInResult> VerifySignUpAsync(string email, string code, CancellationToken cancellationToken = default) =>
        await CompleteSignInAsync("client.sign_up.verify", new { email, code }, cancellationToken, await HostForEmailAsync(email, cancellationToken).ConfigureAwait(false)).ConfigureAwait(false);

    /// <summary>Signs in with email and password at the region that stores the address.</summary>
    public async Task<SignInResult> SignInAsync(string email, string password, CancellationToken cancellationToken = default) =>
        await CompleteSignInAsync("client.sign_in", new { email, password }, cancellationToken, await HostForEmailAsync(email, cancellationToken).ConfigureAwait(false)).ConfigureAwait(false);

    /// <summary>
    /// Signs in with an identifier and a password (contract 0.11; body <c>{identifier, password}</c>).
    /// <paramref name="identifier"/> is the email, or the username when the application's
    /// <see cref="SignInMethods.Username"/> is on. A wrong or unknown username answers like a wrong
    /// password (<c>401 invalid_credentials</c>). <see cref="SignInAsync"/> with an email keeps working.
    /// </summary>
    public async Task<SignInResult> SignInWithIdentifierAsync(string identifier, string password, CancellationToken cancellationToken = default) =>
        await CompleteSignInAsync("client.sign_in", new { identifier, password }, cancellationToken, await HostForIdentifierAsync(identifier, cancellationToken).ConfigureAwait(false)).ConfigureAwait(false);

    /// <summary>Emails a sign-in code. Always resolves to <c>code_sent</c>.</summary>
    public async Task<StatusResult> SendSignInCodeAsync(string email, CancellationToken cancellationToken = default)
    {
        var host = await HostForEmailAsync(email, cancellationToken).ConfigureAwait(false);
        var result = await CallAsync<StatusResult>("client.sign_in.email_code", new { email }, cancellationToken, host).ConfigureAwait(false);
        return result ?? new StatusResult();
    }

    /// <summary>Signs in with the emailed code (passwordless).</summary>
    public async Task<SignInResult> SignInWithCodeAsync(string email, string code, CancellationToken cancellationToken = default) =>
        await CompleteSignInAsync("client.sign_in.email_code.verify", new { email, code }, cancellationToken, await HostForEmailAsync(email, cancellationToken).ConfigureAwait(false)).ConfigureAwait(false);

    /// <summary>
    /// SMS sign-in, step 1: sends a 6-digit code to the user with this phone number (international
    /// format, e.g. <c>+905321234567</c>), at the region of that user. Always resolves to
    /// <c>code_sent</c>, also when no account has the number. A number without the country code
    /// throws <c>invalid_field</c> (status 0) before anything is sent. Needs SMS sign-in turned on
    /// for the application.
    /// </summary>
    public async Task<StatusResult> SendSmsCodeAsync(string phone, CancellationToken cancellationToken = default)
    {
        var normalized = FoxLoginValidators.NormalizePhone(phone) ?? throw InvalidPhone();
        var host = await HostForPhoneAsync(normalized, cancellationToken).ConfigureAwait(false);
        var result = await CallAsync<StatusResult>("client.sign_in.sms", new { phone = normalized }, cancellationToken, host).ConfigureAwait(false);
        return result ?? new StatusResult { Status = "code_sent" };
    }

    /// <summary>SMS sign-in, step 2: the code from the SMS signs the user in (or asks for two-factor).</summary>
    public async Task<SignInResult> SignInWithSmsAsync(string phone, string code, CancellationToken cancellationToken = default)
    {
        var normalized = FoxLoginValidators.NormalizePhone(phone) ?? phone;
        var host = await HostForPhoneAsync(normalized, cancellationToken).ConfigureAwait(false);
        return await CompleteSignInAsync("client.sign_in.sms.verify", new { phone = normalized, code }, cancellationToken, host).ConfigureAwait(false);
    }

    /// <summary>Emails a password reset code. Always resolves to <c>code_sent</c>.</summary>
    public Task<StatusResult> StartPasswordResetAsync(string email, CancellationToken cancellationToken = default) =>
        StartPasswordResetAsync(email, redirectUrl: null, cancellationToken);

    /// <summary>
    /// Emails a password reset code, or, for applications that reset by link, a link to
    /// <paramref name="redirectUrl"/> (one of the application's redirect URLs) carrying a
    /// <c>prt_…</c> token: see <see cref="CheckPasswordResetLinkAsync"/>. Null sends none.
    /// </summary>
    public async Task<StatusResult> StartPasswordResetAsync(string email, string? redirectUrl, CancellationToken cancellationToken = default)
    {
        var host = await HostForEmailAsync(email, cancellationToken).ConfigureAwait(false);
        var body = new Dictionary<string, object?> { ["email"] = email };
        if (!string.IsNullOrEmpty(redirectUrl)) body["redirect_url"] = redirectUrl;
        var result = await CallAsync<StatusResult>("client.password_reset", body, cancellationToken, host).ConfigureAwait(false);
        return result ?? new StatusResult();
    }

    /// <summary>Sets the new password with the emailed code, ends all other sessions and signs in.</summary>
    public async Task<SignInResult> ConfirmPasswordResetAsync(string email, string code, string password, CancellationToken cancellationToken = default) =>
        await CompleteSignInAsync("client.password_reset.confirm", new { email, code, password }, cancellationToken, await HostForEmailAsync(email, cancellationToken).ConfigureAwait(false)).ConfigureAwait(false);

    /// <summary>
    /// Second step when a sign-in returned <see cref="SignInResult.IsMfaRequired"/>: a TOTP or
    /// recovery code, checked at the region that issued the MFA token.
    /// </summary>
    public Task<User> VerifyMfaAsync(string mfaToken, string code, CancellationToken cancellationToken = default) =>
        VerifyMfaAsync(mfaToken, code, factor: null, cancellationToken);

    /// <summary>
    /// Same as <see cref="VerifyMfaAsync(string, string, CancellationToken)"/> for a given
    /// <paramref name="factor"/>: <c>totp</c>, <c>recovery</c> or <c>sms</c> (after
    /// <see cref="SendMfaSmsCodeAsync"/>). Null lets the server decide.
    /// </summary>
    public async Task<User> VerifyMfaAsync(string mfaToken, string code, string? factor, CancellationToken cancellationToken = default)
    {
        var host = _mfaHosts.TryGetValue(mfaToken, out var h) ? h : EntryHost();
        var body = new Dictionary<string, object?> { ["mfa_token"] = mfaToken, ["code"] = code };
        if (!string.IsNullOrEmpty(factor)) body["factor"] = factor;
        var session = await CallAsync<Session>("client.sign_in.mfa", body, cancellationToken, host).ConfigureAwait(false)
            ?? throw new FoxLoginError(0, "empty_response", "The server returned an empty response.");
        _mfaHosts.TryRemove(mfaToken, out _);
        await SaveAsync(session.User, session.ToTokenPair(), cancellationToken, host).ConfigureAwait(false);
        return session.User;
    }

    /// <summary>
    /// Starts two-factor setup: returns the secret and an <c>otpauth://</c> URL to show as a QR
    /// code. For the signed-in user, or with <paramref name="mfaToken"/> from
    /// <c>mfa_setup_required</c> during a sign-in in an application that requires two-factor. Not
    /// active until <see cref="EnableTotpAsync"/>.
    /// </summary>
    public async Task<TotpSetup> SetupTotpAsync(string? mfaToken = null, CancellationToken cancellationToken = default) =>
        await MfaCallAsync<TotpSetup>("client.mfa.totp.setup", new Dictionary<string, object?>(), mfaToken, cancellationToken).ConfigureAwait(false)
        ?? throw new FoxLoginError(0, "empty_response", "The server returned an empty response.");

    /// <summary>
    /// Turns two-factor on with the first <paramref name="code"/> from the authenticator app.
    /// Returns the one-time recovery codes (empty when the application turned them off) — show
    /// them once. With <paramref name="mfaToken"/> the waiting sign-in finishes too: the session is
    /// stored and <see cref="TotpEnableResult.User"/> is the signed-in user.
    /// </summary>
    public async Task<TotpEnableResult> EnableTotpAsync(string code, string? mfaToken = null, CancellationToken cancellationToken = default)
    {
        var r = await MfaCallAsync<TotpEnableResponse>("client.mfa.totp.enable", new Dictionary<string, object?> { ["code"] = code }, mfaToken, cancellationToken).ConfigureAwait(false)
            ?? new TotpEnableResponse();
        User? user = null;
        if (mfaToken is not null && r.User is not null && r.AccessToken is not null)
        {
            var host = _mfaHosts.TryGetValue(mfaToken, out var h) ? h : EntryHost();
            _mfaHosts.TryRemove(mfaToken, out _);
            var tokens = new TokenPair
            {
                SessionId = r.SessionId ?? "",
                AccessToken = r.AccessToken,
                RefreshToken = r.RefreshToken ?? "",
                TokenType = r.TokenType ?? "Bearer",
                ExpiresIn = r.ExpiresIn,
            };
            await SaveAsync(r.User, tokens, cancellationToken, host).ConfigureAwait(false);
            user = r.User;
        }
        return new TotpEnableResult { RecoveryCodes = r.RecoveryCodes ?? new List<string>(), User = user };
    }

    /// <summary>Turns two-factor off for the signed-in user; needs a current code (or a recovery code).</summary>
    public async Task DisableTotpAsync(string code, CancellationToken cancellationToken = default) =>
        await MfaCallAsync<object>("client.mfa.totp.disable", new Dictionary<string, object?> { ["code"] = code }, null, cancellationToken).ConfigureAwait(false);

    /// <summary>A two-factor call with the access token, or (during a sign-in) with the setup MFA token in the body.</summary>
    private async Task<T?> MfaCallAsync<T>(string operationId, Dictionary<string, object?> body, string? mfaToken, CancellationToken cancellationToken)
    {
        if (mfaToken is not null)
        {
            body["mfa_token"] = mfaToken;
            var host = _mfaHosts.TryGetValue(mfaToken, out var h) ? h : EntryHost();
            return await CallAsync<T>(operationId, body, cancellationToken, host).ConfigureAwait(false);
        }
        var token = await GetTokenAsync(cancellationToken).ConfigureAwait(false)
            ?? throw new FoxLoginError(401, "signed_out", "Sign in first.");
        return await AtAccountHostAsync<T>(operationId, null, body, token, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>The signed-in user, fresh from the server, with their profile. Throws <c>signed_out</c> (401) without a session.</summary>
    public async Task<User> GetProfileAsync(CancellationToken cancellationToken = default) =>
        await ProfileRequestAsync("client.profile.get", null, cancellationToken).ConfigureAwait(false);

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
        return await ProfileRequestAsync("client.profile.update", body, cancellationToken).ConfigureAwait(false);
    }

    private async Task<User> ProfileRequestAsync(string operationId, object? body, CancellationToken cancellationToken)
    {
        var token = await GetTokenAsync(cancellationToken).ConfigureAwait(false)
            ?? throw new FoxLoginError(401, "signed_out", "Sign in first.");
        var user = await AtAccountHostAsync<User>(operationId, null, body, token, cancellationToken).ConfigureAwait(false)
            ?? throw new FoxLoginError(0, "empty_response", "The server returned an empty response.");
        await UpdateStoredUserAsync(user, cancellationToken).ConfigureAwait(false);
        return user;
    }

    /// <summary>
    /// Posts a sign-in-shaped request and interprets the response: either a session (stored,
    /// a signed-in <see cref="SignInResult"/> returned) or
    /// <c>{"status":"mfa_required"|"mfa_setup_required","mfa_token"}</c> (nothing stored, the
    /// matching <see cref="SignInResult"/> returned).
    /// </summary>
    private async Task<SignInResult> CompleteSignInAsync(string operationId, object body, CancellationToken cancellationToken, string? host = null)
    {
        await _discovery.CurrentAsync(cancellationToken).ConfigureAwait(false);
        host ??= EntryHost();
        var response = await CallAsync<SignInResponse>(operationId, body, cancellationToken, host).ConfigureAwait(false)
            ?? throw new FoxLoginError(0, "empty_response", "The server returned an empty response.");

        if (response.Status is SignInResult.MfaRequiredStatus or SignInResult.MfaSetupRequiredStatus)
        {
            var mfaToken = response.MfaToken ?? throw new FoxLoginError(0, "invalid_response", response.Status + " without mfa_token.");
            _mfaHosts[mfaToken] = host;
            return response.Status == SignInResult.MfaRequiredStatus
                ? SignInResult.MfaRequired(mfaToken, response.Factors)
                : SignInResult.MfaSetupRequired(mfaToken, response.Factors);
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
            var tokens = await AtAccountHostAsync<TokenPair>("client.token.refresh", null, new { refresh_token = session.RefreshToken }, null, cancellationToken).ConfigureAwait(false)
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
                await CallAsync<object>("client.sign_out", new { refresh_token = session.RefreshToken }, cancellationToken, host).ConfigureAwait(false);
            }
            catch (FoxLoginError)
            {
                // Already signed out locally; the server session expires on its own.
            }
        }
    }
}
