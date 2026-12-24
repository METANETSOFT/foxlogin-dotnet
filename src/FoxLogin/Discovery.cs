using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace FoxLogin;

/// <summary>
/// One operation of the discovery document: <see cref="Method"/> to <see cref="Path"/> (with
/// <c>{name}</c> placeholders) on a server of kind <see cref="Server"/> (<c>management</c>,
/// <c>region</c>, <c>hosted</c> or <c>callback</c>).
/// </summary>
public sealed record DiscoveryOperation(string Method, string Path, string Server, IReadOnlyList<string> Also);

/// <summary>A region of the discovery document.</summary>
public sealed record DiscoveryRegion(string Host, string? JwksUri, string Status);

/// <summary>
/// The deployment's discovery document (<c>GET /.well-known/foxlogin-configuration</c>): which
/// servers exist and which server does which job. Unknown fields are ignored.
/// </summary>
public sealed class DiscoveryDocument
{
    /// <summary>The format version this SDK understands.</summary>
    public const int SupportedVersion = 1;

    public int Version { get; private init; }
    public string Issuer { get; private init; } = DiscoveryDefaults.Issuer;
    public string ManagementApi { get; private init; } = "";
    public string? Callback { get; private init; }
    public string? DefaultRegion { get; private init; }
    /// <summary>Region code (upper case) → region.</summary>
    public IReadOnlyDictionary<string, DiscoveryRegion> Regions { get; private init; } = new Dictionary<string, DiscoveryRegion>();
    public IReadOnlyList<string> JwksUris { get; private init; } = Array.Empty<string>();
    /// <summary><c>operationId</c> → operation.</summary>
    public IReadOnlyDictionary<string, DiscoveryOperation> Operations { get; private init; } = new Dictionary<string, DiscoveryOperation>();

    /// <summary>Parses and validates a document; null when it is not a document of a version this SDK knows.</summary>
    public static DiscoveryDocument? Parse(string json)
    {
        try
        {
            using var doc = JsonDocument.Parse(json);
            return From(doc.RootElement);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static string? Str(JsonElement o, string name) =>
        o.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

    private static string Base(string url) => url.Trim().TrimEnd('/');

    private static DiscoveryDocument? From(JsonElement root)
    {
        if (root.ValueKind != JsonValueKind.Object) return null;
        if (!root.TryGetProperty("version", out var version) || version.ValueKind != JsonValueKind.Number
            || !version.TryGetInt32(out var v) || v != SupportedVersion) return null;
        var management = Str(root, "management_api");
        if (string.IsNullOrWhiteSpace(management)) return null;
        if (!root.TryGetProperty("regions", out var regionsEl) || regionsEl.ValueKind != JsonValueKind.Object) return null;
        if (!root.TryGetProperty("operations", out var opsEl) || opsEl.ValueKind != JsonValueKind.Object) return null;

        var regions = new Dictionary<string, DiscoveryRegion>();
        foreach (var r in regionsEl.EnumerateObject())
        {
            if (r.Value.ValueKind != JsonValueKind.Object) return null;
            var host = Str(r.Value, "host");
            if (string.IsNullOrWhiteSpace(host)) return null;
            var jwks = Str(r.Value, "jwks_uri");
            regions[r.Name.Trim().ToUpperInvariant()] = new DiscoveryRegion(Base(host), jwks is null ? null : jwks.Trim(), Str(r.Value, "status") ?? "active");
        }

        var operations = new Dictionary<string, DiscoveryOperation>();
        foreach (var o in opsEl.EnumerateObject())
        {
            if (o.Value.ValueKind != JsonValueKind.Object) return null;
            var method = (Str(o.Value, "method") ?? "").ToUpperInvariant();
            var path = Str(o.Value, "path");
            var server = Str(o.Value, "server");
            if (method is not ("GET" or "POST" or "PUT" or "PATCH" or "DELETE") || path is null || !path.StartsWith('/') || server is null) return null;
            var also = new List<string>();
            if (o.Value.TryGetProperty("also", out var alsoEl) && alsoEl.ValueKind == JsonValueKind.Array)
            {
                also.AddRange(alsoEl.EnumerateArray().Where(e => e.ValueKind == JsonValueKind.String).Select(e => e.GetString()!));
            }
            operations[o.Name] = new DiscoveryOperation(method, path, server, also);
        }

        List<string> jwksUris;
        if (root.TryGetProperty("jwks_uris", out var jwksEl) && jwksEl.ValueKind == JsonValueKind.Array)
        {
            jwksUris = jwksEl.EnumerateArray().Where(e => e.ValueKind == JsonValueKind.String).Select(e => e.GetString()!.Trim()).ToList();
        }
        else
        {
            jwksUris = regions.Values.Where(r => r.JwksUri is not null).Select(r => r.JwksUri!).ToList();
        }

        var issuer = Str(root, "issuer");
        var callback = Str(root, "callback");
        return new DiscoveryDocument
        {
            Version = v,
            Issuer = string.IsNullOrWhiteSpace(issuer) ? DiscoveryDefaults.Issuer : issuer.Trim(),
            ManagementApi = Base(management),
            Callback = callback is null ? null : Base(callback),
            DefaultRegion = Str(root, "default_region")?.Trim().ToUpperInvariant(),
            Regions = regions,
            JwksUris = jwksUris,
            Operations = operations,
        };
    }

    /// <summary>Every URL the host check looks at: the management API, the region hosts and the key sets.</summary>
    internal IEnumerable<string> CheckedUrls()
    {
        yield return ManagementApi;
        foreach (var r in Regions.Values)
        {
            yield return r.Host;
            if (r.JwksUri is not null) yield return r.JwksUri;
        }
        foreach (var j in JwksUris) yield return j;
    }
}

/// <summary>
/// The <c>FOXLOGIN_BASE_URL</c> environment variable: the deployment's root, where the discovery
/// document is served (e.g. <c>https://api-staging.foxlogin.app</c>). Used when no explicit
/// <c>BaseUrl</c> / <c>DiscoveryUrl</c> option is given; explicit options win, then this variable,
/// then the built-in hosts.
/// </summary>
public static class FoxLoginEnvironment
{
    /// <summary>The name of the variable.</summary>
    public const string BaseUrlVariable = "FOXLOGIN_BASE_URL";

    /// <summary>
    /// The variable's value, trimmed and without trailing slashes; null when unset or empty.
    /// </summary>
    public static string? BaseUrl() => BaseUrl(null);

    internal static string? BaseUrl(Func<string, string?>? getVariable)
    {
        string? v;
        try
        {
            v = getVariable is null ? Environment.GetEnvironmentVariable(BaseUrlVariable) : getVariable(BaseUrlVariable);
        }
        catch (System.Security.SecurityException)
        {
            return null;
        }
        if (string.IsNullOrWhiteSpace(v)) return null;
        var u = v.Trim().TrimEnd('/');
        return u.Length == 0 ? null : u;
    }

    /// <summary>The variable, unless the caller gave one of the explicit options.</summary>
    internal static string? BaseUrlUnless(Func<string, string?>? getVariable, params string?[] explicitOptions) =>
        explicitOptions.Any(o => !string.IsNullOrWhiteSpace(o)) ? null : BaseUrl(getVariable);
}

internal static class DiscoveryDefaults
{
    public const string Issuer = "https://api.foxlogin.app";
    public const string ManagementApi = "https://api.foxlogin.app";
    public const string Path = "/.well-known/foxlogin-configuration";
    public const int DefaultMaxAgeSeconds = 300;
    public static readonly TimeSpan FailureCooldown = TimeSpan.FromSeconds(30);
    public static readonly TimeSpan FetchTimeout = TimeSpan.FromSeconds(5);

    /// <summary>The document URL for an option value or a base host: a URL that already names the document is kept.</summary>
    public static string DocumentUrl(string urlOrBase)
    {
        var u = urlOrBase.Trim().TrimEnd('/');
        return u.EndsWith(Path, StringComparison.Ordinal) ? u : u + Path;
    }

    /// <summary><c>https://&lt;region&gt;.auth.foxlogin.app</c>.</summary>
    public static string RegionHost(string region) => $"https://{region.Trim().ToLowerInvariant()}.auth.foxlogin.app";
}

/// <summary>
/// Which hosts a discovery document may name: https under <c>foxlogin.app</c>, plus what the
/// developer allowed explicitly (<c>AllowedHosts</c>, and the origin of every URL override). Plain
/// http only for <c>localhost</c> / <c>127.0.0.1</c>, and only when an explicit entry says http.
/// </summary>
internal sealed class HostPolicy
{
    private readonly List<(string Scheme, string Host)> _entries = new();

    public HostPolicy(IEnumerable<string>? allowedHosts, IEnumerable<string?> explicitUrls)
    {
        foreach (var entry in (allowedHosts ?? Array.Empty<string>()).Concat(explicitUrls.Where(u => !string.IsNullOrWhiteSpace(u))!))
        {
            var e = entry!.Trim();
            if (e.Length == 0) continue;
            if (!e.Contains("://", StringComparison.Ordinal)) e = "https://" + e;
            if (Uri.TryCreate(e, UriKind.Absolute, out var uri) && uri.Host.Length > 0)
            {
                _entries.Add((uri.Scheme.ToLowerInvariant(), uri.Host.ToLowerInvariant()));
            }
        }
    }

    private static bool Under(string host, string domain) =>
        host == domain || host.EndsWith("." + domain, StringComparison.Ordinal);

    public bool Allows(string url)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) || uri.UserInfo.Length > 0 || uri.Host.Length == 0) return false;
        var scheme = uri.Scheme.ToLowerInvariant();
        var host = uri.Host.ToLowerInvariant();
        if (scheme == "https" && Under(host, "foxlogin.app")) return true;
        if (scheme == "http" && host is not ("localhost" or "127.0.0.1")) return false;
        if (scheme is not ("http" or "https")) return false;
        return _entries.Any(e => e.Scheme == scheme && Under(host, e.Host));
    }

    public bool Allows(DiscoveryDocument doc) => doc.CheckedUrls().All(Allows);
}

/// <summary>
/// Fetches and caches the discovery document of one deployment: in memory, and in the session
/// store when there is one. Fresh for the <c>max-age</c> of its <c>Cache-Control</c>; after that
/// the copy is used and revalidated in the background with <c>If-None-Match</c>. A failed fetch
/// never fails the caller: the last good copy is used, and without one the built-in defaults
/// (<see cref="CurrentAsync"/> returns null).
/// </summary>
internal sealed class Discovery
{
    private sealed record Copy(DiscoveryDocument Document, string Raw, string? ETag, DateTimeOffset FetchedAt, int MaxAge);

    private sealed record StoredCopy(string? ETag, long FetchedAtMs, int MaxAge, JsonElement Document);

    public string DocumentUrl { get; }
    private readonly HttpClient _http;
    private readonly HostPolicy _policy;
    private readonly ISessionStore? _store;
    private readonly Func<DateTimeOffset> _now;
    private readonly string _storageKey;

    private readonly object _gate = new();
    private Copy? _copy;
    private DateTimeOffset? _lastFailure;
    private Task? _inFlight;
    private Task? _loaded;

    public Discovery(string documentUrl, HttpClient http, HostPolicy policy, ISessionStore? store = null, Func<DateTimeOffset>? clock = null)
    {
        DocumentUrl = documentUrl;
        _http = http;
        _policy = policy;
        _store = store;
        _now = clock ?? (() => DateTimeOffset.UtcNow);
        _storageKey = "foxlogin:discovery:" + documentUrl;
    }

    /// <summary>The copy in hand, without fetching (null: none yet, built-ins apply).</summary>
    public DiscoveryDocument? Snapshot
    {
        get
        {
            lock (_gate) return _copy?.Document;
        }
    }

    /// <summary>The fetch running now, if any (tests wait for background revalidations with it).</summary>
    internal Task? InFlight
    {
        get
        {
            lock (_gate) return _inFlight;
        }
    }

    /// <summary>
    /// The document to use now: a fresh copy; a stale copy (revalidated in the background); or,
    /// without a copy, the result of one fetch. Null means "use the built-in defaults".
    /// </summary>
    public async Task<DiscoveryDocument?> CurrentAsync(CancellationToken cancellationToken = default)
    {
        await LoadStoredAsync().ConfigureAwait(false);
        Copy? copy;
        lock (_gate) copy = _copy;
        if (copy is not null)
        {
            if (_now() >= copy.FetchedAt.AddSeconds(copy.MaxAge) && !CoolingDown())
            {
                _ = StartFetch(); // stale: serve it, revalidate in the background
            }
            return copy.Document;
        }
        if (CoolingDown()) return null;
        await StartFetch().WaitAsync(cancellationToken).ConfigureAwait(false);
        lock (_gate) return _copy?.Document;
    }

    /// <summary>Fetches the document now and waits for it. <paramref name="respectCooldown"/>: skip while a recent fetch failed.</summary>
    public async Task<DiscoveryDocument?> RefreshAsync(bool respectCooldown, CancellationToken cancellationToken = default)
    {
        await LoadStoredAsync().ConfigureAwait(false);
        if (!(respectCooldown && CoolingDown()))
        {
            await StartFetch().WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        lock (_gate) return _copy?.Document;
    }

    private bool CoolingDown()
    {
        lock (_gate) return _lastFailure is { } f && _now() - f < DiscoveryDefaults.FailureCooldown;
    }

    private Task StartFetch()
    {
        lock (_gate)
        {
            if (_inFlight is { IsCompleted: false } running) return running;
            var task = Task.Run(FetchAsync);
            _inFlight = task;
            return task;
        }
    }

    private Task LoadStoredAsync()
    {
        if (_store is null) return Task.CompletedTask;
        lock (_gate) return _loaded ??= LoadAsync();
    }

    private async Task LoadAsync()
    {
        try
        {
            var raw = await _store!.GetAsync(_storageKey).ConfigureAwait(false);
            if (raw is null) return;
            var stored = JsonSerializer.Deserialize<StoredCopy>(raw);
            if (stored is null) return;
            var doc = DiscoveryDocument.Parse(stored.Document.GetRawText());
            if (doc is null || !_policy.Allows(doc)) return;
            lock (_gate)
            {
                _copy ??= new Copy(doc, stored.Document.GetRawText(), stored.ETag, DateTimeOffset.FromUnixTimeMilliseconds(stored.FetchedAtMs), stored.MaxAge);
            }
        }
        catch (Exception)
        {
            // A broken stored copy is ignored: the document is fetched again.
        }
    }

    private async Task FetchAsync()
    {
        Copy? previous;
        lock (_gate) previous = _copy;
        try
        {
            using var timeout = new CancellationTokenSource(DiscoveryDefaults.FetchTimeout);
            using var request = new HttpRequestMessage(HttpMethod.Get, DocumentUrl);
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
            if (previous?.ETag is { } etag) request.Headers.TryAddWithoutValidation("If-None-Match", etag);
            using var response = await _http.SendAsync(request, timeout.Token).ConfigureAwait(false);
            var maxAge = MaxAge(response);
            if (response.StatusCode == HttpStatusCode.NotModified && previous is not null)
            {
                var renewed = previous with { FetchedAt = _now(), MaxAge = maxAge ?? previous.MaxAge };
                lock (_gate)
                {
                    _copy = renewed;
                    _lastFailure = null;
                }
                await PersistAsync(renewed).ConfigureAwait(false);
                return;
            }
            if (response.StatusCode != HttpStatusCode.OK)
            {
                Failed();
                return;
            }
            var text = await response.Content.ReadAsStringAsync(timeout.Token).ConfigureAwait(false);
            var doc = DiscoveryDocument.Parse(text);
            if (doc is null || !_policy.Allows(doc))
            {
                Failed();
                return;
            }
            var copy = new Copy(doc, text, response.Headers.ETag?.ToString(), _now(), maxAge ?? DiscoveryDefaults.DefaultMaxAgeSeconds);
            lock (_gate)
            {
                _copy = copy;
                _lastFailure = null;
            }
            await PersistAsync(copy).ConfigureAwait(false);
        }
        catch (Exception)
        {
            Failed();
        }
    }

    private void Failed()
    {
        lock (_gate) _lastFailure = _now();
    }

    /// <summary><c>max-age</c> of <c>Cache-Control</c>; 0 for <c>no-store</c>/<c>no-cache</c>; null when absent.</summary>
    private static int? MaxAge(HttpResponseMessage response)
    {
        var cc = response.Headers.CacheControl;
        if (cc is null) return null;
        if (cc.NoStore || cc.NoCache) return 0;
        return cc.MaxAge is { } age ? (int)Math.Max(0, age.TotalSeconds) : null;
    }

    private async Task PersistAsync(Copy copy)
    {
        if (_store is null) return;
        try
        {
            using var parsed = JsonDocument.Parse(copy.Raw);
            var stored = new StoredCopy(copy.ETag, copy.FetchedAt.ToUnixTimeMilliseconds(), copy.MaxAge, parsed.RootElement.Clone());
            await _store.SetAsync(_storageKey, JsonSerializer.Serialize(stored)).ConfigureAwait(false);
        }
        catch (Exception)
        {
            // Storage is an optimisation: a failing store keeps the copy in memory only.
        }
    }
}

/// <summary>Resolves operations against a document copy and the SDK's built-in table.</summary>
internal static class Operations
{
    private static readonly HashSet<char> Unreserved = new("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~");

    /// <summary>The operation: from the document, else the built-in table; null when neither has it.</summary>
    public static DiscoveryOperation? Find(DiscoveryDocument? doc, IReadOnlyDictionary<string, DiscoveryOperation> builtIn, string operationId)
    {
        if (doc is not null && doc.Operations.TryGetValue(operationId, out var op)) return op;
        return builtIn.TryGetValue(operationId, out var b) ? b : null;
    }

    public static FoxLoginError Unknown(string operationId) =>
        new(0, "unknown_operation", $"The operation {operationId} is not in the discovery document nor known to this SDK.",
            details: new Dictionary<string, object?> { ["operation"] = operationId });

    public static FoxLoginError NotCallable(string operationId, string server) =>
        new(0, "operation_not_callable", $"The operation {operationId} is served by a {server} server, which this client does not call.",
            details: new Dictionary<string, object?> { ["operation"] = operationId, ["server"] = server });

    /// <summary>Percent-encodes a path segment: only unreserved characters stay as they are.</summary>
    public static string EncodeSegment(string value)
    {
        var sb = new StringBuilder();
        foreach (var b in Encoding.UTF8.GetBytes(value))
        {
            var c = (char)b;
            if (b < 128 && Unreserved.Contains(c)) sb.Append(c);
            else sb.Append('%').Append(b.ToString("X2", CultureInfo.InvariantCulture));
        }
        return sb.ToString();
    }

    /// <summary>The path with <c>{name}</c> placeholders filled in (encoded) and the query appended.</summary>
    public static string Fill(string operationId, string path, IReadOnlyDictionary<string, string>? pathParams, IReadOnlyDictionary<string, string>? query = null)
    {
        var sb = new StringBuilder();
        var i = 0;
        while (i < path.Length)
        {
            var open = path.IndexOf('{', i);
            if (open < 0)
            {
                sb.Append(path, i, path.Length - i);
                break;
            }
            var close = path.IndexOf('}', open);
            if (close < 0)
            {
                sb.Append(path, i, path.Length - i);
                break;
            }
            sb.Append(path, i, open - i);
            var name = path[(open + 1)..close];
            if (pathParams is null || !pathParams.TryGetValue(name, out var value) || value is null)
            {
                throw new FoxLoginError(0, "invalid_request", $"The operation {operationId} needs the path parameter {name}.",
                    details: new Dictionary<string, object?> { ["field"] = name });
            }
            sb.Append(EncodeSegment(value));
            i = close + 1;
        }
        if (query is not null && query.Count > 0)
        {
            sb.Append(path.Contains('?') ? '&' : '?');
            sb.Append(string.Join("&", query.Select(kv => Uri.EscapeDataString(kv.Key) + "=" + Uri.EscapeDataString(kv.Value ?? ""))));
        }
        return sb.ToString();
    }

    public static HttpMethod Method(DiscoveryOperation op) => new(op.Method);

    private static DiscoveryOperation Op(string method, string path, string server, params string[] also) => new(method, path, server, also);

    /// <summary>The operations the end-user client wraps (the same entries the document lists for them today).</summary>
    public static readonly IReadOnlyDictionary<string, DiscoveryOperation> Client = new Dictionary<string, DiscoveryOperation>
    {
        ["discovery.get"] = Op("GET", "/.well-known/foxlogin-configuration", "management", "region"),
        ["keys.jwks"] = Op("GET", "/.well-known/jwks.json", "management", "region"),
        ["client.app"] = Op("GET", "/v1/client/app", "region"),
        ["client.check"] = Op("POST", "/v1/client/check", "region"),
        ["client.hosted.token"] = Op("POST", "/v1/client/hosted/token", "region"),
        ["client.invitations.accept"] = Op("POST", "/v1/client/invitations/accept", "region"),
        ["client.invitations.lookup"] = Op("POST", "/v1/client/invitations/lookup", "region"),
        ["client.identifiers.list"] = Op("GET", "/v1/client/identifiers", "region"),
        ["client.identifiers.changes.create"] = Op("POST", "/v1/client/identifiers/changes", "region"),
        ["client.identifiers.changes.old_code"] = Op("POST", "/v1/client/identifiers/changes/{change_id}/old_code", "region"),
        ["client.identifiers.changes.passkey_options"] = Op("POST", "/v1/client/identifiers/changes/{change_id}/passkey/options", "region"),
        ["client.identifiers.changes.factor"] = Op("POST", "/v1/client/identifiers/changes/{change_id}/factor", "region"),
        ["client.identifiers.changes.confirm"] = Op("POST", "/v1/client/identifiers/changes/{change_id}/confirm", "region"),
        ["client.identifiers.changes.resend"] = Op("POST", "/v1/client/identifiers/changes/{change_id}/resend", "region"),
        ["client.identifiers.changes.cancel"] = Op("DELETE", "/v1/client/identifiers/changes/{change_id}", "region"),
        ["client.identifiers.primary"] = Op("POST", "/v1/client/identifiers/{identifier_id}/primary", "region"),
        ["client.identifiers.dispute"] = Op("POST", "/v1/client/identifiers/dispute", "region"),
        ["client.identifiers.disputes.restore"] = Op("POST", "/v1/client/identifiers/disputes/{dispute_id}/restore", "region"),
        ["client.ip"] = Op("GET", "/v1/client/ip", "region"),
        ["client.locate"] = Op("POST", "/v1/client/locate", "region"),
        ["client.mfa.sms.enable"] = Op("POST", "/v1/client/mfa/sms/enable", "region"),
        ["client.mfa.sms.remove"] = Op("POST", "/v1/client/mfa/sms/remove", "region"),
        ["client.mfa.sms.send"] = Op("POST", "/v1/client/mfa/sms/send", "region"),
        ["client.mfa.sms.setup"] = Op("POST", "/v1/client/mfa/sms/setup", "region"),
        ["client.mfa.totp.disable"] = Op("POST", "/v1/client/mfa/totp/disable", "region"),
        ["client.mfa.totp.enable"] = Op("POST", "/v1/client/mfa/totp/enable", "region"),
        ["client.mfa.totp.setup"] = Op("POST", "/v1/client/mfa/totp/setup", "region"),
        ["client.oauth.complete"] = Op("POST", "/v1/client/oauth/complete", "region"),
        ["client.oauth.token"] = Op("POST", "/v1/client/oauth/token", "region"),
        ["client.passkeys.delete"] = Op("DELETE", "/v1/client/passkeys/{passkey_id}", "region"),
        ["client.passkeys.list"] = Op("GET", "/v1/client/passkeys", "region"),
        ["client.passkeys.register.finish"] = Op("POST", "/v1/client/passkeys/register/finish", "region"),
        ["client.passkeys.register.start"] = Op("POST", "/v1/client/passkeys/register/start", "region"),
        ["client.passkeys.update"] = Op("PATCH", "/v1/client/passkeys/{passkey_id}", "region"),
        ["client.password_reset"] = Op("POST", "/v1/client/password_reset", "region"),
        ["client.password_reset.confirm"] = Op("POST", "/v1/client/password_reset/confirm", "region"),
        ["client.password_reset.link.check"] = Op("POST", "/v1/client/password_reset/link/check", "region"),
        ["client.password_reset.link.confirm"] = Op("POST", "/v1/client/password_reset/link/confirm", "region"),
        ["client.profile.get"] = Op("GET", "/v1/client/profile", "region"),
        ["client.profile.update"] = Op("PATCH", "/v1/client/profile", "region"),
        ["client.requirements.complete"] = Op("POST", "/v1/client/requirements/complete", "region"),
        ["client.sign_in"] = Op("POST", "/v1/client/sign_in", "region"),
        ["client.sign_in.code"] = Op("POST", "/v1/client/sign_in/code", "region"),
        ["client.sign_in.code.verify"] = Op("POST", "/v1/client/sign_in/code/verify", "region"),
        ["client.sign_in.email_code"] = Op("POST", "/v1/client/sign_in/email_code", "region"),
        ["client.sign_in.email_code.verify"] = Op("POST", "/v1/client/sign_in/email_code/verify", "region"),
        ["client.sign_in.magic_link"] = Op("POST", "/v1/client/sign_in/magic_link", "region"),
        ["client.sign_in.magic_link.code"] = Op("POST", "/v1/client/sign_in/magic_link/code", "region"),
        ["client.sign_in.magic_link.verify"] = Op("POST", "/v1/client/sign_in/magic_link/verify", "region"),
        ["client.sign_in.mfa"] = Op("POST", "/v1/client/sign_in/mfa", "region"),
        ["client.sign_in.mfa.passkey"] = Op("POST", "/v1/client/sign_in/mfa/passkey", "region"),
        ["client.sign_in.mfa.passkey.verify"] = Op("POST", "/v1/client/sign_in/mfa/passkey/verify", "region"),
        ["client.sign_in.mfa.sms"] = Op("POST", "/v1/client/sign_in/mfa/sms", "region"),
        ["client.sign_in.passkey"] = Op("POST", "/v1/client/sign_in/passkey", "region"),
        ["client.sign_in.passkey.verify"] = Op("POST", "/v1/client/sign_in/passkey/verify", "region"),
        ["client.sign_in.sms"] = Op("POST", "/v1/client/sign_in/sms", "region"),
        ["client.sign_in.sms.verify"] = Op("POST", "/v1/client/sign_in/sms/verify", "region"),
        ["client.sign_out"] = Op("POST", "/v1/client/sign_out", "region"),
        ["client.sign_up"] = Op("POST", "/v1/client/sign_up", "region"),
        ["client.sign_up.code"] = Op("POST", "/v1/client/sign_up/code", "region"),
        ["client.sign_up.complete"] = Op("POST", "/v1/client/sign_up/complete", "region"),
        ["client.sign_up.start"] = Op("POST", "/v1/client/sign_up/start", "region"),
        ["client.sign_up.verify"] = Op("POST", "/v1/client/sign_up/verify", "region"),
        ["client.step_up"] = Op("POST", "/v1/client/step_up", "region"),
        ["client.token.refresh"] = Op("POST", "/v1/client/token", "region"),
        ["hosted.reset_password"] = Op("GET", "/hosted/reset-password", "hosted"),
        ["hosted.sign_in"] = Op("GET", "/hosted/sign-in", "hosted"),
        ["hosted.sign_out"] = Op("GET", "/hosted/sign-out", "hosted"),
        ["hosted.sign_up"] = Op("GET", "/hosted/sign-up", "hosted"),
        ["oauth.google.start"] = Op("GET", "/v1/oauth/google/start", "hosted"),
        ["oauth.start"] = Op("GET", "/v1/oauth/{provider}/start", "hosted"),
    };

    /// <summary>The operations the management client wraps.</summary>
    public static readonly IReadOnlyDictionary<string, DiscoveryOperation> Management = new Dictionary<string, DiscoveryOperation>
    {
        ["discovery.get"] = Op("GET", "/.well-known/foxlogin-configuration", "management", "region"),
        ["keys.jwks"] = Op("GET", "/.well-known/jwks.json", "management", "region"),
        ["applications.create"] = Op("POST", "/v1/applications", "management"),
        ["applications.get"] = Op("GET", "/v1/applications/{app_id}", "management"),
        ["applications.list"] = Op("GET", "/v1/applications", "management"),
        ["applications.providers.get"] = Op("GET", "/v1/applications/{app_id}/providers/{provider}", "management"),
        ["applications.providers.list"] = Op("GET", "/v1/applications/{app_id}/providers", "management"),
        ["applications.providers.set"] = Op("PUT", "/v1/applications/{app_id}/providers/{provider}", "management"),
        ["applications.tokens.verify"] = Op("POST", "/v1/applications/{app_id}/tokens/verify", "management"),
        ["applications.update"] = Op("PATCH", "/v1/applications/{app_id}", "management"),
        ["invitations.create"] = Op("POST", "/v1/applications/{app_id}/invitations", "management"),
        ["invitations.create_bulk"] = Op("POST", "/v1/applications/{app_id}/invitations/bulk", "management"),
        ["invitations.get"] = Op("GET", "/v1/applications/{app_id}/invitations/{invitation_id}", "management"),
        ["invitations.list"] = Op("GET", "/v1/applications/{app_id}/invitations", "management"),
        ["invitations.resend"] = Op("POST", "/v1/applications/{app_id}/invitations/{invitation_id}/resend", "management"),
        ["invitations.revoke"] = Op("POST", "/v1/applications/{app_id}/invitations/{invitation_id}/revoke", "management"),
        ["links.verify"] = Op("POST", "/v1/links/verify", "management"),
        ["organization.claim_link"] = Op("POST", "/v1/claim-link", "management"),
        ["users.batch"] = Op("POST", "/v1/applications/{app_id}/users/batch", "management"),
        ["users.create"] = Op("POST", "/v1/applications/{app_id}/users", "management"),
        ["users.get"] = Op("GET", "/v1/applications/{app_id}/users/{user_id}", "management"),
        ["users.list"] = Op("GET", "/v1/applications/{app_id}/users", "management"),
        ["users.labels.set"] = Op("PUT", "/v1/applications/{app_id}/users/{user_id}/labels", "management"),
        ["users.identifiers.list"] = Op("GET", "/v1/applications/{app_id}/users/{user_id}/identifiers", "management"),
        ["users.identifiers.create"] = Op("POST", "/v1/applications/{app_id}/users/{user_id}/identifiers", "management"),
        ["users.identifiers.update"] = Op("PATCH", "/v1/applications/{app_id}/users/{user_id}/identifiers/{identifier_id}", "management"),
        ["users.identifiers.delete"] = Op("DELETE", "/v1/applications/{app_id}/users/{user_id}/identifiers/{identifier_id}", "management"),
        ["users.unfreeze"] = Op("POST", "/v1/applications/{app_id}/users/{user_id}/unfreeze", "management"),
        ["users.passkeys.delete"] = Op("DELETE", "/v1/applications/{app_id}/users/{user_id}/passkeys/{passkey_id}", "management"),
        ["users.passkeys.list"] = Op("GET", "/v1/applications/{app_id}/users/{user_id}/passkeys", "management"),
    };
}
