using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using FoxLogin.Models;
using NSec.Cryptography;
using Xunit;

namespace FoxLogin.Tests;

/// <summary>
/// A fake deployment that serves the discovery document (from the fixture generated from
/// api/openapi.yaml, changed per test) on every host and answers API calls with <see cref="Api"/>.
/// </summary>
internal sealed class DiscoveryNet : HttpMessageHandler
{
    public const string DocPath = "/.well-known/foxlogin-configuration";
    public string DocJson = DiscoveryNet.Fixture().ToJsonString();
    public string ETag = "\"v1\"";
    public int MaxAge = 300;
    /// <summary>200 serves the document; anything else is answered with that status.</summary>
    public int DocStatus = 200;
    public List<CapturedRequest> DocRequests { get; } = new();
    public List<CapturedRequest> Calls { get; } = new();
    public Func<CapturedRequest, (int Status, object? Body)> Api = r => (404, new { error = new { code = "not_found", message = r.Uri.ToString() } });

    public static JsonObject Fixture() =>
        JsonNode.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Fixtures", "foxlogin-configuration.json")))!.AsObject();

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var body = request.Content is null ? "" : await request.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
        var headers = request.Headers.ToDictionary(h => h.Key, h => string.Join(",", h.Value));
        var captured = new CapturedRequest(request.Method.Method, request.RequestUri!, headers, body);
        if (request.RequestUri!.AbsolutePath == DocPath)
        {
            lock (DocRequests) DocRequests.Add(captured);
            if (DocStatus != 200) return new HttpResponseMessage((HttpStatusCode)DocStatus);
            var cache = $"public, max-age={MaxAge}";
            if (headers.TryGetValue("If-None-Match", out var inm) && inm == ETag)
            {
                var notModified = new HttpResponseMessage(HttpStatusCode.NotModified);
                notModified.Headers.TryAddWithoutValidation("ETag", ETag);
                notModified.Headers.TryAddWithoutValidation("Cache-Control", cache);
                return notModified;
            }
            var ok = new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(DocJson, Encoding.UTF8, "application/json") };
            ok.Headers.TryAddWithoutValidation("ETag", ETag);
            ok.Headers.TryAddWithoutValidation("Cache-Control", cache);
            return ok;
        }
        lock (Calls) Calls.Add(captured);
        var (status, answer) = Api(captured);
        var response = new HttpResponseMessage((HttpStatusCode)status);
        if (answer is not null) response.Content = new StringContent(JsonSerializer.Serialize(answer), Encoding.UTF8, "application/json");
        return response;
    }
}

public class DiscoveryTests
{
    private const string Key = "pk_live_eu_x";

    private static string B64(string s) => Convert.ToBase64String(Encoding.UTF8.GetBytes(s)).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static Dictionary<string, object?> Session(string region) => new()
    {
        ["user"] = new Dictionary<string, object?>
        {
            ["id"] = $"usr_{region.ToLowerInvariant()}_1", ["region"] = region, ["email"] = "ada@example.com", ["email_verified"] = true,
            ["country"] = "US", ["status"] = "active", ["labels"] = new Dictionary<string, object?>(), ["created_at"] = "2026-12-11T00:00:00Z",
        },
        ["session_id"] = "ses_1",
        ["access_token"] = B64("""{"alg":"EdDSA"}""") + "." + B64("{\"sub\":\"usr_1\",\"rgn\":\"" + region + "\"}") + ".sig",
        ["refresh_token"] = "rt1",
        ["token_type"] = "Bearer",
        ["expires_in"] = 600,
    };

    private static FoxLoginClient Client(DiscoveryNet net, Func<DateTimeOffset>? clock = null, ISessionStore? store = null, IReadOnlyList<string>? allowedHosts = null) =>
        new(new FoxLoginClientOptions { PublishableKey = Key, HttpClient = new HttpClient(net), Clock = clock, SessionStore = store, AllowedHosts = allowedHosts });

    private static Task Settled(FoxLoginClient client) => client.Discovery.InFlight ?? Task.CompletedTask;

    private static string Url(CapturedRequest r) => r.Uri.GetLeftPart(UriPartial.Path);

    // ---- 1. A region that is only in the document ----

    [Fact]
    public async Task ARegionOnlyInTheDocumentIsUsedForTheAccountsCalls()
    {
        var net = new DiscoveryNet();
        var doc = DiscoveryNet.Fixture();
        doc["regions"]!["US"] = new JsonObject
        {
            ["host"] = "https://us1.auth.foxlogin.app", ["jwks_uri"] = "https://us1.auth.foxlogin.app/.well-known/jwks.json", ["status"] = "active",
        };
        net.DocJson = doc.ToJsonString();
        net.Api = r => (r.Method + " " + Url(r)) switch
        {
            "POST https://eu.auth.foxlogin.app/v1/client/locate" => (200, new { region = "EU", host = "https://eu.auth.foxlogin.app" }),
            "POST https://eu.auth.foxlogin.app/v1/client/sign_in" => (200, Session("US")),
            "GET https://us1.auth.foxlogin.app/v1/client/profile" => (200, Session("US")["user"]),
            _ => (500, new { error = new { code = "unexpected", message = r.Method + " " + r.Uri } }),
        };
        var fox = Client(net);

        await fox.SignInAsync("ada@example.com", "pw");
        var user = await fox.GetProfileAsync();

        Assert.Equal("US", user.Region);
        Assert.Equal("https://us1.auth.foxlogin.app", await fox.AccountHostAsync());
        Assert.Equal("https://us1.auth.foxlogin.app/v1/client/profile", Url(net.Calls.Last()));
    }

    // ---- 2. A path moved in the document ----

    [Fact]
    public async Task APathMovedInTheDocumentIsUsedByTheTypedMethods()
    {
        var net = new DiscoveryNet();
        var doc = DiscoveryNet.Fixture();
        doc["operations"]!["client.ip"]!["path"] = "/v2/client/ip-check";
        doc["operations"]!["client.check"]!["path"] = "/v2/client/availability";
        net.DocJson = doc.ToJsonString();
        net.Api = r => Url(r) switch
        {
            "https://eu.auth.foxlogin.app/v2/client/ip-check" => (200, new { country = "DE", sign_up_allowed = true, sign_in_allowed = true }),
            "https://eu.auth.foxlogin.app/v2/client/availability" => (200, new { available = true }),
            _ => (404, new { error = new { code = "not_found", message = r.Uri.ToString() } }),
        };
        var fox = Client(net);

        Assert.Equal("DE", (await fox.CheckIpAsync()).Country);
        await fox.CheckAvailabilityAsync("username", "ada");
        Assert.Equal(new[] { "https://eu.auth.foxlogin.app/v2/client/ip-check", "https://eu.auth.foxlogin.app/v2/client/availability" }, net.Calls.Select(Url));
        Assert.Single(net.DocRequests); // read once, then cached
    }

    // ---- 3. request() reaches an operation the SDK has no method for ----

    [Fact]
    public async Task RequestReachesAnOperationThisSdkHasNoMethodFor()
    {
        var net = new DiscoveryNet();
        var doc = DiscoveryNet.Fixture();
        doc["operations"]!["client.widgets.get"] = new JsonObject { ["method"] = "GET", ["path"] = "/v1/client/widgets/{widget_id}", ["server"] = "region" };
        net.DocJson = doc.ToJsonString();
        net.Api = r => (r.Method + " " + Url(r)) switch
        {
            "GET https://eu.auth.foxlogin.app/v1/client/widgets/a%20b%2Fc" => (200, new { id = "a b/c", colour = r.Uri.Query }),
            "POST https://eu.auth.foxlogin.app/v1/client/locate" => (200, new { region = "TR", host = "https://tr.auth.foxlogin.app" }),
            "POST https://tr.auth.foxlogin.app/v1/client/sign_in" => (200, Session("TR")),
            "GET https://tr.auth.foxlogin.app/v1/client/widgets/w1" => (200, new { id = "w1" }),
            "GET https://tr.auth.foxlogin.app/v1/client/sessions" => (200, new { data = Array.Empty<object>() }),
            _ => (500, new { error = new { code = "unexpected", message = r.Method + " " + r.Uri } }),
        };
        var fox = Client(net);

        // Signed out: the entry host, with the publishable key, the placeholder encoded.
        var widget = await fox.RequestAsync("client.widgets.get", new Dictionary<string, string> { ["widget_id"] = "a b/c" },
            new Dictionary<string, string> { ["colour"] = "red" });
        Assert.Equal("a b/c", widget!.Value.GetProperty("id").GetString());
        Assert.Equal("?colour=red", widget.Value.GetProperty("colour").GetString());
        Assert.Equal(Key, net.Calls.Last().Headers["X-Fox-Publishable-Key"]);
        Assert.False(net.Calls.Last().Headers.ContainsKey("Authorization"));

        // Signed in: the account's region, with the access token.
        await fox.SignInAsync("ada@example.com", "pw");
        await fox.RequestAsync("client.widgets.get", new Dictionary<string, string> { ["widget_id"] = "w1" });
        Assert.StartsWith("Bearer ", net.Calls.Last().Headers["Authorization"]);
        // An operation of the document the SDK wraps no method for (own sessions).
        await fox.RequestAsync("client.sessions.list");
        Assert.Equal("https://tr.auth.foxlogin.app/v1/client/sessions", Url(net.Calls.Last()));

        var unknown = await Assert.ThrowsAsync<FoxLoginError>(() => fox.RequestAsync("client.nothing.here"));
        Assert.Equal("unknown_operation", unknown.Code);
        var missing = await Assert.ThrowsAsync<FoxLoginError>(() => fox.RequestAsync("client.widgets.get"));
        Assert.Equal("invalid_request", missing.Code);
        var page = await Assert.ThrowsAsync<FoxLoginError>(() => fox.RequestAsync("hosted.sign_in"));
        Assert.Equal("operation_not_callable", page.Code);
        var management = await Assert.ThrowsAsync<FoxLoginError>(() => fox.RequestAsync("users.get", new Dictionary<string, string> { ["app_id"] = "a", ["user_id"] = "u" }));
        Assert.Equal("operation_not_callable", management.Code);
        Assert.Equal("https://tr.auth.foxlogin.app/hosted/sign-in?locale=tr",
            await fox.OperationUrlAsync("hosted.sign_in", query: new Dictionary<string, string> { ["locale"] = "tr" }));
    }

    // ---- 4. Fallback chain ----

    [Fact]
    public async Task WithDiscoveryDownAndNoCopyTheBuiltInsAreUsed()
    {
        var net = new DiscoveryNet { DocStatus = 503 };
        net.Api = r => Url(r) == "https://eu.auth.foxlogin.app/v1/client/ip" ? (200, new { country = "DE" }) : (404, null);
        var fox = Client(net);

        Assert.Equal("DE", (await fox.CheckIpAsync()).Country);
        Assert.Equal("DE", (await fox.CheckIpAsync()).Country);
        // A failed read is not retried at once (30 s): the second call did not ask again.
        Assert.Single(net.DocRequests);
    }

    [Fact]
    public async Task AnExpiredCopyIsKeptWhenTheRefreshFails()
    {
        var now = DateTimeOffset.UtcNow;
        var net = new DiscoveryNet();
        var doc = DiscoveryNet.Fixture();
        doc["operations"]!["client.ip"]!["path"] = "/v2/client/ip";
        net.DocJson = doc.ToJsonString();
        net.Api = r => Url(r) == "https://eu.auth.foxlogin.app/v2/client/ip" ? (200, new { country = "TR" }) : (404, null);
        var fox = Client(net, () => now);

        Assert.Equal("TR", (await fox.CheckIpAsync()).Country);
        net.DocStatus = 503;
        now = now.AddSeconds(301);
        Assert.Equal("TR", (await fox.CheckIpAsync()).Country);
        await Settled(fox);
        Assert.Equal(2, net.DocRequests.Count);
        Assert.Equal("TR", (await fox.CheckIpAsync()).Country);
    }

    [Fact]
    public async Task ANewClientUsesTheStoredCopyWhenDiscoveryIsDown()
    {
        var store = new MemorySessionStore();
        var net = new DiscoveryNet();
        var doc = DiscoveryNet.Fixture();
        doc["operations"]!["client.ip"]!["path"] = "/v2/client/ip";
        net.DocJson = doc.ToJsonString();
        net.Api = r => Url(r) == "https://eu.auth.foxlogin.app/v2/client/ip" ? (200, new { country = "TR" }) : (404, null);
        await Client(net, store: store).CheckIpAsync();

        var down = new DiscoveryNet { DocStatus = 503, Api = net.Api };
        var later = Client(down, store: store);
        Assert.Equal("TR", (await later.CheckIpAsync()).Country);
        Assert.Equal("https://eu.auth.foxlogin.app/v2/client/ip", Url(down.Calls.Single()));
    }

    // ---- 5. Host check ----

    [Fact]
    public async Task ADocumentNamingAHostOutsideFoxloginAppIsRefused()
    {
        var net = new DiscoveryNet();
        var evil = DiscoveryNet.Fixture();
        evil["operations"]!["client.ip"]!["path"] = "/v9/ip";
        evil["regions"]!["EU"]!["host"] = "https://eu.auth.foxlogin.app.evil.example";
        net.DocJson = evil.ToJsonString();
        net.Api = r => (200, new { country = "DE" });
        var fox = Client(net);

        await fox.CheckIpAsync();
        // Not used: neither its path nor its host.
        Assert.Equal("https://eu.auth.foxlogin.app/v1/client/ip", Url(net.Calls.Single()));
    }

    [Fact]
    public async Task ARefusedDocumentKeepsThePreviousCopy()
    {
        var now = DateTimeOffset.UtcNow;
        var net = new DiscoveryNet();
        var good = DiscoveryNet.Fixture();
        good["operations"]!["client.ip"]!["path"] = "/v2/client/ip";
        net.DocJson = good.ToJsonString();
        net.Api = r => (200, new { country = "DE" });
        var fox = Client(net, () => now);
        await fox.CheckIpAsync();

        var tampered = DiscoveryNet.Fixture();
        tampered["management_api"] = "http://localhost:9999"; // http, not allowed
        tampered["operations"]!["client.ip"]!["path"] = "/v3/client/ip";
        net.DocJson = tampered.ToJsonString();
        net.ETag = "\"v2\"";
        now = now.AddSeconds(301);
        await fox.CheckIpAsync();
        await Settled(fox);
        await fox.CheckIpAsync();
        Assert.All(net.Calls, c => Assert.Equal("https://eu.auth.foxlogin.app/v2/client/ip", Url(c)));
    }

    [Fact]
    public async Task AllowedHostsAdmitsACustomHost()
    {
        var doc = DiscoveryNet.Fixture();
        doc["regions"]!["EU"]!["host"] = "https://eu.login.example.com";
        var net = new DiscoveryNet { DocJson = doc.ToJsonString(), Api = r => (200, new { country = "DE" }) };

        await Client(net).CheckIpAsync();
        Assert.Equal("https://eu.auth.foxlogin.app/v1/client/ip", Url(net.Calls.Last()));

        var allowed = new DiscoveryNet { DocJson = doc.ToJsonString(), Api = net.Api };
        await Client(allowed, allowedHosts: new[] { "login.example.com" }).CheckIpAsync();
        Assert.Equal("https://eu.login.example.com/v1/client/ip", Url(allowed.Calls.Last()));

        // http is never admitted for a host other than localhost / 127.0.0.1, even when listed.
        var policy = new HostPolicy(new[] { "http://login.example.com", "http://localhost" }, Array.Empty<string>());
        Assert.False(policy.Allows("http://login.example.com/x"));
        Assert.True(policy.Allows("http://localhost:8081"));
        Assert.False(new HostPolicy(null, Array.Empty<string>()).Allows("http://localhost:8081"));
        Assert.False(new HostPolicy(null, Array.Empty<string>()).Allows("https://user@eu.auth.foxlogin.app"));
        Assert.True(new HostPolicy(null, new[] { "http://127.0.0.1:5000" }).Allows("http://127.0.0.1:6000"));
    }

    // ---- 6 + 7. ETag/304 and cache expiry ----

    [Fact]
    public async Task TheCopyIsFreshForMaxAgeThenRevalidatedWithItsETag()
    {
        var now = DateTimeOffset.UtcNow;
        var net = new DiscoveryNet { MaxAge = 120, Api = r => (200, new { country = "DE" }) };
        var fox = Client(net, () => now);

        await fox.CheckIpAsync();
        now = now.AddSeconds(119);
        await fox.CheckIpAsync();
        await Settled(fox);
        Assert.Single(net.DocRequests);
        Assert.False(net.DocRequests[0].Headers.ContainsKey("If-None-Match"));

        now = now.AddSeconds(2);
        await fox.CheckIpAsync();
        await Settled(fox);
        Assert.Equal(2, net.DocRequests.Count);
        Assert.Equal("\"v1\"", net.DocRequests[1].Headers["If-None-Match"]);

        // 304 renewed the copy: fresh again for max-age.
        now = now.AddSeconds(100);
        await fox.CheckIpAsync();
        await Settled(fox);
        Assert.Equal(2, net.DocRequests.Count);

        // A changed document (new ETag) replaces the copy.
        var doc = DiscoveryNet.Fixture();
        doc["operations"]!["client.ip"]!["path"] = "/v2/client/ip";
        net.DocJson = doc.ToJsonString();
        net.ETag = "\"v2\"";
        now = now.AddSeconds(121);
        await fox.CheckIpAsync();
        await Settled(fox);
        await fox.CheckIpAsync();
        Assert.Equal("https://eu.auth.foxlogin.app/v2/client/ip", Url(net.Calls.Last()));
    }

    [Fact]
    public async Task NoDocumentOfAnUnknownVersionIsUsed()
    {
        var doc = DiscoveryNet.Fixture();
        doc["version"] = 2;
        doc["operations"]!["client.ip"]!["path"] = "/v2/client/ip";
        var net = new DiscoveryNet { DocJson = doc.ToJsonString(), Api = r => (200, new { country = "DE" }) };
        await Client(net).CheckIpAsync();
        Assert.Equal("https://eu.auth.foxlogin.app/v1/client/ip", Url(net.Calls.Single()));
        Assert.Null(DiscoveryDocument.Parse("""{"version":1,"management_api":"https://api.foxlogin.app","regions":{},"operations":{"x":{"method":"TRACE","path":"/x","server":"region"}}}"""));
    }

    [Fact]
    public async Task ARegionThatIsNotActiveGetsNoNewSignUps()
    {
        var doc = DiscoveryNet.Fixture();
        doc["regions"]!["TR"]!["status"] = "draining";
        var net = new DiscoveryNet { DocJson = doc.ToJsonString() };
        net.Api = r => (r.Method + " " + Url(r)) switch
        {
            "GET https://eu.auth.foxlogin.app/v1/client/app" => (200, new { id = "app_1", regions = new { countries = new Dictionary<string, string> { ["TR"] = "TR" }, @default = "EU" } }),
            "POST https://eu.auth.foxlogin.app/v1/client/sign_up" => (202, new { status = "verification_sent" }),
            _ => (500, new { error = new { code = "unexpected", message = r.Method + " " + r.Uri } }),
        };
        await Client(net).SignUpAsync("elif@example.com", "a-long-password", "TR");
        Assert.Equal("https://eu.auth.foxlogin.app/v1/client/sign_up", Url(net.Calls.Last()));
    }

    // ---- Management client ----

    [Fact]
    public async Task TheManagementClientFollowsTheDocument()
    {
        var doc = DiscoveryNet.Fixture();
        doc["management_api"] = "https://api2.foxlogin.app";
        doc["operations"]!["users.get"]!["path"] = "/v2/apps/{app_id}/people/{user_id}";
        var net = new DiscoveryNet { DocJson = doc.ToJsonString() };
        net.Api = r => (r.Method + " " + Url(r)) switch
        {
            "GET https://api2.foxlogin.app/v2/apps/app_1/people/usr_1" => (200, Session("EU")["user"]),
            "GET https://api2.foxlogin.app/v1/applications/app_1/webhooks" => (200, new { data = new[] { new { id = "wh_1" } } }),
            _ => (500, new { error = new { code = "unexpected", message = r.Method + " " + r.Uri } }),
        };
        var admin = new FoxLoginAdminClient(new FoxLoginAdminClientOptions { SecretKey = "sk_live_eu_x", HttpClient = new HttpClient(net) });

        Assert.Equal("ada@example.com", (await admin.GetUserAsync("app_1", "usr_1")).Email);
        Assert.Equal("https://api.foxlogin.app" + DiscoveryNet.DocPath, net.DocRequests.Single().Uri.ToString());
        var hooks = await admin.RequestAsync("webhooks.list", new Dictionary<string, string> { ["app_id"] = "app_1" });
        Assert.Equal("wh_1", hooks!.Value.GetProperty("data")[0].GetProperty("id").GetString());
        Assert.All(net.Calls, c => Assert.Equal("Bearer sk_live_eu_x", c.Headers["Authorization"]));
        var region = await Assert.ThrowsAsync<FoxLoginError>(() => admin.RequestAsync("client.sign_up"));
        Assert.Equal("operation_not_callable", region.Code);
        Assert.Equal("unknown_operation", (await Assert.ThrowsAsync<FoxLoginError>(() => admin.RequestAsync("nope.nope"))).Code);
    }

    [Fact]
    public async Task TheManagementClientUsesItsBaseUrlWithoutADocument()
    {
        var net = new DiscoveryNet { DocStatus = 404, Api = r => (200, Session("EU")["user"]) };
        var admin = new FoxLoginAdminClient(new FoxLoginAdminClientOptions { SecretKey = "sk_live_eu_x", BaseUrl = "http://localhost:8080", HttpClient = new HttpClient(net) });
        await admin.GetUserAsync("app 1", "usr_1");
        Assert.Equal("http://localhost:8080/v1/applications/app%201/users/usr_1", net.Calls.Single().Uri.AbsoluteUri);
        Assert.Equal("http://localhost:8080" + DiscoveryNet.DocPath, net.DocRequests.Single().Uri.ToString());
    }
}

/// <summary>Token verification with the key sets and issuer of the discovery document.</summary>
[Collection("JWKS cache")]
public class DiscoveryVerifierTests
{
    private readonly Key _key = Key.Create(SignatureAlgorithm.Ed25519, new KeyCreationParameters { ExportPolicy = KeyExportPolicies.AllowPlaintextExport });

    public DiscoveryVerifierTests() => FoxLoginTokenVerifier.ClearCache();

    private static string B64(byte[] b) => Convert.ToBase64String(b).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private string Token(string kid, string iss)
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var header = B64(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new { alg = "EdDSA", typ = "JWT", kid })));
        var payload = B64(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new { iss, sub = "usr_us_1", rgn = "US", app = "app_1", sid = "ses_1", iat = now, exp = now + 600 })));
        var sig = SignatureAlgorithm.Ed25519.Sign(_key, Encoding.ASCII.GetBytes(header + "." + payload));
        return header + "." + payload + "." + B64(sig);
    }

    private object Jwks(string kid) => new
    {
        keys = new[] { new { kty = "OKP", crv = "Ed25519", kid, alg = "EdDSA", use = "sig", x = B64(_key.PublicKey.Export(KeyBlobFormat.RawPublicKey)) } },
    };

    private static JsonObject DocWithUs(string issuer)
    {
        var doc = DiscoveryNet.Fixture();
        doc["issuer"] = issuer;
        doc["regions"]!["US"] = new JsonObject { ["host"] = "https://us1.auth.foxlogin.app", ["jwks_uri"] = "https://us1.auth.foxlogin.app/.well-known/jwks.json", ["status"] = "active" };
        doc["jwks_uris"]!.AsArray().Add("https://us1.auth.foxlogin.app/.well-known/jwks.json");
        return doc;
    }

    [Fact]
    public async Task KeysComeFromTheJwksUrisAndTheIssuerFromTheDocument()
    {
        const string issuer = "https://id.staging.foxlogin.app";
        var net = new DiscoveryNet { DocJson = DocWithUs(issuer).ToJsonString() };
        net.Api = r => Url(r) switch
        {
            "https://eu.auth.foxlogin.app/.well-known/jwks.json" => (200, new { keys = Array.Empty<object>() }),
            "https://tr.auth.foxlogin.app/.well-known/jwks.json" => (503, null),
            "https://us1.auth.foxlogin.app/.well-known/jwks.json" => (200, Jwks("us-v1")),
            _ => (404, null),
        };
        var options = new VerifyOptions { MultiApp = true, HttpClient = new HttpClient(net) };

        var claims = await FoxLoginTokenVerifier.VerifyTokenAsync(Token("us-v1", issuer), options);
        Assert.Equal("US", claims.Rgn);
        Assert.Equal("https://api.foxlogin.app" + DiscoveryNet.DocPath, net.DocRequests.Single().Uri.ToString());

        // The default issuer is not this deployment's.
        var wrong = await Assert.ThrowsAsync<FoxLoginError>(() => FoxLoginTokenVerifier.VerifyTokenAsync(Token("us-v1", FoxLoginTokenVerifier.Issuer), options));
        Assert.Equal("invalid_token", wrong.Code);
        // The issuer option still overrides.
        await FoxLoginTokenVerifier.VerifyTokenAsync(Token("us-v1", FoxLoginTokenVerifier.Issuer), new VerifyOptions { MultiApp = true, HttpClient = new HttpClient(net), Issuer = FoxLoginTokenVerifier.Issuer });
    }

    [Fact]
    public async Task AnUnknownKidReadsTheDocumentAgainAndFindsARegionAddedSince()
    {
        var net = new DiscoveryNet { MaxAge = 3600, DocJson = DiscoveryNet.Fixture().ToJsonString() };
        net.Api = r => Url(r) switch
        {
            "https://us1.auth.foxlogin.app/.well-known/jwks.json" => (200, Jwks("us-v1")),
            _ => (200, new { keys = Array.Empty<object>() }),
        };
        var options = new VerifyOptions { MultiApp = true, HttpClient = new HttpClient(net) };

        await Assert.ThrowsAsync<FoxLoginError>(() => FoxLoginTokenVerifier.VerifyTokenAsync(Token("us-v1", FoxLoginTokenVerifier.Issuer), options));
        net.DocJson = DocWithUs(FoxLoginTokenVerifier.Issuer).ToJsonString();
        net.ETag = "\"v2\"";
        // 31 s later the unknown kid refetches: the document first, then the key sets it names.
        foreach (var url in new[] { "eu", "tr" }) FoxLoginTokenVerifier.AgeCache($"https://{url}.auth.foxlogin.app/.well-known/jwks.json", TimeSpan.FromSeconds(31));
        var claims = await FoxLoginTokenVerifier.VerifyTokenAsync(Token("us-v1", FoxLoginTokenVerifier.Issuer), options);
        Assert.Equal("usr_us_1", claims.Sub);
        Assert.Equal(2, net.DocRequests.Count);
    }

    [Fact]
    public async Task AnExplicitJwksUrlDoesNotReadTheDocument()
    {
        var net = new DiscoveryNet { Api = r => (200, Jwks("k1")) };
        await FoxLoginTokenVerifier.VerifyTokenAsync(Token("k1", FoxLoginTokenVerifier.Issuer),
            new VerifyOptions { MultiApp = true, JwksUrl = "https://keys.example.com/jwks.json", HttpClient = new HttpClient(net) });
        Assert.Empty(net.DocRequests);
    }

    [Fact]
    public async Task WithoutADocumentTheBuiltInKeySetIsUsed()
    {
        var net = new DiscoveryNet { DocStatus = 503 };
        net.Api = r => Url(r) == "https://api.foxlogin.app/.well-known/jwks.json" ? (200, Jwks("eu-v1")) : (404, null);
        await FoxLoginTokenVerifier.VerifyTokenAsync(Token("eu-v1", FoxLoginTokenVerifier.Issuer), new VerifyOptions { MultiApp = true, HttpClient = new HttpClient(net) });
    }

    private static string Url(CapturedRequest r) => r.Uri.GetLeftPart(UriPartial.Path);
}
