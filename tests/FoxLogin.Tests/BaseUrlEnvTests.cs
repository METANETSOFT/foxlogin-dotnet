using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using NSec.Cryptography;
using Xunit;

namespace FoxLogin.Tests;

/// <summary>
/// <c>FOXLOGIN_BASE_URL</c>: the deployment root the discovery document is read from when no
/// explicit option is given. The variable is injected (not set on the process) so tests running
/// in parallel do not see it.
/// </summary>
[Collection("JWKS cache")]
public class BaseUrlEnvTests
{
    private const string Root = "http://localhost:9000";

    public BaseUrlEnvTests() => FoxLoginTokenVerifier.ClearCache();

    private static Func<string, string?> Env(string? value) =>
        name => name == FoxLoginEnvironment.BaseUrlVariable ? value : null;

    /// <summary>A deployment whose hosts are all the root: only trusted because the variable names it.</summary>
    private static string LocalDoc()
    {
        var doc = DiscoveryNet.Fixture();
        doc["issuer"] = Root;
        doc["management_api"] = Root;
        doc["callback"] = Root;
        doc["regions"] = new JsonObject
        {
            ["EU"] = new JsonObject { ["host"] = Root, ["jwks_uri"] = Root + "/.well-known/jwks.json", ["status"] = "active" },
        };
        doc["jwks_uris"] = new JsonArray(Root + "/.well-known/jwks.json");
        return doc.ToJsonString();
    }

    private static string Url(CapturedRequest r) => r.Uri.GetLeftPart(UriPartial.Path);

    [Theory]
    [InlineData("  https://api-staging.foxlogin.app//  ", "https://api-staging.foxlogin.app")]
    [InlineData("https://api-staging.foxlogin.app", "https://api-staging.foxlogin.app")]
    [InlineData("", null)]
    [InlineData("   ", null)]
    [InlineData(null, null)]
    public void TheValueIsTrimmedAndEmptyMeansUnset(string? raw, string? expected) =>
        Assert.Equal(expected, FoxLoginEnvironment.BaseUrl(Env(raw)));

    [Fact]
    public async Task TheClientReadsTheDocumentFromTheVariableAndTakesRegionHostsFromIt()
    {
        var net = new DiscoveryNet { DocJson = LocalDoc() };
        var fox = new FoxLoginClient(new FoxLoginClientOptions
        {
            PublishableKey = "pk_live_eu_x", HttpClient = new HttpClient(net), GetEnvironmentVariable = Env(Root + "/"),
        });

        // The document is read from the root, accepted (its host is trusted), and the entry
        // region host comes from it — the variable is not used as the entry host itself.
        Assert.NotNull(await fox.RefreshDiscoveryAsync());
        var host = await fox.AccountHostAsync();
        Assert.Equal(Root + DiscoveryNet.DocPath, net.DocRequests.First().Uri.ToString());
        Assert.Equal(Root, host);
        Assert.Equal("https://eu.auth.foxlogin.app", fox.BaseUrl);
    }

    [Fact]
    public async Task AnExplicitOptionWinsOverTheVariable()
    {
        var net = new DiscoveryNet();
        var fox = new FoxLoginClient(new FoxLoginClientOptions
        {
            PublishableKey = "pk_live_eu_x", HttpClient = new HttpClient(net),
            DiscoveryUrl = "https://api.foxlogin.app", GetEnvironmentVariable = Env(Root),
        });
        await fox.RefreshDiscoveryAsync();
        Assert.All(net.DocRequests, r => Assert.Equal("https://api.foxlogin.app" + DiscoveryNet.DocPath, r.Uri.ToString()));

        var net2 = new DiscoveryNet { DocStatus = 404, Api = r => (200, new { id = "usr_1", email = "ada@example.com" }) };
        var admin = new FoxLoginAdminClient(new FoxLoginAdminClientOptions
        {
            SecretKey = "sk_live_eu_x", BaseUrl = "http://localhost:8080", HttpClient = new HttpClient(net2), GetEnvironmentVariable = Env(Root),
        });
        Assert.Equal("http://localhost:8080", await admin.ManagementHostAsync());
        Assert.Equal("http://localhost:8080" + DiscoveryNet.DocPath, net2.DocRequests.Single().Uri.ToString());
    }

    [Fact]
    public async Task AnEmptyVariableIsIgnored()
    {
        var net = new DiscoveryNet();
        var fox = new FoxLoginClient(new FoxLoginClientOptions
        {
            PublishableKey = "pk_live_eu_x", HttpClient = new HttpClient(net), GetEnvironmentVariable = Env("   "),
        });
        await fox.RefreshDiscoveryAsync();
        Assert.Equal("https://eu.auth.foxlogin.app" + DiscoveryNet.DocPath, net.DocRequests.First().Uri.ToString());

        var net2 = new DiscoveryNet();
        var admin = new FoxLoginAdminClient(new FoxLoginAdminClientOptions
        {
            SecretKey = "sk_live_eu_x", HttpClient = new HttpClient(net2), GetEnvironmentVariable = Env(""),
        });
        Assert.Equal("https://api.foxlogin.app", await admin.ManagementHostAsync());
        Assert.Equal("https://api.foxlogin.app" + DiscoveryNet.DocPath, net2.DocRequests.Single().Uri.ToString());
    }

    [Fact]
    public async Task TheAdminClientUsesTheVariableAsItsBase()
    {
        var net = new DiscoveryNet { DocJson = LocalDoc() };
        net.Api = r => (r.Method + " " + Url(r)) switch
        {
            "GET http://localhost:9000/v1/applications/app_1/users/usr_1" => (200, new { id = "usr_1", email = "ada@example.com" }),
            _ => (500, new { error = new { code = "unexpected", message = r.Method + " " + r.Uri } }),
        };
        var admin = new FoxLoginAdminClient(new FoxLoginAdminClientOptions
        {
            SecretKey = "sk_live_eu_x", HttpClient = new HttpClient(net), GetEnvironmentVariable = Env(Root + "//"),
        });

        Assert.Equal("ada@example.com", (await admin.GetUserAsync("app_1", "usr_1")).Email);
        Assert.Equal(Root + DiscoveryNet.DocPath, net.DocRequests.Single().Uri.ToString());
        Assert.Equal(Root, await admin.ManagementHostAsync());
    }

    [Fact]
    public async Task TokenVerificationReadsTheDocumentFromTheVariable()
    {
        var key = Key.Create(SignatureAlgorithm.Ed25519, new KeyCreationParameters { ExportPolicy = KeyExportPolicies.AllowPlaintextExport });
        static string B64(byte[] b) => Convert.ToBase64String(b).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var header = B64(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new { alg = "EdDSA", typ = "JWT", kid = "local-v1" })));
        var payload = B64(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new { iss = Root, sub = "usr_1", rgn = "EU", app = "app_1", sid = "ses_1", iat = now, exp = now + 600 })));
        var token = header + "." + payload + "." + B64(SignatureAlgorithm.Ed25519.Sign(key, Encoding.ASCII.GetBytes(header + "." + payload)));
        var jwks = new { keys = new[] { new { kty = "OKP", crv = "Ed25519", kid = "local-v1", alg = "EdDSA", use = "sig", x = B64(key.PublicKey.Export(KeyBlobFormat.RawPublicKey)) } } };

        var net = new DiscoveryNet { DocJson = LocalDoc() };
        net.Api = r => Url(r) == Root + "/.well-known/jwks.json" ? (200, jwks) : (404, null);

        var claims = await FoxLoginTokenVerifier.VerifyTokenAsync(token, new VerifyOptions { MultiApp = true, HttpClient = new HttpClient(net), GetEnvironmentVariable = Env(Root) });
        Assert.Equal("usr_1", claims.Sub);
        Assert.Equal(Root + DiscoveryNet.DocPath, net.DocRequests.Single().Uri.ToString());
    }
}
