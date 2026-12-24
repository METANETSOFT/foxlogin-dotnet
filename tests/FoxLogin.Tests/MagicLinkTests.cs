using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using FoxLogin;
using FoxLogin.Frontend;
using FoxLogin.Frontend.Hosted;
using FoxLogin.Frontend.MagicLink;
using Xunit;

namespace FoxLogin.Tests;

/// <summary>Magic links with PKCE: the verifier, where it is kept, the sign-in calls and the six-digit code.</summary>
public class MagicLinkTests
{
    private const string Pk = "pk_live_eu_x";
    private const string Stored = "foxlogin:pk_live_eu_x:magic";
    private const string Email = "a@b.com";
    private const string Callback = "https://app.example/cb";
    private const string Return = Callback + "?fox_magic=fml_1&fox_region=eu";
    private const string Eu = "https://eu.auth.foxlogin.app";
    private const string Tr = "https://tr.auth.foxlogin.app";
    private const string Send = "/v1/client/sign_in/magic_link";
    private const string Verify = "/v1/client/sign_in/magic_link/verify";
    private const string Code = "/v1/client/sign_in/magic_link/code";

    /// <summary>RFC 7636, Appendix B.</summary>
    private const string RfcVerifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    private const string RfcChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    private readonly MemorySessionStore _store = new();
    private readonly FakeHttpMessageHandler _handler;

    public MagicLinkTests()
    {
        _handler = new FakeHttpMessageHandler()
            .On("/v1/client/locate", new FakeResponse(HttpStatusCode.OK, new { region = "EU", host = Eu }))
            .On(Send, new FakeResponse(HttpStatusCode.Accepted, new { status = "link_sent" }))
            .On(Verify, new FakeResponse(HttpStatusCode.OK, Session()))
            .On(Code, new FakeResponse(HttpStatusCode.OK, Session()));
    }

    private static object Session() => new
    {
        user = new { id = "usr_eu_1", region = "EU", email = Email, email_verified = true, country = "DE", status = "active", labels = new { }, created_at = "2026-12-10T00:00:00Z" },
        session_id = "ses_eu_1",
        access_token = "at1",
        refresh_token = "rt1",
        token_type = "Bearer",
        expires_in = 600,
    };

    private static FakeResponse Mfa() => new(HttpStatusCode.OK, new { status = "mfa_required", mfa_token = "mfa_1", factors = new[] { "totp" } });

    private static FakeResponse Error(string code) => new(HttpStatusCode.BadRequest, new { error = new { code, message = code } });

    private FoxLoginClientOptions Options(ISessionStore? store = null) => new()
    {
        PublishableKey = Pk,
        HttpClient = _handler.ToHttpClient(),
        SessionStore = store ?? _store,
        RegionHosts = new Dictionary<string, string> { ["EU"] = Eu, ["TR"] = Tr },
    };

    private FoxLoginFrontend Frontend(ISessionStore? store = null) => new(Options(store));

    /// <summary>The JSON bodies sent to a path, in order.</summary>
    private List<Dictionary<string, string>> Sent(string path) =>
        _handler.Requests.Where(r => r.Uri.AbsolutePath == path)
            .Select(r => JsonSerializer.Deserialize<Dictionary<string, string>>(r.Body)!).ToList();

    private static long Now => DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();

    private Task<string?> Raw() => _store.GetAsync(Stored);

    private async Task<string> StoredVerifier() => JsonDocument.Parse((await Raw())!).RootElement.GetProperty("v").GetString()!;

    private Task Keep(string verifier, TimeSpan age) =>
        _store.SetAsync(Stored, JsonSerializer.Serialize(new { v = verifier, at = Now - (long)age.TotalMilliseconds }));

    [Fact]
    public async Task TheChallengeIsTheS256OfTheVerifier()
    {
        Assert.Equal(RfcChallenge, FoxLoginHosted.S256(RfcVerifier));
        var pkce = FoxLoginHosted.CreatePkce();
        Assert.Matches("^[A-Za-z0-9_-]{43}$", pkce.CodeVerifier);
        Assert.Equal(FoxLoginHosted.S256(pkce.CodeVerifier), pkce.CodeChallenge);

        await Keep(RfcVerifier, TimeSpan.FromMinutes(1));
        await Frontend().SendMagicLinkAsync(Email, Callback);
        Assert.Equal(RfcChallenge, Sent(Send).Single()["code_challenge"]);
    }

    [Fact]
    public async Task SendStoresAVerifierBeforeTheRequestAndSendsItsChallenge()
    {
        string? atRequest = null;
        _handler.On(Send, _ =>
        {
            atRequest = Raw().GetAwaiter().GetResult();
            return new FakeResponse(HttpStatusCode.Accepted, new { status = "link_sent" });
        });
        var before = Now;
        Assert.Equal("link_sent", (await Frontend().SendMagicLinkAsync(Email, Callback)).Status);

        var raw = await Raw();
        var kept = JsonDocument.Parse(raw!).RootElement;
        Assert.Equal(new[] { "v", "at" }, kept.EnumerateObject().Select(p => p.Name));
        Assert.Matches("^[A-Za-z0-9_-]{43}$", kept.GetProperty("v").GetString());
        Assert.InRange(kept.GetProperty("at").GetInt64(), before, Now);
        Assert.Equal(raw, atRequest);
        Assert.Equal(new Dictionary<string, string>
        {
            ["email"] = Email,
            ["redirect_uri"] = Callback,
            ["code_challenge"] = FoxLoginHosted.S256(kept.GetProperty("v").GetString()!),
        }, Sent(Send).Single());
    }

    [Fact]
    public async Task AskingAgainKeepsTheVerifierAndItsTimeStartsAgain()
    {
        await Keep(RfcVerifier, TimeSpan.FromMinutes(14));
        var before = Now;
        var fox = Frontend();
        for (var i = 0; i < 2; i++)
        {
            await fox.SendMagicLinkAsync(Email, Callback);
            Assert.Equal(RfcVerifier, await StoredVerifier());
            Assert.True(JsonDocument.Parse((await Raw())!).RootElement.GetProperty("at").GetInt64() >= before);
        }
        Assert.Equal(new[] { RfcChallenge, RfcChallenge }, Sent(Send).Select(b => b["code_challenge"]));
    }

    [Fact]
    public async Task AnExpiredOrMalformedVerifierIsReplaced()
    {
        var fox = Frontend();
        var unusable = new[]
        {
            $$"""{"v":"{{RfcVerifier}}","at":{{Now - 15 * 60_000}}}""", "not json", "null", "[]", "", $$"""{"v":"{{RfcVerifier}}"}""",
            $$"""{"v":1,"at":{{Now}}}""", $$"""{"v":"","at":{{Now}}}""", $$"""{"v":"{{RfcVerifier}}","at":"soon"}""",
        };
        foreach (var bad in unusable)
        {
            await _store.SetAsync(Stored, bad);
            Assert.Equal("magic_link_not_started", (await Assert.ThrowsAsync<FoxLoginError>(() => fox.SignInWithMagicLinkCodeAsync(Email, "123456"))).Code);
            await fox.SendMagicLinkAsync(Email, Callback);
            Assert.NotEqual(RfcVerifier, await StoredVerifier());
            Assert.Equal(FoxLoginHosted.S256(await StoredVerifier()), Sent(Send).Last()["code_challenge"]);
        }
    }

    [Fact]
    public async Task TheLinkSendsTheVerifierAndRemovesItOnSuccess()
    {
        var fox = Frontend();
        await fox.SendMagicLinkAsync(Email, Callback);
        var verifier = await StoredVerifier();
        Assert.Equal("signed_in", (await fox.HandleMagicLinkRedirectAsync(Return))!.Status);
        Assert.Equal(new Dictionary<string, string> { ["token"] = "fml_1", ["code_verifier"] = verifier }, Sent(Verify).Single());
        Assert.Null(await Raw());
        Assert.Equal("at1", await fox.GetTokenAsync());
    }

    [Fact]
    public async Task ASecondFactorAnswerIsASuccessToo()
    {
        _handler.On(Verify, Mfa()).On(Code, Mfa());
        var fox = Frontend();
        await Keep(RfcVerifier, TimeSpan.Zero);
        Assert.Equal("mfa_required", (await fox.SignInWithMagicLinkAsync("fml_1", "eu")).Status);
        Assert.Null(await Raw());
        await Keep(RfcVerifier, TimeSpan.Zero);
        Assert.Equal("mfa_required", (await fox.SignInWithMagicLinkCodeAsync(Email, "123456")).Status);
        Assert.Null(await Raw());
    }

    [Fact]
    public async Task AnErrorKeepsTheVerifier()
    {
        _handler.On(Verify, Error("invalid_link")).On(Code, Error("invalid_code"));
        var fox = Frontend();
        await Keep(RfcVerifier, TimeSpan.FromMinutes(1));
        var kept = await Raw();
        Assert.Equal("invalid_link", (await Assert.ThrowsAsync<FoxLoginError>(() => fox.SignInWithMagicLinkAsync("fml_1", "eu"))).Code);
        Assert.Equal("invalid_code", (await Assert.ThrowsAsync<FoxLoginError>(() => fox.SignInWithMagicLinkCodeAsync(Email, "000000"))).Code);
        Assert.Equal(kept, await Raw());
    }

    [Fact]
    public async Task TheCodeGoesToTheRegionOfTheEmailWithTheVerifier()
    {
        _handler.On("/v1/client/locate", new FakeResponse(HttpStatusCode.OK, new { region = "TR", host = Tr }));
        var fox = Frontend();
        await fox.SendMagicLinkAsync(Email, Callback);
        var verifier = await StoredVerifier();
        Assert.Equal("signed_in", (await fox.SignInWithMagicLinkCodeAsync(Email, "123456")).Status);
        var call = _handler.Requests.Single(r => r.Uri.AbsolutePath == Code);
        Assert.Equal(("POST", Tr + Code), (call.Method, call.Uri.ToString()));
        Assert.Equal(new Dictionary<string, string> { ["email"] = Email, ["code"] = "123456", ["code_verifier"] = verifier }, Sent(Code).Single());
        Assert.Null(await Raw());
    }

    [Fact]
    public async Task ACodeWithoutAVerifierSendsNothing()
    {
        var e = await Assert.ThrowsAsync<FoxLoginError>(() => Frontend().SignInWithMagicLinkCodeAsync(Email, "123456"));
        Assert.Equal((0, FoxLoginErrorCodes.MagicLinkNotStarted, false), (e.Status, e.Code, e.Retryable));
        Assert.Equal("This browser did not ask for a sign-in link, or asked more than 15 minutes ago. Send a new link.", e.Message);
        Assert.Empty(_handler.Requests);
        Assert.Empty(_handler.DiscoveryRequests);
    }

    [Fact]
    public async Task ALinkWithoutAVerifierIsSentAsBeforeAndTheServerRefusesIt()
    {
        _handler.On(Verify, Error("link_other_browser"));
        var fox = Frontend();
        var e = await Assert.ThrowsAsync<FoxLoginError>(() => fox.HandleMagicLinkRedirectAsync(Return));
        Assert.Equal((400, FoxLoginErrorCodes.LinkOtherBrowser), (e.Status, e.Code));
        Assert.Equal(new Dictionary<string, string> { ["token"] = "fml_1" }, Sent(Verify).Single());
        Assert.Null(await fox.GetTokenAsync());
    }

    [Fact]
    public async Task ACallerThatKeepsTheVerifierStoresNothing()
    {
        var fox = Frontend();
        var mine = FoxLoginHosted.CreatePkce();
        await fox.SendMagicLinkAsync(Email, Callback, mine.CodeChallenge, CancellationToken.None);
        Assert.Equal(mine.CodeChallenge, Sent(Send).Single()["code_challenge"]);
        Assert.Null(await Raw());

        // A verifier the client keeps for its own links is neither used nor removed.
        await Keep(RfcVerifier, TimeSpan.Zero);
        var kept = await Raw();
        await fox.SendMagicLinkAsync(Email, Callback, mine.CodeChallenge);
        await fox.SignInWithMagicLinkAsync("fml_1", "eu", mine.CodeVerifier);
        await fox.HandleMagicLinkRedirectAsync(Return, codeVerifier: mine.CodeVerifier);
        await fox.SignInWithMagicLinkCodeAsync(Email, "123456", mine.CodeVerifier);
        Assert.Equal(kept, await Raw());
        Assert.Equal(new[] { mine.CodeVerifier, mine.CodeVerifier }, Sent(Verify).Select(b => b["code_verifier"]));
        Assert.Equal(mine.CodeVerifier, Sent(Code).Single()["code_verifier"]);
    }

    [Fact]
    public async Task ASecondClientOnTheSameStoreFindsTheVerifier()
    {
        var opened = Frontend();
        await Frontend().SendMagicLinkAsync(Email, Callback);
        var verifier = await StoredVerifier();
        Assert.Equal("signed_in", (await opened.HandleMagicLinkRedirectAsync(Return))!.Status);
        Assert.Equal(verifier, Sent(Verify).Single()["code_verifier"]);
        Assert.Null(await Raw());
    }

    [Fact]
    public async Task TheAllInOneClientDoesTheSame()
    {
        var fox = new FoxLoginClient(Options());
        await fox.SendMagicLinkAsync(Email, Callback);
        var first = await StoredVerifier();
        Assert.Equal("signed_in", (await fox.HandleRedirectAsync(Return, "state-of-a-social-sign-in"))!.Status);
        Assert.Equal(first, Sent(Verify).Single()["code_verifier"]);
        Assert.Null(await Raw());

        await fox.SendMagicLinkAsync(Email, Callback);
        var second = await StoredVerifier();
        Assert.NotEqual(first, second);
        Assert.Equal("signed_in", (await fox.SignInWithMagicLinkCodeAsync(Email, "123456")).Status);
        Assert.Equal(second, Sent(Code).Single()["code_verifier"]);
        Assert.Null(await Raw());

        var mine = FoxLoginClient.CreatePkce();
        await fox.SendMagicLinkAsync(Email, Callback, mine.CodeChallenge, default);
        await fox.SignInWithMagicLinkAsync("fml_1", null, mine.CodeVerifier);
        await fox.HandleMagicLinkRedirectAsync(Return, mine.CodeVerifier, default);
        await fox.SignInWithMagicLinkCodeAsync(Email, "123456", mine.CodeVerifier, default);
        Assert.Equal(mine.CodeChallenge, Sent(Send).Last()["code_challenge"]);
        Assert.Equal(new[] { first, mine.CodeVerifier, mine.CodeVerifier }, Sent(Verify).Select(b => b["code_verifier"]));
        Assert.Equal(mine.CodeVerifier, Sent(Code).Last()["code_verifier"]);
        Assert.Null(await Raw());

        _handler.On(Verify, Error("link_other_browser"));
        await fox.SendMagicLinkAsync(Email, Callback);
        Assert.Equal("link_other_browser", (await Assert.ThrowsAsync<FoxLoginError>(() => fox.HandleRedirectAsync(Return))).Code);
        Assert.Equal("signed_in", (await fox.SignInWithMagicLinkCodeAsync(Email, "123456")).Status); // the verifier was kept
    }

    /// <summary>
    /// The calls as 1.12.0 callers write them. A <c>default</c> token must not become ambiguous
    /// with the overloads that take a challenge or verifier (this test has to compile).
    /// </summary>
    [Fact]
    public async Task CallsWrittenFor1120StillCompileAndUseTheStoredVerifier()
    {
        var core = Frontend();
        var full = new FoxLoginClient(Options());
        var ct = CancellationToken.None;

        await core.SendMagicLinkAsync(Email, Callback, default);
        await core.SendMagicLinkAsync(Email, Callback, ct);
        await core.SendMagicLinkAsync(Email, Callback, cancellationToken: ct);
        await full.SendMagicLinkAsync(Email, Callback, default);
        await full.SendMagicLinkAsync(Email, Callback, ct);
        Assert.Single(Sent(Send).Select(b => b["code_challenge"]).Distinct());

        await core.SignInWithMagicLinkAsync("fml_1");
        await core.SignInWithMagicLinkAsync("fml_1", null);
        await core.SignInWithMagicLinkAsync("fml_1", null, default);
        await core.SignInWithMagicLinkAsync("fml_1", "eu", ct);
        await core.SignInWithMagicLinkAsync("fml_1", cancellationToken: ct);
        await core.HandleMagicLinkRedirectAsync(Return, default);
        await full.SignInWithMagicLinkAsync("fml_1");
        await full.SignInWithMagicLinkAsync("fml_1", null, default);
        await full.SignInWithMagicLinkAsync("fml_1", "eu", ct);
        await full.HandleMagicLinkRedirectAsync(Return, default);
        await full.HandleMagicLinkRedirectAsync(Return, ct);
        Assert.Single(Sent(Verify), b => b.ContainsKey("code_verifier")); // the first one used and removed it
    }

    private sealed class ReadOnlyStore(ISessionStore inner) : ISessionStore
    {
        public Task<string?> GetAsync(string key, CancellationToken cancellationToken = default) => inner.GetAsync(key, cancellationToken);
        public Task SetAsync(string key, string value, CancellationToken cancellationToken = default) => inner.SetAsync(key, value, cancellationToken);
        public Task RemoveAsync(string key, CancellationToken cancellationToken = default) => throw new InvalidOperationException("read-only");
    }

    [Fact]
    public async Task AStoreThatCannotRemoveDoesNotHideTheSignIn()
    {
        await Keep(RfcVerifier, TimeSpan.Zero);
        Assert.Equal("signed_in", (await Frontend(new ReadOnlyStore(_store)).HandleMagicLinkRedirectAsync(Return))!.Status);
        Assert.Equal(RfcVerifier, Sent(Verify).Single()["code_verifier"]);
    }
}
