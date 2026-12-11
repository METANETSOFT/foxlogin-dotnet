using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using FoxLogin.Models;

namespace FoxLogin.Tests;

/// <summary>
/// Calls after sign-in go to the region the account lives in. Two regions answer; the
/// publishable key is an EU key (the entry host is EU) and the account lives in TR. A TR access
/// token is not valid at the EU host (each region signs with its own key), so EU answers every
/// call made with it <c>401 invalid_token</c>, as the server does.
/// </summary>
public class FoxLoginRegionsTests
{
    private const string Key = "pk_live_eu_x";
    private const string Eu = "eu.auth.foxlogin.app";
    private const string Tr = "tr.auth.foxlogin.app";

    private static string B64(string s) => Convert.ToBase64String(Encoding.UTF8.GetBytes(s)).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static string Token(int n) => B64("""{"alg":"EdDSA","kid":"tr-v1"}""") + "." + B64("{\"sub\":\"usr_tr_1\",\"rgn\":\"TR\",\"n\":" + n + "}") + ".sig";

    private static Dictionary<string, object?> UserJson(string region = "TR", string id = "usr_tr_1") => new()
    {
        ["id"] = id, ["region"] = region, ["email"] = "elif@example.com", ["email_verified"] = true, ["country"] = "TR",
        ["status"] = "active", ["labels"] = new Dictionary<string, object?>(), ["created_at"] = "2026-12-02T00:00:00Z",
    };

    private static Dictionary<string, object?> Pair(int n) => new()
    {
        ["session_id"] = "ses_tr_1", ["access_token"] = Token(n), ["refresh_token"] = "rt" + n, ["token_type"] = "Bearer", ["expires_in"] = 600,
    };

    /// <summary>A fake EU + TR network. With <c>wrongRegion</c> EU answers <c>409 wrong_region</c> instead of 401.</summary>
    private sealed class TwoRegions : HttpMessageHandler
    {
        private readonly bool _wrongRegion;
        public List<string> SignedInHosts { get; } = new();

        public TwoRegions(bool wrongRegion = false) => _wrongRegion = wrongRegion;

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var host = request.RequestUri!.Host;
            var path = request.RequestUri.AbsolutePath;
            var signedIn = request.Headers.Contains("Authorization") || path is "/v1/client/token" or "/v1/client/sign_out";
            if (signedIn) SignedInHosts.Add(host);
            var (status, body) = Answer(request.Method.Method, host, path, signedIn);
            var response = new HttpResponseMessage((HttpStatusCode)status);
            if (body is not null) response.Content = new StringContent(JsonSerializer.Serialize(body), Encoding.UTF8, "application/json");
            return Task.FromResult(response);
        }

        private (int, object?) Answer(string method, string host, string path, bool signedIn)
        {
            if (path == "/v1/client/app")
            {
                return (200, new { id = "app_1", regions = new { hosts = new Dictionary<string, string> { ["EU"] = "https://" + Eu, ["TR"] = "https://" + Tr }, countries = new Dictionary<string, string> { ["TR"] = "TR" }, @default = "EU" } });
            }
            if (path == "/v1/client/locate") return (200, new { region = "TR", host = "https://" + Tr });
            if (host == Eu && signedIn)
            {
                return _wrongRegion
                    ? (409, new { error = new { code = "wrong_region", message = "other region", details = new { region = "TR", host = "https://" + Tr } } })
                    : (401, new { error = new { code = "invalid_token", message = "invalid" } });
            }
            if (host != Tr) return (500, new { error = new { code = "unexpected_host", message = $"{path} reached {host}" } });
            return (method + " " + path) switch
            {
                "POST /v1/client/sign_in" => (200, new { status = "mfa_required", mfa_token = "mfa_1", factors = new[] { "totp" } }),
                "POST /v1/client/sign_in/mfa" => (200, new Dictionary<string, object?>(Pair(1)) { ["user"] = UserJson() }),
                "GET /v1/client/profile" or "PATCH /v1/client/profile" => (200, UserJson()),
                "POST /v1/client/step_up" => (200, new { session_id = "ses_tr_1", access_token = Token(2), expires_in = 600, auth_time = 1, amr = new[] { "pwd" }, mfa = false }),
                "POST /v1/client/mfa/totp/setup" => (200, new { secret = "S", otpauth_url = "otpauth://x" }),
                "POST /v1/client/mfa/totp/enable" => (200, new { recovery_codes = new[] { "r1" } }),
                "POST /v1/client/mfa/sms/setup" or "POST /v1/client/mfa/sms/send" => (202, new { status = "code_sent" }),
                "POST /v1/client/passkeys/register/start" => (200, new { passkey_token = "pkt_1", options = new { publicKey = new { } }, expires_in = 300 }),
                "GET /v1/client/passkeys" => (200, new { data = Array.Empty<object>() }),
                "POST /v1/client/token" => (200, Pair(3)),
                "POST /v1/client/sign_out" => (204, null),
                _ => (404, new { error = new { code = "not_found", message = method + " " + path } }),
            };
        }
    }

    /// <summary>A store holding a session as an earlier version stored it.</summary>
    private static async Task<MemorySessionStore> Stored(string? host = null, Dictionary<string, object?>? user = null, string? accessToken = null)
    {
        var data = new Dictionary<string, object?>
        {
            ["User"] = user ?? UserJson(), ["RefreshToken"] = "rt0", ["AccessToken"] = accessToken ?? Token(0),
            ["ExpiresAtUnixMs"] = DateTimeOffset.UtcNow.AddMinutes(10).ToUnixTimeMilliseconds(), ["Host"] = host, ["SessionId"] = "ses_tr_1",
        };
        var store = new MemorySessionStore();
        await store.SetAsync("foxlogin:" + Key, JsonSerializer.Serialize(data));
        return store;
    }

    private static FoxLoginClient Fox(TwoRegions net, ISessionStore? store = null) =>
        new(new FoxLoginClientOptions { PublishableKey = Key, HttpClient = new HttpClient(net), SessionStore = store ?? new MemorySessionStore() });

    private static async Task UseAccount(FoxLoginClient fox)
    {
        await fox.GetProfileAsync();
        await fox.UpdateProfileAsync(name: "Elif K.");
        await fox.StepUpAsync(password: "pw");
        await fox.SetupTotpAsync();
        await fox.EnableTotpAsync("123456");
        await fox.SetupSmsMfaAsync("+905321234567");
        await fox.SendSmsMfaCodeAsync();
        await fox.StartPasskeyRegistrationAsync();
        await fox.ListPasskeysAsync();
        Assert.NotNull(await fox.RefreshAsync());
        Assert.Equal(AuthStatus.SignedIn, fox.State.Status);
        await fox.SignOutAsync();
    }

    [Fact]
    public async Task ATrAccountSignedInThroughTheEuKeyUsesTrForEveryCallAfterSignIn()
    {
        var net = new TwoRegions();
        var fox = Fox(net);
        Assert.True((await fox.SignInAsync("elif@example.com", "pw")).IsMfaRequired);
        await fox.VerifyMfaAsync("mfa_1", "123456");
        Assert.Equal("https://" + Tr, await fox.AccountHostAsync());
        await UseAccount(fox);
        Assert.True(net.SignedInHosts.Count >= 11, string.Join(",", net.SignedInHosts));
        Assert.Equal(new[] { Tr }, net.SignedInHosts.Distinct());
    }

    [Fact]
    public async Task AStoredTrSessionWhoseHostIsTheEuEntryHostIsUsedAtTr()
    {
        var net = new TwoRegions();
        await UseAccount(Fox(net, await Stored("https://" + Eu)));
        Assert.Equal(new[] { Tr }, net.SignedInHosts.Distinct());
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task WithoutARegionOnTheUserTheTokenRgnThenTheUsrIdNamesTheRegion(bool jwt)
    {
        var net = new TwoRegions();
        var fox = Fox(net, await Stored(user: UserJson(region: ""), accessToken: jwt ? Token(0) : "opaque"));
        await fox.StepUpAsync(password: "pw");
        await fox.SetupTotpAsync();
        Assert.Equal(new[] { Tr, Tr }, net.SignedInHosts);
    }

    [Fact]
    public async Task ACallAfterSignInFollows409WrongRegionOnceAndRemembersTheHost()
    {
        var net = new TwoRegions(wrongRegion: true);
        var store = await Stored("https://" + Eu, UserJson(region: "", id: "usr_1"), "opaque");
        var fox = Fox(net, store);
        await fox.StepUpAsync(password: "pw");
        Assert.Equal(new[] { Eu, Tr }, net.SignedInHosts);
        await fox.SetupTotpAsync();
        Assert.Equal(new[] { Eu, Tr, Tr }, net.SignedInHosts);
        Assert.Equal("https://" + Tr, await fox.AccountHostAsync());
        // Remembered across restarts.
        Assert.Equal("https://" + Tr, await Fox(net, store).AccountHostAsync());

        // Another error is not retried.
        var plain = new TwoRegions();
        var other = Fox(plain, await Stored("https://" + Eu, UserJson(region: "", id: "usr_1"), "opaque"));
        var err = await Assert.ThrowsAsync<FoxLoginError>(() => other.StepUpAsync(password: "pw"));
        Assert.Equal("invalid_token", err.Code);
        Assert.Equal(new[] { Eu }, plain.SignedInHosts);
    }

    [Fact]
    public async Task AnEuAccountWithABaseUrlOverrideStaysOnThatHost()
    {
        var handler = new FakeHttpMessageHandler().On("/v1/client/mfa/totp/setup", new FakeResponse(HttpStatusCode.OK, new { secret = "S", otpauth_url = "otpauth://x" }));
        var fox = new FoxLoginClient(new FoxLoginClientOptions
        {
            PublishableKey = Key, BaseUrl = "http://localhost:8081/", HttpClient = new HttpClient(handler),
            SessionStore = await Stored(user: UserJson(region: "EU", id: "usr_eu_1")),
        });
        await fox.SetupTotpAsync();
        Assert.Equal(new[] { "http://localhost:8081/v1/client/mfa/totp/setup" }, handler.Requests.Select(r => r.Uri.GetLeftPart(UriPartial.Path)));
    }
}
