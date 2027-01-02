using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Text.Json;
using System.Threading.Tasks;
using FoxLogin;
using FoxLogin.Models;
using Xunit;

namespace FoxLogin.Tests;

/// <summary>Two-factor setup, Google profile_required, IP check and SMS sign-in (JS SDK 0.7–0.9).</summary>
public class FoxLoginClientV09Tests
{
    private static JsonElement Body(CapturedRequest r) => JsonDocument.Parse(r.Body).RootElement;

    private static string? Str(CapturedRequest r, string name) =>
        Body(r).TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

    private static Dictionary<string, object?> SessionWith(int n, Dictionary<string, object?> extra)
    {
        var json = JsonSerializer.Serialize(Fixtures.Session(n));
        var d = JsonSerializer.Deserialize<Dictionary<string, object?>>(json)!;
        foreach (var (k, v) in extra) d[k] = v;
        return d;
    }

    [Fact]
    public async Task TwoFactorRequiredByTheApplicationSetupAndEnableWithTheMfaTokenFinishTheSignIn()
    {
        var handler = new FakeHttpMessageHandler()
            .On("/v1/client/sign_in", new FakeResponse(HttpStatusCode.OK, new { status = "mfa_setup_required", mfa_token = "mfa_s1" }))
            .On("/v1/client/mfa/totp/setup", r => new FakeResponse(
                Str(r, "mfa_token") == "mfa_s1" ? HttpStatusCode.OK : HttpStatusCode.Unauthorized,
                new { secret = "ABC", otpauth_url = "otpauth://totp/x" }))
            .On("/v1/client/mfa/totp/enable", r => new FakeResponse(HttpStatusCode.OK,
                Str(r, "mfa_token") == "mfa_s1" && Str(r, "code") == "123456"
                    ? SessionWith(9, new() { ["recovery_codes"] = new string[0] })
                    : new Dictionary<string, object?>()))
            .On("/v1/client/mfa/totp/disable", new FakeResponse(HttpStatusCode.NoContent));

        var fox = new FoxLoginClient(new FoxLoginClientOptions
        {
            PublishableKey = "pk_live_eu_x",
            HttpClient = handler.ToHttpClient(),
            RegionHosts = new Dictionary<string, string> { ["EU"] = "https://eu.auth.foxlogin.app" },
        });

        var r = await fox.SignInAsync("a@b.com", "pw");
        Assert.Equal("mfa_setup_required", r.Status);
        Assert.True(r.IsMfaSetupRequired);
        Assert.False(r.IsMfaRequired);
        Assert.Equal("mfa_s1", r.MfaToken);
        Assert.Equal(AuthStatus.SignedOut, fox.State.Status);

        var setup = await fox.SetupTotpAsync("mfa_s1");
        Assert.Equal("ABC", setup.Secret);
        Assert.Equal("otpauth://totp/x", setup.OtpauthUrl);

        var done = await fox.EnableTotpAsync("123456", "mfa_s1");
        Assert.Empty(done.RecoveryCodes);
        Assert.Equal("usr_eu_1", done.User!.Id);
        Assert.Equal("at9", await fox.GetTokenAsync());
        Assert.Equal(AuthStatus.SignedIn, fox.State.Status);

        // Signed in: the same calls use the access token.
        await fox.DisableTotpAsync("654321");
        var disable = handler.Requests.Last();
        Assert.Equal("/v1/client/mfa/totp/disable", disable.Uri.AbsolutePath);
        Assert.Equal("Bearer at9", disable.Headers["Authorization"]);
        Assert.Equal("654321", Str(disable, "code"));
        Assert.Null(Str(disable, "mfa_token"));
    }

    [Fact]
    public async Task SignedInUserSetsUpTwoFactorWithTheAccessToken()
    {
        var handler = new FakeHttpMessageHandler()
            .On("/v1/client/sign_in", new FakeResponse(HttpStatusCode.OK, Fixtures.Session(4)))
            .On("/v1/client/mfa/totp/setup", new FakeResponse(HttpStatusCode.OK, new { secret = "S", otpauth_url = "otpauth://totp/y" }))
            .On("/v1/client/mfa/totp/enable", new FakeResponse(HttpStatusCode.OK, new { recovery_codes = new[] { "r1", "r2" } }));
        var fox = new FoxLoginClient(new FoxLoginClientOptions { PublishableKey = "pk_live_eu_x", HttpClient = handler.ToHttpClient() });

        await Assert.ThrowsAsync<FoxLoginError>(() => fox.SetupTotpAsync());
        await fox.SignInAsync("a@b.com", "pw");
        Assert.Equal("otpauth://totp/y", (await fox.SetupTotpAsync()).OtpauthUrl);
        var enabled = await fox.EnableTotpAsync("123456");
        Assert.Equal(new[] { "r1", "r2" }, enabled.RecoveryCodes);
        Assert.Null(enabled.User);
        Assert.All(handler.Requests.Where(q => q.Uri.AbsolutePath.StartsWith("/v1/client/mfa/")), q => Assert.Equal("Bearer at4", q.Headers["Authorization"]));
    }

    [Fact]
    public async Task GoogleProfileRequiredCarriesTheFieldsAndCompleteGoogleSignUpSendsThem()
    {
        var handler = new FakeHttpMessageHandler()
            .On("/v1/client/oauth/complete", r =>
            {
                var body = Body(r);
                var ok = body.TryGetProperty("profile", out var p) && p.GetProperty("username").GetString() == "ada" && !body.TryGetProperty("country", out _);
                return new FakeResponse(HttpStatusCode.OK, ok
                    ? SessionWith(5, new() { ["user"] = new { id = "usr_eu_1", region = "EU", email = "a@b.com", profile = new { username = "ada" } } })
                    : new Dictionary<string, object?>());
            });
        var fox = new FoxLoginClient(new FoxLoginClientOptions
        {
            PublishableKey = "pk_live_eu_x",
            HttpClient = handler.ToHttpClient(),
            RegionHosts = new Dictionary<string, string> { ["EU"] = "https://eu.auth.foxlogin.app" },
        });

        Assert.Null(await fox.HandleRedirectAsync("https://a.example/cb?x=1"));

        var r = await fox.HandleRedirectAsync("https://a.example/cb?fox_status=profile_required&fox_ticket=fxc_2&fox_fields=username,phone&fox_country=DE&state=s1", "s1");
        Assert.Equal("profile_required", r!.Status);
        Assert.Equal("fxc_2", r.Ticket);
        Assert.Equal(new[] { "username", "phone" }, r.Fields);
        Assert.Equal("DE", r.Country);

        var noCountry = await fox.HandleRedirectAsync("https://a.example/cb?fox_status=profile_required&fox_ticket=fxc_3&fox_fields=username&state=s1", "s1");
        Assert.Null(noCountry!.Country);

        var country = await fox.HandleRedirectAsync("https://a.example/cb?fox_status=country_required&fox_ticket=fxc_4&state=s1", "s1");
        Assert.Equal("country_required", country!.Status);
        Assert.Equal("fxc_4", country.Ticket);

        var bad = await Assert.ThrowsAsync<FoxLoginError>(() =>
            fox.CompleteGoogleSignUpAsync("fxc_2", null, new Dictionary<string, object?> { ["username"] = "ada", ["phone"] = "0532" }));
        Assert.Equal("invalid_field", bad.Code);
        Assert.Empty(handler.Requests);

        var s = await fox.CompleteGoogleSignUpAsync("fxc_2", null, new Dictionary<string, object?> { ["username"] = "ada", ["phone"] = "+905321112233" });
        Assert.Equal("signed_in", s.Status);
        Assert.Equal("ada", s.User!.Profile!["username"].GetString());
    }

    [Fact]
    public async Task HandleRedirectChecksTheStateReportsFoxErrorAndExchangesTheCode()
    {
        var handler = new FakeHttpMessageHandler()
            .On("/v1/client/oauth/token", r => new FakeResponse(HttpStatusCode.OK, Str(r, "code") == "fx1" ? Fixtures.Session(6) : new { }));
        var fox = new FoxLoginClient(new FoxLoginClientOptions
        {
            PublishableKey = "pk_live_eu_x",
            HttpClient = handler.ToHttpClient(),
            RegionHosts = new Dictionary<string, string> { ["EU"] = "https://eu.auth.foxlogin.app" },
        });

        var state = await Assert.ThrowsAsync<FoxLoginError>(() => fox.HandleRedirectAsync("https://a.example/cb?fox_code=fx1&state=bad", "s1"));
        Assert.Equal("invalid_state", state.Code);
        var denied = await Assert.ThrowsAsync<FoxLoginError>(() => fox.HandleRedirectAsync("https://a.example/cb?fox_error=access_denied"));
        Assert.Equal("access_denied", denied.Code);
        Assert.False(denied.Retryable);

        var r = await fox.HandleRedirectAsync("https://a.example/cb?fox_code=fx1&fox_region=eu&state=s1", "s1");
        Assert.Equal("signed_in", r!.Status);
        Assert.Equal("usr_eu_1", r.SignIn!.User!.Id);
        Assert.Equal("at6", await fox.GetTokenAsync());
    }

    [Fact]
    public async Task CheckIpReadsTheIpCountryDecision()
    {
        var handler = new FakeHttpMessageHandler()
            .On("/v1/client/ip", new FakeResponse(HttpStatusCode.OK, new { country = "US", sign_up_allowed = false, sign_in_allowed = true, ip_check = true }));
        var fox = new FoxLoginClient(new FoxLoginClientOptions { PublishableKey = "pk_live_eu_x", HttpClient = handler.ToHttpClient() });

        var ip = await fox.CheckIpAsync();
        Assert.Equal(new IpCheckResult { Country = "US", SignUpAllowed = false, SignInAllowed = true, IpCheck = true }, ip);
        Assert.Equal("GET", handler.Requests[0].Method);
        Assert.Equal("pk_live_eu_x", handler.Requests[0].Headers["X-Fox-Publishable-Key"]);
    }

    [Fact]
    public async Task SmsSignInLocatesByPhoneSendsAndVerifies()
    {
        var handler = new FakeHttpMessageHandler()
            .On("/v1/client/locate", r => new FakeResponse(HttpStatusCode.OK,
                Str(r, "phone") == "+905321234567" ? new { region = "TR", host = "https://tr.auth.foxlogin.app" } : new { region = "", host = "" }))
            .On("/v1/client/sign_in/sms", new FakeResponse(HttpStatusCode.Accepted, new { status = "code_sent" }))
            .On("/v1/client/sign_in/sms/verify", r => new FakeResponse(HttpStatusCode.OK,
                Str(r, "code") == "123456"
                    ? SessionWith(3, new() { ["user"] = new { id = "usr_tr_1", region = "TR", email = "a@b.com" } })
                    : new Dictionary<string, object?>()));
        var fox = new FoxLoginClient(new FoxLoginClientOptions
        {
            PublishableKey = "pk_live_eu_x",
            HttpClient = handler.ToHttpClient(),
            RegionHosts = new Dictionary<string, string> { ["TR"] = "https://tr.auth.foxlogin.app" },
        });

        var bad = await Assert.ThrowsAsync<FoxLoginError>(() => fox.SendSmsCodeAsync("0532"));
        Assert.Equal("invalid_field", bad.Code);
        Assert.Empty(handler.Requests);

        Assert.Equal("code_sent", (await fox.SendSmsCodeAsync("+90 532 123 45 67")).Status);
        var send = handler.Requests.Single(q => q.Uri.AbsolutePath == "/v1/client/sign_in/sms");
        Assert.StartsWith("https://tr.auth.foxlogin.app", send.Uri.ToString());
        Assert.Equal("+905321234567", Str(send, "phone"));

        var r = await fox.SignInWithSmsAsync("+905321234567", "123456");
        Assert.Equal("signed_in", r.Status);
        Assert.Equal("at3", await fox.GetTokenAsync());
        var verify = handler.Requests.Single(q => q.Uri.AbsolutePath == "/v1/client/sign_in/sms/verify");
        Assert.StartsWith("https://tr.auth.foxlogin.app", verify.Uri.ToString());
        // The located host is cached per number.
        Assert.Equal(1, handler.Requests.Count(q => q.Uri.AbsolutePath == "/v1/client/locate"));
    }
}
