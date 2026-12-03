using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Text.Json;
using System.Threading.Tasks;
using FoxLogin;
using FoxLogin.Models;
using Xunit;

namespace FoxLogin.Tests;

public class FoxLoginClientTests
{
    [Fact]
    public void RegionComesFromThePublishableKey()
    {
        Assert.Equal("tr", FoxLoginClient.RegionFromPublishableKey("pk_live_tr_abc"));

        var fox = new FoxLoginClient(new FoxLoginClientOptions { PublishableKey = "pk_live_eu_x" });
        Assert.Equal("https://eu.auth.foxlogin.app", fox.BaseUrl);

        Assert.Throws<FoxLoginError>(() => FoxLoginClient.RegionFromPublishableKey("pk_live_abc"));
    }

    [Fact]
    public async Task SignInStoresTheSessionAndSendsThePublishableKey()
    {
        var handler = new FakeHttpMessageHandler()
            .On("/v1/client/sign_in", new FakeResponse(HttpStatusCode.OK, Fixtures.Session(1)));

        var fox = new FoxLoginClient(new FoxLoginClientOptions { PublishableKey = "pk_live_eu_x", HttpClient = handler.ToHttpClient() });

        var states = new List<AuthStatus>();
        fox.OnChange(s => states.Add(s.Status));

        var result = await fox.SignInAsync("a@b.com", "pw");
        Assert.False(result.IsMfaRequired);
        Assert.Equal("usr_eu_1", result.User!.Id);
        Assert.Equal("pk_live_eu_x", handler.Requests[0].Headers["X-Fox-Publishable-Key"]);
        Assert.Equal("at1", await fox.GetTokenAsync());
        Assert.Equal(new[] { AuthStatus.SignedIn }, states);
    }

    [Fact]
    public async Task ConcurrentGetTokenCallsShareOneRefresh()
    {
        var n = 1;
        var handler = new FakeHttpMessageHandler()
            .On("/v1/client/sign_in", new FakeResponse(HttpStatusCode.OK, Fixtures.Session(1, 30)))
            .On("/v1/client/token", _ =>
            {
                Task.Delay(20).Wait();
                n += 1;
                return new FakeResponse(HttpStatusCode.OK, Fixtures.Pair(n));
            });

        var fox = new FoxLoginClient(new FoxLoginClientOptions { PublishableKey = "pk_live_eu_x", HttpClient = handler.ToHttpClient() });
        await fox.SignInAsync("a@b.com", "pw");

        var tokens = await Task.WhenAll(fox.GetTokenAsync(), fox.GetTokenAsync(), fox.GetTokenAsync());
        Assert.Equal(new[] { "at2", "at2", "at2" }, tokens);

        var refreshCalls = handler.Requests.Count(r => r.Uri.AbsolutePath == "/v1/client/token");
        Assert.Equal(1, refreshCalls);
    }

    [Fact]
    public async Task InvalidRefreshTokenSignsOut()
    {
        var handler = new FakeHttpMessageHandler()
            .On("/v1/client/sign_in", new FakeResponse(HttpStatusCode.OK, Fixtures.Session(1, 1)))
            .On("/v1/client/token", new FakeResponse(HttpStatusCode.Unauthorized, new { error = new { code = "invalid_refresh_token", message = "x" } }));

        var fox = new FoxLoginClient(new FoxLoginClientOptions { PublishableKey = "pk_live_eu_x", HttpClient = handler.ToHttpClient() });
        await fox.SignInAsync("a@b.com", "pw");

        Assert.Null(await fox.GetTokenAsync());
        Assert.Equal(AuthStatus.SignedOut, fox.State.Status);
    }

    [Fact]
    public async Task ErrorsCarryCodeStatusAndRetryAfter()
    {
        var handler = new FakeHttpMessageHandler()
            .On("/v1/client/sign_in", new FakeResponse(
                HttpStatusCode.TooManyRequests,
                new { error = new { code = "rate_limited", message = "slow", retryable = true } },
                new Dictionary<string, string> { ["Retry-After"] = "60" }));

        var fox = new FoxLoginClient(new FoxLoginClientOptions { PublishableKey = "pk_live_tr_x", HttpClient = handler.ToHttpClient() });

        var error = await Assert.ThrowsAsync<FoxLoginError>(() => fox.SignInAsync("a@b.com", "pw"));
        Assert.Equal("rate_limited", error.Code);
        Assert.Equal(60, error.RetryAfter);
        Assert.Equal(429, error.Status);
        Assert.True(error.Retryable);
    }

    [Fact]
    public async Task SignUpAlwaysReportsVerificationSent()
    {
        var handler = new FakeHttpMessageHandler()
            .On("/v1/client/sign_up", new FakeResponse(HttpStatusCode.Accepted, new { status = "verification_sent" }));

        var fox = new FoxLoginClient(new FoxLoginClientOptions { PublishableKey = "pk_live_eu_x", HttpClient = handler.ToHttpClient() });
        var result = await fox.SignUpAsync("a@b.com", "pw", "DE");
        Assert.Equal("verification_sent", result.Status);
    }

    [Fact]
    public async Task PasswordlessAndResetCallsHitTheRightPathsAndStoreTheSession()
    {
        var handler = new FakeHttpMessageHandler()
            .On("/v1/client/sign_in/email_code", new FakeResponse(HttpStatusCode.Accepted, new { status = "code_sent" }))
            .On("/v1/client/sign_in/email_code/verify", new FakeResponse(HttpStatusCode.OK, Fixtures.Session(7)))
            .On("/v1/client/password_reset", new FakeResponse(HttpStatusCode.Accepted, new { status = "code_sent" }))
            .On("/v1/client/password_reset/confirm", new FakeResponse(HttpStatusCode.OK, Fixtures.Session(8)));

        var fox = new FoxLoginClient(new FoxLoginClientOptions { PublishableKey = "pk_live_tr_x", HttpClient = handler.ToHttpClient() });

        Assert.Equal("code_sent", (await fox.SendSignInCodeAsync("a@b.com")).Status);
        await fox.SignInWithCodeAsync("a@b.com", "123456");
        Assert.Equal("at7", await fox.GetTokenAsync());

        Assert.Equal("code_sent", (await fox.StartPasswordResetAsync("a@b.com")).Status);
        await fox.ConfirmPasswordResetAsync("a@b.com", "654321", "new-password");
        Assert.Equal("at8", await fox.GetTokenAsync());

        var paths = handler.Requests.Select(r => r.Uri.AbsolutePath).ToArray();
        Assert.Equal(new[]
        {
            "/v1/client/sign_in/email_code",
            "/v1/client/sign_in/email_code/verify",
            "/v1/client/password_reset",
            "/v1/client/password_reset/confirm",
        }, paths);
    }

    [Fact]
    public void BaseUrlCanBeOverridden()
    {
        var fox = new FoxLoginClient(new FoxLoginClientOptions { PublishableKey = "pk_live_eu_x", BaseUrl = "https://custom.example" });
        Assert.Equal("https://custom.example", fox.BaseUrl);
    }

    [Fact]
    public async Task PasswordlessAndResetCallsHitTheRightPathsAndStoreTheSessionViaSignInResult()
    {
        var handler = new FakeHttpMessageHandler()
            .On("/v1/client/sign_in/email_code", new FakeResponse(HttpStatusCode.Accepted, new { status = "code_sent" }))
            .On("/v1/client/sign_in/email_code/verify", new FakeResponse(HttpStatusCode.OK, Fixtures.Session(7)))
            .On("/v1/client/password_reset", new FakeResponse(HttpStatusCode.Accepted, new { status = "code_sent" }))
            .On("/v1/client/password_reset/confirm", new FakeResponse(HttpStatusCode.OK, Fixtures.Session(8)));

        var fox = new FoxLoginClient(new FoxLoginClientOptions { PublishableKey = "pk_live_tr_x", HttpClient = handler.ToHttpClient() });

        Assert.Equal("code_sent", (await fox.SendSignInCodeAsync("a@b.com")).Status);
        var codeResult = await fox.SignInWithCodeAsync("a@b.com", "123456");
        Assert.False(codeResult.IsMfaRequired);
        Assert.Equal("at7", await fox.GetTokenAsync());

        Assert.Equal("code_sent", (await fox.StartPasswordResetAsync("a@b.com")).Status);
        var resetResult = await fox.ConfirmPasswordResetAsync("a@b.com", "654321", "new-password");
        Assert.False(resetResult.IsMfaRequired);
        Assert.Equal("at8", await fox.GetTokenAsync());
    }

    [Fact]
    public async Task MfaRequiredIsReturnedNothingIsStoredAndVerifyMfaFinishesTheSignIn()
    {
        var handler = new FakeHttpMessageHandler()
            .On("/v1/client/sign_in", new FakeResponse(HttpStatusCode.OK, new { status = "mfa_required", mfa_token = "mfa_abc" }))
            .On("/v1/client/sign_in/mfa", req =>
            {
                using var body = JsonDocument.Parse(req.Body);
                var ok = body.RootElement.TryGetProperty("mfa_token", out var tok) && tok.GetString() == "mfa_abc"
                    && body.RootElement.TryGetProperty("code", out var code) && code.GetString() == "123456";
                return ok
                    ? new FakeResponse(HttpStatusCode.OK, Fixtures.Session(9))
                    : new FakeResponse(HttpStatusCode.OK, new { });
            });

        var fox = new FoxLoginClient(new FoxLoginClientOptions { PublishableKey = "pk_live_eu_x", HttpClient = handler.ToHttpClient() });

        var result = await fox.SignInAsync("a@b.com", "pw");
        Assert.True(result.IsMfaRequired);
        Assert.Equal("mfa_abc", result.MfaToken);
        Assert.Equal(AuthStatus.SignedOut, fox.State.Status);

        var user = await fox.VerifyMfaAsync(result.MfaToken!, "123456");
        Assert.Equal("usr_eu_1", user.Id);
        Assert.Equal("at9", await fox.GetTokenAsync());
    }

    private static readonly object AppConfigBody = new
    {
        id = "app_1",
        name = "A",
        region = "EU",
        sign_in = new { password = true, email_code = false },
        providers = new { google = new { enabled = true } },
        user_fields = new
        {
            fields = new Dictionary<string, object> { ["username"] = new { mode = "required", editable = true } },
            custom = new[] { new { key = "plan", label = "Plan", type = "select", mode = "optional", editable = true, options = new[] { "free", "pro" } } },
        },
        country_restriction = new { mode = "all", countries = Array.Empty<string>() },
    };

    [Fact]
    public async Task GoogleStartUrlCodeExchangeCountryStepAndAppConfig()
    {
        var handler = new FakeHttpMessageHandler()
            .On("/v1/client/oauth/token", r => JsonDocument.Parse(r.Body).RootElement.GetProperty("code").GetString() == "fx1"
                ? new FakeResponse(HttpStatusCode.OK, Fixtures.Session(7))
                : new FakeResponse(HttpStatusCode.OK, new { }))
            .On("/v1/client/oauth/complete", new FakeResponse(HttpStatusCode.OK, new
            {
                user = new { id = "usr_tr_1", region = "TR", email = "a@b.com", email_verified = true, country = "TR", status = "active", labels = new { }, created_at = "2026-12-02T00:00:00Z", profile = new { username = "ayse" } },
                session_id = "ses_1", access_token = "at8", refresh_token = "rt8", token_type = "Bearer", expires_in = 600,
            }))
            .On("/v1/client/app", new FakeResponse(HttpStatusCode.OK, AppConfigBody));

        var eu = new FoxLoginClient(new FoxLoginClientOptions { PublishableKey = "pk_live_eu_x" });
        Assert.Equal(
            "https://eu.auth.foxlogin.app/v1/oauth/google/start?publishable_key=pk_live_eu_x&redirect_uri=https%3A%2F%2Fa.example%2Fcb&state=s1&country=TR",
            eu.GoogleSignInUrl("https://a.example/cb", state: "s1", country: "TR"));
        Assert.DoesNotContain("state=", eu.GoogleSignInUrl("https://a.example/cb"));

        var fox = new FoxLoginClient(new FoxLoginClientOptions { PublishableKey = "pk_live_eu_x", HttpClient = handler.ToHttpClient() });
        var result = await fox.ExchangeGoogleCodeAsync("fx1");
        Assert.False(result.IsMfaRequired);
        Assert.Equal("at7", await fox.GetTokenAsync());

        var done = await fox.CompleteGoogleSignUpAsync("fxc_1", "TR");
        Assert.Equal("TR", done.User!.Country);
        Assert.Equal("ayse", done.User.Profile!["username"].GetString());
        var sent = JsonDocument.Parse(handler.Requests[1].Body).RootElement;
        Assert.Equal("fxc_1", sent.GetProperty("ticket").GetString());
        Assert.Equal("TR", sent.GetProperty("country").GetString());

        var app = await fox.GetAppConfigAsync();
        Assert.Equal("GET", handler.Requests[2].Method);
        Assert.Equal("pk_live_eu_x", handler.Requests[2].Headers["X-Fox-Publishable-Key"]);
        Assert.False(app.SignIn.EmailCode);
        Assert.True(app.Providers.Google.Enabled);
        Assert.Equal("required", app.UserFields.Fields["username"].Mode);
        Assert.Equal(new[] { "free", "pro" }, app.UserFields.Custom[0].Options);
    }

    [Fact]
    public async Task SignUpSendsProfileAndFieldErrorsExposeDetails()
    {
        var handler = new FakeHttpMessageHandler()
            .On("/v1/client/sign_up", r => JsonDocument.Parse(r.Body).RootElement.GetProperty("profile").GetProperty("username").GetString() == "ayse"
                ? new FakeResponse(HttpStatusCode.Accepted, new { status = "verification_sent" })
                : new FakeResponse(HttpStatusCode.Conflict, new { error = new { code = "field_taken", message = "Taken", details = new { field = "username" } } }));

        var fox = new FoxLoginClient(new FoxLoginClientOptions { PublishableKey = "pk_live_eu_x", HttpClient = handler.ToHttpClient() });
        await fox.SignUpAsync("a@b.com", "pw", "TR", null, new Dictionary<string, object?> { ["username"] = "ayse", ["plan"] = "pro" });
        var profile = JsonDocument.Parse(handler.Requests[0].Body).RootElement.GetProperty("profile");
        Assert.Equal("pro", profile.GetProperty("plan").GetString());

        var error = await Assert.ThrowsAsync<FoxLoginError>(() =>
            fox.SignUpAsync("b@b.com", "pw", "TR", null, new Dictionary<string, object?> { ["username"] = "taken" }));
        Assert.Equal(409, error.Status);
        Assert.Equal("field_taken", error.Code);
        Assert.Equal("username", error.Details["field"]?.ToString());
    }
}
