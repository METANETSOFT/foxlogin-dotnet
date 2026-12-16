using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Text.Json;
using System.Threading.Tasks;
using FoxLogin;
using Xunit;

namespace FoxLogin.Tests;

/// <summary>Contract 0.11 additions: sign-in by identifier, locate by username, token verify, application update, claim link.</summary>
public class FoxLoginV011Tests
{
    private const string Eu = "https://eu.auth.foxlogin.app";
    private const string Tr = "https://tr.auth.foxlogin.app";

    private static JsonElement Body(CapturedRequest r) => JsonDocument.Parse(r.Body).RootElement;

    private static object TrSession() => new
    {
        user = new
        {
            id = "usr_tr_1",
            region = "TR",
            email = "a@b.com",
            email_verified = true,
            country = "TR",
            status = "active",
            labels = new Dictionary<string, string>(),
            created_at = "2026-12-10T00:00:00Z",
        },
        session_id = "ses_tr_1",
        access_token = "at1",
        refresh_token = "rt1",
        token_type = "Bearer",
        expires_in = 600,
    };

    private static object App(bool username) => new
    {
        id = "app_1",
        name = "Anka",
        region = "EU",
        sign_in = new { password = true, email_code = false, magic_link = false, username },
    };

    private static FoxLoginClient Client(FakeHttpMessageHandler handler) => new(new FoxLoginClientOptions
    {
        PublishableKey = "pk_live_eu_x",
        HttpClient = handler.ToHttpClient(),
        RegionHosts = new Dictionary<string, string> { ["EU"] = Eu, ["TR"] = Tr },
    });

    private static FoxLoginAdminClient Admin(FakeHttpMessageHandler handler, string key = "sk_live_tr_x") =>
        new(new FoxLoginAdminClientOptions { SecretKey = key, HttpClient = handler.ToHttpClient(), BaseUrl = "https://api.test" });

    [Fact]
    public async Task SignInWithUsernameLocatesByUsernameAndSendsIdentifier()
    {
        var handler = new FakeHttpMessageHandler()
            .On("/v1/client/app", new FakeResponse(HttpStatusCode.OK, App(username: true)))
            .On("/v1/client/locate", new FakeResponse(HttpStatusCode.OK, new { region = "TR", host = Tr }))
            .On(Tr + "/v1/client/sign_in", new FakeResponse(HttpStatusCode.OK, TrSession()));
        var client = Client(handler);

        Assert.True((await client.GetAppConfigAsync()).SignIn.Username);
        var result = await client.SignInWithIdentifierAsync("ayse_k", "pw");
        Assert.Equal("usr_tr_1", result.User!.Id);

        var locate = handler.Requests.Single(r => r.Uri.AbsolutePath == "/v1/client/locate");
        Assert.Equal("ayse_k", Body(locate).GetProperty("username").GetString());
        Assert.False(Body(locate).TryGetProperty("email", out _));

        var signIn = handler.Requests.Single(r => r.Uri.AbsolutePath == "/v1/client/sign_in");
        Assert.Equal(Tr + "/v1/client/sign_in", signIn.Uri.GetLeftPart(UriPartial.Path));
        Assert.Equal("ayse_k", Body(signIn).GetProperty("identifier").GetString());
        Assert.Equal("pw", Body(signIn).GetProperty("password").GetString());
        Assert.False(Body(signIn).TryGetProperty("email", out _));
    }

    [Fact]
    public async Task SignInWithEmailIdentifierLocatesByEmail()
    {
        var handler = new FakeHttpMessageHandler()
            .On("/v1/client/app", new FakeResponse(HttpStatusCode.OK, App(username: true)))
            .On("/v1/client/locate", new FakeResponse(HttpStatusCode.OK, new { region = "TR", host = Tr }))
            .On(Tr + "/v1/client/sign_in", new FakeResponse(HttpStatusCode.OK, TrSession()));
        var client = Client(handler);

        await client.SignInWithIdentifierAsync("a@b.com", "pw");

        var locate = handler.Requests.Single(r => r.Uri.AbsolutePath == "/v1/client/locate");
        Assert.Equal("a@b.com", Body(locate).GetProperty("email").GetString());
        var signIn = handler.Requests.Single(r => r.Uri.AbsolutePath == "/v1/client/sign_in");
        Assert.Equal("a@b.com", Body(signIn).GetProperty("identifier").GetString());
    }

    [Fact]
    public async Task UsernameWithoutTheSettingGoesToTheEntryHostWithoutLocating()
    {
        var handler = new FakeHttpMessageHandler()
            .On("/v1/client/app", new FakeResponse(HttpStatusCode.OK, App(username: false)))
            .On(Eu + "/v1/client/sign_in", new FakeResponse(HttpStatusCode.Unauthorized, new { error = new { code = "invalid_credentials", message = "no" } }));
        var client = Client(handler);

        var error = await Assert.ThrowsAsync<FoxLoginError>(() => client.SignInWithIdentifierAsync("ayse_k", "pw"));
        Assert.Equal((401, "invalid_credentials"), (error.Status, error.Code));
        Assert.DoesNotContain(handler.Requests, r => r.Uri.AbsolutePath == "/v1/client/locate");
    }

    [Fact]
    public async Task SignInWithEmailStillSendsEmail()
    {
        var handler = new FakeHttpMessageHandler()
            .On("/v1/client/locate", new FakeResponse(HttpStatusCode.OK, new { region = "TR", host = Tr }))
            .On(Tr + "/v1/client/sign_in", new FakeResponse(HttpStatusCode.OK, TrSession()));
        await Client(handler).SignInAsync("a@b.com", "pw");
        var signIn = handler.Requests.Single(r => r.Uri.AbsolutePath == "/v1/client/sign_in");
        Assert.Equal("a@b.com", Body(signIn).GetProperty("email").GetString());
        Assert.False(Body(signIn).TryGetProperty("identifier", out _));
    }

    [Fact]
    public async Task VerifyTokenPostsTheTokenToTheManagementApi()
    {
        var handler = new FakeHttpMessageHandler()
            .On("/v1/applications/app_1/tokens/verify", new FakeResponse(HttpStatusCode.OK, new
            {
                valid = true,
                alg = "ML-DSA-44",
                claims = new { iss = "https://api.foxlogin.app", sub = "usr_tr_1", rgn = "TR", app = "app_1", sid = "ses_1", iat = 1, exp = 2 },
            }));
        var result = await Admin(handler).VerifyTokenAsync("app_1", "eyJ.x.y");

        Assert.Equal((true, "ML-DSA-44", "usr_tr_1", "app_1"), (result.Valid, result.Alg, result.Claims.Sub, result.Claims.App));
        var request = handler.Requests.Single();
        Assert.Equal(("POST", "https://api.test/v1/applications/app_1/tokens/verify"), (request.Method, request.Uri.ToString()));
        Assert.Equal("eyJ.x.y", Body(request).GetProperty("token").GetString());
        Assert.Equal("Bearer sk_live_tr_x", request.Headers["Authorization"]);
        Assert.False(request.Headers.ContainsKey("Origin"));
    }

    [Fact]
    public async Task VerifyTokenRaisesOnAnInvalidToken()
    {
        var handler = new FakeHttpMessageHandler()
            .On("/v1/applications/app_1/tokens/verify", new FakeResponse(HttpStatusCode.Unauthorized, new { error = new { code = "invalid_token", message = "no" } }));
        var error = await Assert.ThrowsAsync<FoxLoginError>(() => Admin(handler).VerifyTokenAsync("app_1", "bad"));
        Assert.Equal((401, "invalid_token"), (error.Status, error.Code));
    }

    [Fact]
    public async Task CreateApplicationSendsTokenAlgOnlyWhenSet()
    {
        var handler = new FakeHttpMessageHandler()
            .On("/v1/applications", new FakeResponse(HttpStatusCode.Created, new { id = "app_1", name = "Anka", region = "TR", token_alg = "ML-DSA-44" }));
        var admin = Admin(handler);

        var app = await admin.CreateApplicationAsync(new CreateApplicationRequest { Name = "Anka", Region = "TR", TokenAlg = "ML-DSA-44" });
        Assert.Equal("ML-DSA-44", app.TokenAlg);
        Assert.Equal("ML-DSA-44", Body(handler.Requests.Last()).GetProperty("token_alg").GetString());

        await admin.CreateApplicationAsync(new CreateApplicationRequest { Name = "Anka", Region = "TR" });
        Assert.False(Body(handler.Requests.Last()).TryGetProperty("token_alg", out _));
    }

    [Fact]
    public async Task UpdateApplicationPatchesSignInUsername()
    {
        var handler = new FakeHttpMessageHandler()
            .On("/v1/applications/app_1", new FakeResponse(HttpStatusCode.OK, new { id = "app_1", name = "Anka", region = "TR", sign_in = new { username = true } }));
        var app = await Admin(handler).UpdateApplicationAsync("app_1", new UpdateApplicationRequest { SignIn = new UpdateSignInSettings { Username = true } });

        Assert.True(app.SignIn!.Username);
        var request = handler.Requests.Single();
        Assert.Equal("PATCH", request.Method);
        var body = Body(request);
        Assert.True(body.GetProperty("sign_in").GetProperty("username").GetBoolean());
        Assert.False(body.TryGetProperty("name", out _));
    }

    [Fact]
    public async Task UpdateApplicationSendsEverySetFieldAndOmitsUnsetOnes()
    {
        var handler = new FakeHttpMessageHandler()
            .On("/v1/applications/app_1", new FakeResponse(HttpStatusCode.OK, new { id = "app_1", name = "Anka", region = "TR" }));
        var admin = Admin(handler);
        await admin.UpdateApplicationAsync("app_1", new UpdateApplicationRequest
        {
            Description = "Shop",
            Identifiers = new UpdateIdentifierSettings { MultiEmail = true, DefaultCallingCode = "" },
            SignIn = new UpdateSignInSettings { MagicLink = true, EmailDelivery = "api" },
            Password = new UpdatePasswordRules { MinLength = 10, RequireSymbol = true, LeakedCheck = false },
            Lockout = new UpdateLockout { Enabled = true, MaxAttempts = 5 },
            Session = new UpdateSessionRules { IdleTimeoutMinutes = 0 },
            BlockDisposableEmail = true,
            PasswordReset = new UpdatePasswordReset { Method = "link" },
            SignUp = new UpdateSignUp { Mode = "invitation_only" },
            Mfa = new UpdateMfaSettings { Policy = "required", Email = true },
            RedirectUrls = new[] { "https://a.example/cb" },
            AllowedOrigins = Array.Empty<string>(),
            Hosted = new Dictionary<string, object?> { ["theme"] = "dark" },
            Passkeys = new Dictionary<string, object?> { ["enabled"] = false },
        });
        await admin.UpdateApplicationAsync("app_1", new UpdateApplicationRequest());

        var expected = JsonDocument.Parse("""
            {"description":"Shop","identifiers":{"multi_email":true,"default_calling_code":null},
             "sign_in":{"magic_link":true,"email_delivery":"api"},
             "password":{"min_length":10,"require_symbol":true,"leaked_check":false},
             "lockout":{"enabled":true,"max_attempts":5},"session":{"idle_timeout_minutes":null},
             "block_disposable_email":true,"password_reset":{"method":"link"},
             "sign_up":{"mode":"invitation_only"},"mfa":{"policy":"required","email":true},
             "redirect_urls":["https://a.example/cb"],"allowed_origins":[],
             "hosted":{"theme":"dark"},"passkeys":{"enabled":false}}
            """).RootElement;
        Assert.Equal(JsonSerializer.Serialize(expected), JsonSerializer.Serialize(Body(handler.Requests[0])));
        Assert.Equal("{}", handler.Requests[1].Body);
    }

    [Fact]
    public async Task UpdateApplicationPassesUsernameFieldOff()
    {
        var handler = new FakeHttpMessageHandler()
            .On("/v1/applications/app_1", new FakeResponse(HttpStatusCode.BadRequest, new { error = new { code = "username_field_off", message = "turn the username field on" } }));
        var error = await Assert.ThrowsAsync<FoxLoginError>(() =>
            Admin(handler).UpdateApplicationAsync("app_1", new UpdateApplicationRequest { SignIn = new UpdateSignInSettings { Username = true } }));
        Assert.Equal((400, "username_field_off"), (error.Status, error.Code));
    }

    [Fact]
    public async Task CreateClaimLinkReturnsTheUrl()
    {
        var handler = new FakeHttpMessageHandler()
            .On("/v1/claim-link", new FakeResponse(HttpStatusCode.OK, new { claim_url = "https://dashboard.foxlogin.app/claim/ct_1" }));
        var link = await Admin(handler, "fk_live_x").CreateClaimLinkAsync();

        Assert.Equal("https://dashboard.foxlogin.app/claim/ct_1", link.ClaimUrl);
        var request = handler.Requests.Single();
        Assert.Equal(("POST", "https://api.test/v1/claim-link"), (request.Method, request.Uri.ToString()));
        Assert.Equal("Bearer fk_live_x", request.Headers["Authorization"]);
    }

    [Fact]
    public async Task CreateClaimLinkPassesAlreadyClaimed()
    {
        var handler = new FakeHttpMessageHandler()
            .On("/v1/claim-link", new FakeResponse(HttpStatusCode.Conflict, new { error = new { code = "already_claimed", message = "claimed" } }));
        var error = await Assert.ThrowsAsync<FoxLoginError>(() => Admin(handler, "fk_live_x").CreateClaimLinkAsync());
        Assert.Equal((409, "already_claimed"), (error.Status, error.Code));
    }
}
