using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using FoxLogin;
using FoxLogin.Internal;
using FoxLogin.Models;
using Xunit;

namespace FoxLogin.Tests;

/// <summary>Contract 0.10 client calls: sign-up in steps, reset links, step-up, invitations, providers, magic links, SMS 2FA, passkeys, hosted pages.</summary>
public class FoxLoginClientV010Tests
{
    private const string Eu = "https://eu.auth.foxlogin.app";
    private const string Tr = "https://tr.auth.foxlogin.app";

    private static JsonElement Body(CapturedRequest r) => JsonDocument.Parse(r.Body).RootElement;

    private static string? Str(CapturedRequest r, string name) =>
        Body(r).TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

    private static Dictionary<string, string> Query(Uri u) =>
        u.Query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries)
            .Select(p => p.Split('=', 2))
            .ToDictionary(p => Uri.UnescapeDataString(p[0]), p => p.Length > 1 ? Uri.UnescapeDataString(p[1]) : "");

    private static object TrUser() => new
    {
        id = "usr_tr_1",
        region = "TR",
        email = "a@b.com",
        email_verified = true,
        country = "TR",
        status = "active",
        labels = new Dictionary<string, string>(),
        created_at = "2026-12-10T00:00:00Z",
    };

    private static object TrSession(int n) => new
    {
        user = TrUser(),
        session_id = "ses_tr_" + n,
        access_token = "at" + n,
        refresh_token = "rt" + n,
        token_type = "Bearer",
        expires_in = 600,
    };

    private static FakeResponse WrongRegion() => new(HttpStatusCode.Conflict, new
    {
        error = new { code = "wrong_region", message = "elsewhere", details = new { region = "TR", host = Tr } },
    });

    private static FoxLoginClient Client(FakeHttpMessageHandler handler) => new(new FoxLoginClientOptions
    {
        PublishableKey = "pk_live_eu_x",
        HttpClient = handler.ToHttpClient(),
        RegionHosts = new Dictionary<string, string> { ["EU"] = Eu, ["TR"] = Tr },
    });

    private static IEnumerable<CapturedRequest> Calls(FakeHttpMessageHandler h, string url) =>
        h.Requests.Where(r => r.Uri.GetLeftPart(UriPartial.Path) == url);

    [Fact]
    public async Task SignUpInStepsFollowsTheRegionAndSignsIn()
    {
        var handler = new FakeHttpMessageHandler()
            .On(Eu + "/v1/client/sign_up/start", WrongRegion())
            .On(Tr + "/v1/client/sign_up/start", new FakeResponse(HttpStatusCode.OK, new { status = "verification_sent" }))
            .On(Tr + "/v1/client/sign_up/code", r => new FakeResponse(HttpStatusCode.OK, new { status = Str(r, "code") == "123456" ? "code_valid" : "?" }))
            .On(Tr + "/v1/client/sign_up/complete", r => new FakeResponse(HttpStatusCode.OK,
                Str(r, "password") == "pw" && Body(r).GetProperty("profile").GetProperty("username").GetString() == "ada" ? TrSession(1) : new { }));
        var fox = Client(handler);

        var bad = await Assert.ThrowsAsync<FoxLoginError>(() => fox.StartSignUpAsync("nope", "DE"));
        Assert.Equal(("invalid_email", 0), (bad.Code, bad.Status));

        // DE lives in EU by default; the server says this address belongs to TR.
        Assert.Equal("verification_sent", (await fox.StartSignUpAsync("a@b.com", "DE")).Status);
        Assert.Equal("code_valid", (await fox.CheckSignUpCodeAsync("a@b.com", "123456")).Status);

        var phone = await Assert.ThrowsAsync<FoxLoginError>(() => fox.CompleteSignUpAsync("a@b.com", "123456", "pw", profile: new Dictionary<string, object?> { ["phone"] = "0532" }));
        Assert.Equal("invalid_field", phone.Code);

        var r = await fox.CompleteSignUpAsync("a@b.com", "123456", "pw", "Ada", new Dictionary<string, object?> { ["username"] = "ada" });
        Assert.Equal("signed_in", r.Status);
        Assert.Equal("at1", await fox.GetTokenAsync());
        Assert.Equal("Ada", Str(Calls(handler, Tr + "/v1/client/sign_up/complete").Single(), "name"));
        Assert.DoesNotContain(handler.Requests, q => q.Uri.AbsolutePath == "/v1/client/locate");
    }

    [Fact]
    public async Task PasswordResetByLinkGoesToTheTokensRegion()
    {
        var handler = new FakeHttpMessageHandler()
            .On("/v1/client/locate", new FakeResponse(HttpStatusCode.OK, new { region = "EU", host = Eu }))
            .On(Eu + "/v1/client/password_reset", new FakeResponse(HttpStatusCode.OK, new { status = "code_sent" }))
            .On(Tr + "/v1/client/password_reset/link/check", r => new FakeResponse(HttpStatusCode.OK, new { status = Str(r, "token") == "prt_tr_abc" ? "valid" : "?" }))
            .On(Tr + "/v1/client/password_reset/link/confirm", r => new FakeResponse(HttpStatusCode.OK, Str(r, "password") == "n3w" ? TrSession(2) : new { }));
        var fox = Client(handler);

        await fox.StartPasswordResetAsync("a@b.com", "https://app.example/reset");
        Assert.Equal("https://app.example/reset", Str(Calls(handler, Eu + "/v1/client/password_reset").Single(), "redirect_url"));
        await fox.StartPasswordResetAsync("a@b.com");
        Assert.Null(Str(Calls(handler, Eu + "/v1/client/password_reset").Last(), "redirect_url"));

        Assert.Equal("valid", (await fox.CheckPasswordResetLinkAsync("prt_tr_abc")).Status);
        Assert.Equal("signed_in", (await fox.ConfirmPasswordResetLinkAsync("prt_tr_abc", "n3w")).Status);
        Assert.Equal("at2", await fox.GetTokenAsync());
    }

    [Fact]
    public async Task StepUpReplacesTheAccessTokenAndKeepsTheRefreshToken()
    {
        var handler = new FakeHttpMessageHandler()
            .On("/v1/client/locate", new FakeResponse(HttpStatusCode.OK, new { region = "TR", host = Tr }))
            .On(Tr + "/v1/client/sign_in", new FakeResponse(HttpStatusCode.OK, TrSession(3)))
            .On(Tr + "/v1/client/step_up", r => new FakeResponse(HttpStatusCode.OK, new
            {
                access_token = "at_up",
                token_type = "Bearer",
                expires_in = 600,
                session_id = "ses_tr_3",
                auth_time = 1_800_000_000,
                amr = new[] { "pwd", "totp", "mfa" },
                mfa = r.Body.Contains("\"code\""),
            }))
            .On(Tr + "/v1/client/sign_out", new FakeResponse(HttpStatusCode.NoContent));
        var fox = Client(handler);

        await Assert.ThrowsAsync<FoxLoginError>(() => fox.StepUpAsync(password: "pw"));
        await fox.SignInAsync("a@b.com", "pw");

        var none = await Assert.ThrowsAsync<FoxLoginError>(() => fox.StepUpAsync());
        Assert.Equal(("invalid_field", 0), (none.Code, none.Status));
        await Assert.ThrowsAsync<FoxLoginError>(() => fox.StepUpAsync("pw", "123456"));

        var changes = 0;
        fox.OnChange(_ => changes++);
        var up = await fox.StepUpAsync(code: "123456");
        Assert.Equal((1_800_000_000L, true), (up.AuthTime, up.Mfa));
        Assert.Equal(new[] { "pwd", "totp", "mfa" }, up.Amr);
        Assert.Equal(1, changes);
        var call = Calls(handler, Tr + "/v1/client/step_up").Single();
        Assert.Equal("Bearer at3", call.Headers["Authorization"]);
        Assert.Equal("123456", Str(call, "code"));
        Assert.Null(Str(call, "password"));

        Assert.Equal("at_up", await fox.GetTokenAsync());
        await fox.SignOutAsync();
        Assert.Equal("rt3", Str(Calls(handler, Tr + "/v1/client/sign_out").Single(), "refresh_token"));
    }

    [Fact]
    public async Task InvitationsAreLookedUpAndAcceptedAtTheTokensRegion()
    {
        var handler = new FakeHttpMessageHandler()
            .On(Eu + "/v1/client/invitations/lookup", WrongRegion())
            .On(Tr + "/v1/client/invitations/lookup", new FakeResponse(HttpStatusCode.OK, new
            {
                status = "pending",
                application = new { id = "app_1", name = "Anka" },
                email = "a@b.com",
                country = "TR",
                inviter_name = "Mehmet",
                labels = new Dictionary<string, string>(),
                expires_at = "2026-12-17T00:00:00Z",
                password = new { allowed = true, required = true },
            }))
            .On(Tr + "/v1/client/invitations/accept", r => new FakeResponse(HttpStatusCode.OK, Str(r, "password") == "pw" ? TrSession(4) : new { }));
        var fox = Client(handler);

        // An eu token whose invitation lives in TR: one wrong_region answer is followed.
        var info = await fox.LookupInvitationAsync("fit_eu_moved");
        Assert.Equal(("pending", "Anka", "Mehmet", true), (info.Status, info.Application.Name, info.InviterName, info.Password.Required));

        var r = await fox.AcceptInvitationAsync("fit_tr_abc", password: "pw", name: "Ada");
        Assert.Equal("signed_in", r.Status);
        var accept = Calls(handler, Tr + "/v1/client/invitations/accept").Single();
        Assert.Equal(("fit_tr_abc", "Ada"), (Str(accept, "token"), Str(accept, "name")));
        Assert.Equal("at4", await fox.GetTokenAsync());
    }

    [Fact]
    public async Task ProvidersMagicLinksAndSmsAsASecondFactor()
    {
        var handler = new FakeHttpMessageHandler()
            .On("/v1/client/locate", new FakeResponse(HttpStatusCode.OK, new { region = "TR", host = Tr }))
            .On(Tr + "/v1/client/sign_in/magic_link", new FakeResponse(HttpStatusCode.OK, new { status = "link_sent" }))
            .On(Tr + "/v1/client/sign_in/magic_link/verify", r => new FakeResponse(HttpStatusCode.OK,
                Str(r, "token") == "fml_1" ? new { status = "mfa_required", mfa_token = "mfa_1", factors = new[] { "totp", "sms" } } : new { status = "?", mfa_token = "" }))
            .On(Tr + "/v1/client/sign_in/mfa/sms", new FakeResponse(HttpStatusCode.OK, new { status = "code_sent" }))
            .On(Tr + "/v1/client/sign_in/mfa", r => new FakeResponse(HttpStatusCode.OK, Str(r, "factor") == "sms" ? TrSession(5) : new { }))
            .On(Tr + "/v1/client/mfa/sms/send", new FakeResponse(HttpStatusCode.OK, new { status = "code_sent" }))
            .On(Tr + "/v1/client/mfa/sms/remove", new FakeResponse(HttpStatusCode.NoContent))
            .On(Tr + "/v1/client/mfa/sms/setup", new FakeResponse(HttpStatusCode.OK, new { status = "code_sent" }));
        var fox = Client(handler);

        var url = new Uri(fox.OAuthSignInUrl("github", "https://app.example/cb", "s1", "TR", "abc"));
        Assert.Equal(Eu + "/v1/oauth/github/start", url.GetLeftPart(UriPartial.Path));
        Assert.Equal(new Dictionary<string, string> { ["publishable_key"] = "pk_live_eu_x", ["redirect_uri"] = "https://app.example/cb", ["state"] = "s1", ["code_challenge"] = "abc", ["code_challenge_method"] = "S256", ["country"] = "TR" }, Query(url));
        var bad = Assert.Throws<FoxLoginError>(() => fox.OAuthSignInUrl("facebook", "https://app.example/cb"));
        Assert.Equal(("invalid_provider", 0, "provider"), (bad.Code, bad.Status, (string?)bad.Details["field"]));

        Assert.Equal("link_sent", (await fox.SendMagicLinkAsync("a@b.com", "https://app.example/cb")).Status);
        var asked = Calls(handler, Tr + "/v1/client/sign_in/magic_link").Single();
        Assert.Equal("https://app.example/cb", Str(asked, "redirect_uri"));

        // Bound to this client by the stored verifier (PKCE); the state is for social returns only.
        var redirect = await fox.HandleRedirectAsync("https://app.example/cb?fox_magic=fml_1&fox_region=tr", "state-of-a-social-sign-in");
        Assert.Equal("mfa_required", redirect!.Status);
        var verifier = Str(Calls(handler, Tr + "/v1/client/sign_in/magic_link/verify").Single(), "code_verifier");
        Assert.Equal(Str(asked, "code_challenge"), Base64Url.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(verifier!))));
        Assert.Equal(new[] { "totp", "sms" }, redirect.SignIn!.Factors);

        await fox.SendMfaSmsCodeAsync("mfa_1");
        Assert.Equal("mfa_1", Str(Calls(handler, Tr + "/v1/client/sign_in/mfa/sms").Single(), "mfa_token"));
        var user = await fox.VerifyMfaAsync("mfa_1", "123456", "sms");
        Assert.Equal("usr_tr_1", user.Id);

        Assert.Equal("code_sent", (await fox.SendSmsMfaCodeAsync()).Status);
        await fox.RemoveSmsMfaAsync("654321");
        Assert.Equal("Bearer at5", Calls(handler, Tr + "/v1/client/mfa/sms/remove").Single().Headers["Authorization"]);

        Assert.Equal("invalid_field", (await Assert.ThrowsAsync<FoxLoginError>(() => fox.SetupSmsMfaAsync("0532"))).Code);
        await fox.SetupSmsMfaAsync("+90 532 111 22 33");
        Assert.Equal("+905321112233", Str(Calls(handler, Tr + "/v1/client/mfa/sms/setup").Single(), "phone"));

        var denied = await Assert.ThrowsAsync<FoxLoginError>(() => fox.HandleRedirectAsync("https://app.example/cb?fox_error=email_not_verified"));
        Assert.Equal(("email_not_verified", false), (denied.Code, denied.Retryable));
        Assert.Contains("sign-in did not finish", denied.Message);
    }

    [Fact]
    public async Task SmsSetupDuringASignInFinishesTheSignIn()
    {
        var handler = new FakeHttpMessageHandler()
            .On("/v1/client/locate", new FakeResponse(HttpStatusCode.OK, new { region = "TR", host = Tr }))
            .On(Tr + "/v1/client/sign_in", new FakeResponse(HttpStatusCode.OK, new { status = "mfa_setup_required", mfa_token = "mfa_s1" }))
            .On(Tr + "/v1/client/mfa/sms/setup", r => new FakeResponse(Str(r, "mfa_token") == "mfa_s1" ? HttpStatusCode.OK : HttpStatusCode.Unauthorized, new { status = "code_sent" }))
            .On(Tr + "/v1/client/mfa/sms/enable", r =>
            {
                var session = JsonSerializer.Deserialize<Dictionary<string, object?>>(JsonSerializer.Serialize(TrSession(6)))!;
                session["phone"] = "+905321112233";
                return new FakeResponse(HttpStatusCode.OK, Str(r, "mfa_token") == "mfa_s1" ? session : new Dictionary<string, object?>());
            });
        var fox = Client(handler);

        var r = await fox.SignInAsync("a@b.com", "pw");
        Assert.True(r.IsMfaSetupRequired);
        await fox.SetupSmsMfaAsync("+905321112233", "mfa_s1");
        var enabled = await fox.EnableSmsMfaAsync("123456", "mfa_s1");
        Assert.Equal(("+905321112233", "usr_tr_1"), (enabled.Phone, enabled.User!.Id));
        Assert.Equal("at6", await fox.GetTokenAsync());
    }

    [Fact]
    public async Task PasskeysRegisterListRenameDeleteAndSignIn()
    {
        var passkey = new { id = "pk_1", name = "Laptop", backed_up = true, created_at = "2026-12-10T00:00:00Z", last_used_at = (string?)null };
        var challenge = new { passkey_token = "pkt_1", options = new { publicKey = new { challenge = "abc" } }, expires_in = 300 };
        var handler = new FakeHttpMessageHandler()
            .On("/v1/client/locate", new FakeResponse(HttpStatusCode.OK, new { region = "TR", host = Tr }))
            .On(Tr + "/v1/client/sign_in", new FakeResponse(HttpStatusCode.OK, new { status = "mfa_required", mfa_token = "mfa_p", factors = new[] { "passkey" } }))
            .On(Tr + "/v1/client/sign_in/mfa/passkey", new FakeResponse(HttpStatusCode.OK, challenge))
            .On(Tr + "/v1/client/sign_in/mfa/passkey/verify", r => new FakeResponse(HttpStatusCode.OK,
                Str(r, "passkey_token") == "pkt_1" && Body(r).GetProperty("credential").GetProperty("id").GetString() == "cred" ? TrSession(7) : new { }))
            .On(Tr + "/v1/client/passkeys/register/start", new FakeResponse(HttpStatusCode.OK, challenge))
            .On(Tr + "/v1/client/passkeys/register/finish", new FakeResponse(HttpStatusCode.OK, passkey))
            .On(Tr + "/v1/client/passkeys", new FakeResponse(HttpStatusCode.OK, new { data = new[] { passkey } }))
            .On(Tr + "/v1/client/passkeys/pk_1", r => r.Method == "DELETE"
                ? new FakeResponse(HttpStatusCode.NoContent)
                : new FakeResponse(HttpStatusCode.OK, new { id = "pk_1", name = Str(r, "name"), backed_up = true, created_at = "x" }))
            .On(Eu + "/v1/client/sign_in/passkey", new FakeResponse(HttpStatusCode.OK, challenge))
            .On(Eu + "/v1/client/sign_in/passkey/verify", new FakeResponse(HttpStatusCode.OK, TrSession(8)));
        var fox = Client(handler);
        var credential = JsonDocument.Parse("""{"id":"cred","type":"public-key","response":{}}""").RootElement;

        var signIn = await fox.SignInAsync("a@b.com", "pw");
        Assert.Equal(new[] { "passkey" }, signIn.Factors);
        var mfa = await fox.StartPasskeyMfaAsync("mfa_p");
        Assert.Equal("abc", mfa.Options.GetProperty("publicKey").GetProperty("challenge").GetString());
        Assert.Equal("usr_tr_1", (await fox.FinishPasskeyMfaAsync("mfa_p", mfa.PasskeyToken, credential)).Id);

        var start = await fox.StartPasskeyRegistrationAsync();
        var created = await fox.FinishPasskeyRegistrationAsync(start.PasskeyToken, credential, "Laptop");
        Assert.Equal(("pk_1", true), (created.Id, created.BackedUp));
        Assert.Equal("Laptop", Str(Calls(handler, Tr + "/v1/client/passkeys/register/finish").Single(), "name"));
        Assert.Single(await fox.ListPasskeysAsync());
        Assert.Equal("Work", (await fox.RenamePasskeyAsync("pk_1", "Work")).Name);
        await fox.DeletePasskeyAsync("pk_1");
        Assert.Equal(new[] { "PATCH", "DELETE" }, Calls(handler, Tr + "/v1/client/passkeys/pk_1").Select(r => r.Method));
        Assert.All(handler.Requests.Where(r => r.Uri.AbsolutePath.StartsWith("/v1/client/passkeys")), r => Assert.Equal("Bearer at7", r.Headers["Authorization"]));

        await fox.SignOutAsync();
        var anon = await fox.StartPasskeySignInAsync();
        Assert.Equal("signed_in", (await fox.FinishPasskeySignInAsync(anon.PasskeyToken, credential)).Status);
        Assert.Equal("at8", await fox.GetTokenAsync());
    }

    [Fact]
    public async Task HostedPagesUseS256PkceCheckTheStateAndExchangeAtTheReturnedRegion()
    {
        var handler = new FakeHttpMessageHandler()
            .On(Tr + "/v1/client/hosted/token", r => new FakeResponse(HttpStatusCode.OK,
                Str(r, "code") == "hc_1" && Str(r, "code_verifier") == "verifier" && Str(r, "redirect_uri") == "https://app.example/cb" ? TrSession(9) : new { }));
        var fox = Client(handler);

        var pkce = FoxLoginClient.CreatePkce();
        Assert.Equal(43, pkce.CodeVerifier.Length);
        Assert.Equal(Base64Url.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(pkce.CodeVerifier))), pkce.CodeChallenge);
        Assert.NotEqual(pkce.CodeVerifier, FoxLoginClient.CreatePkce().CodeVerifier);

        var url = new Uri(fox.HostedSignInUrl("https://app.example/cb", "s1", pkce.CodeChallenge, "sign-up", "tr"));
        Assert.Equal(Eu + "/hosted/sign-up", url.GetLeftPart(UriPartial.Path));
        Assert.Equal(new Dictionary<string, string>
        {
            ["publishable_key"] = "pk_live_eu_x",
            ["redirect_uri"] = "https://app.example/cb",
            ["state"] = "s1",
            ["code_challenge"] = pkce.CodeChallenge,
            ["code_challenge_method"] = "S256",
            ["locale"] = "tr",
        }, Query(url));
        Assert.Equal("/hosted/sign-in", new Uri(fox.HostedSignInUrl("https://app.example/cb", "s1", "c")).AbsolutePath);
        Assert.Equal("invalid_field", Assert.Throws<FoxLoginError>(() => fox.HostedSignInUrl("https://app.example/cb", "s1", "c", "admin")).Code);
        Assert.Equal("invalid_state", Assert.Throws<FoxLoginError>(() => fox.HostedSignInUrl("https://app.example/cb", "", "c")).Code);

        Assert.Null(await fox.HandleHostedRedirectAsync("https://app.example/cb?x=1", "s1", "verifier", "https://app.example/cb"));
        var forged = await Assert.ThrowsAsync<FoxLoginError>(() =>
            fox.HandleHostedRedirectAsync("https://app.example/cb?code=hc_1&state=s2&fox_region=tr", "s1", "verifier", "https://app.example/cb"));
        Assert.Equal(("invalid_state", 400), (forged.Code, forged.Status));
        Assert.Empty(handler.Requests);

        var r = await fox.HandleHostedRedirectAsync("https://app.example/cb?code=hc_1&state=s1&fox_region=tr", "s1", "verifier", "https://app.example/cb");
        Assert.Equal("signed_in", r!.Status);
        Assert.Equal("at9", await fox.GetTokenAsync());

        var signOut = new Uri((await fox.HostedSignOutUrlAsync("https://app.example/", "s3"))!);
        Assert.Equal(Tr + "/hosted/sign-out", signOut.GetLeftPart(UriPartial.Path));
        Assert.Equal(("ses_tr_9", "s3"), (Query(signOut)["session_id"], Query(signOut)["state"]));
    }

    [Fact]
    public async Task OlderSessionsWithoutAnIdHaveNoHostedSignOutUrl()
    {
        var store = new MemorySessionStore();
        await store.SetAsync("foxlogin:pk_live_eu_x", JsonSerializer.Serialize(new
        {
            User = JsonSerializer.Deserialize<User>(JsonSerializer.Serialize(TrUser())),
            RefreshToken = "rt",
            AccessToken = "at",
            ExpiresAtUnixMs = DateTimeOffset.UtcNow.AddMinutes(10).ToUnixTimeMilliseconds(),
        }));
        var fox = new FoxLoginClient(new FoxLoginClientOptions { PublishableKey = "pk_live_eu_x", SessionStore = store, HttpClient = new FakeHttpMessageHandler().ToHttpClient() });
        await fox.ReadyAsync();
        Assert.NotNull(fox.User);
        Assert.Null(await fox.HostedSignOutUrlAsync("https://app.example/"));
    }

    [Fact]
    public async Task AppConfigCarriesTheNewSettings()
    {
        var handler = new FakeHttpMessageHandler().On("/v1/client/app", new FakeResponse(HttpStatusCode.OK, new
        {
            id = "app_1",
            name = "Anka",
            region = "EU",
            sign_in = new { password = true, email_code = false, magic_link = true },
            providers = new { google = new { enabled = true }, github = new { enabled = true } },
            sign_up = new { mode = "invitation_only" },
            password_reset = new { method = "link" },
            passkeys = new { enabled = true, rp_id = "app.example" },
        }));
        var config = await Client(handler).GetAppConfigAsync();
        Assert.True(config.SignIn.MagicLink);
        Assert.True(config.Providers.Github!.Enabled);
        Assert.Null(config.Providers.Apple);
        Assert.Equal(("invitation_only", "link", "app.example"), (config.SignUp!.Mode, config.PasswordReset!.Method, config.Passkeys!.RpId));
    }
}
