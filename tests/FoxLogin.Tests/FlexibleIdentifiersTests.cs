using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Text.Json;
using System.Threading.Tasks;
using FoxLogin;
using FoxLogin.Frontend;
using FoxLogin.Models;
using Xunit;

namespace FoxLogin.Tests;

/// <summary>Flexible sign-in identifiers: email, phone or username; requirements; identifier management; owner calls.</summary>
public class FlexibleIdentifiersTests
{
    private const string Eu = "https://eu.auth.foxlogin.app";
    private const string Tr = "https://tr.auth.foxlogin.app";

    private static JsonElement Body(CapturedRequest r) => JsonDocument.Parse(r.Body).RootElement;

    private static object PhoneUser() => new
    {
        id = "usr_tr_1",
        region = "TR",
        email = (string?)null,
        email_verified = false,
        phone = "+905321234567",
        phone_verified = true,
        username = "ayse_k",
        country = "TR",
        status = "active",
        labels = new Dictionary<string, string>(),
        profile = new Dictionary<string, string>(),
        created_at = "2026-12-13T00:00:00Z",
    };

    private static object Session(object user) => new
    {
        user,
        session_id = "ses_tr_1",
        access_token = "at1",
        refresh_token = "rt1",
        token_type = "Bearer",
        expires_in = 600,
    };

    private static object Requirements() => new
    {
        user = PhoneUser(),
        session_id = "ses_tr_2",
        access_token = "req_at",
        refresh_token = "rt2",
        token_type = "Bearer",
        expires_in = 600,
        status = "requirements",
        requirements = new[] { "data_required", "verification_required" },
        details = new { fields = new[] { "company" }, identifiers = new[] { "email" }, verify = (string?)null },
        requirements_token = "req_at",
    };

    private static object App(string? callingCode = "90") => new
    {
        id = "app_1",
        name = "Anka",
        region = "EU",
        sign_in = new { password = true, email_code = true, magic_link = false, username = true, sms = true },
        identifiers = new { email = "optional", phone = "optional", username = "optional", guest = true /* older servers; ignored */, default_calling_code = callingCode },
        user_fields = new
        {
            fields = new Dictionary<string, object> { ["email"] = new { mode = "on", editable = true } },
            custom = new[] { new { key = "company", label = "Company", type = "text", mode = "off", editable = true, off_since = "2026-11-01T00:00:00Z" } },
        },
    };

    private static FoxLoginClient Client(FakeHttpMessageHandler handler) => new(new FoxLoginClientOptions
    {
        PublishableKey = "pk_live_eu_x",
        HttpClient = handler.ToHttpClient(),
        RegionHosts = new Dictionary<string, string> { ["EU"] = Eu, ["TR"] = Tr },
    });

    private static FoxLoginAdminClient Admin(FakeHttpMessageHandler handler) =>
        new(new FoxLoginAdminClientOptions { SecretKey = "sk_live_tr_x", HttpClient = handler.ToHttpClient(), BaseUrl = "https://api.test" });

    [Theory]
    [InlineData("a@b.com", null, "email", "a@b.com")]
    [InlineData("+90 532 123 45 67", null, "phone", "+905321234567")]
    [InlineData("0532 123 45 67", "90", "phone", "+905321234567")]
    [InlineData("0090 532 1234567", "90", "phone", "+905321234567")]
    [InlineData("05321234567", null, "username", "05321234567")]
    [InlineData("ayse_k", "90", "username", "ayse_k")]
    [InlineData("12345", "90", "username", "12345")]
    public void IdentifierKindFollowsTheServerRule(string typed, string? code, string kind, string value)
    {
        Assert.Equal((kind, value), FoxLoginFrontend.IdentifierKind(typed, code));
    }

    [Fact]
    public async Task UserWithoutEmailAndAppIdentifiersParse()
    {
        var handler = new FakeHttpMessageHandler()
            .On("/v1/client/app", new FakeResponse(HttpStatusCode.OK, App()))
            .On("/v1/client/locate", new FakeResponse(HttpStatusCode.OK, new { region = "TR", host = Tr }))
            .On(Tr + "/v1/client/sign_in", new FakeResponse(HttpStatusCode.OK, Session(PhoneUser())));
        var client = Client(handler);

        var app = await client.GetAppConfigAsync();
        Assert.Equal("optional", app.Identifiers!.Phone);
        Assert.Equal("90", app.Identifiers.DefaultCallingCode);
        Assert.Equal("optional", app.UserFields.Fields["email"].Normalized);
        Assert.Equal("2026-11-01T00:00:00Z", app.UserFields.Custom[0].OffSince);

        var result = await client.SignInWithIdentifierAsync("0532 123 45 67", "pw");
        Assert.Null(result.User!.Email);
        Assert.Equal("+905321234567", result.User.Phone);
        Assert.True(result.User.PhoneVerified);
        Assert.Equal("ayse_k", result.User.Username);

        var locate = handler.Requests.Single(r => r.Uri.AbsolutePath == "/v1/client/locate");
        Assert.Equal("+905321234567", Body(locate).GetProperty("phone").GetString());
        var signIn = handler.Requests.Single(r => r.Uri.AbsolutePath == "/v1/client/sign_in");
        Assert.Equal("0532 123 45 67", Body(signIn).GetProperty("identifier").GetString());
    }

    [Fact]
    public async Task RequirementsOutcomeIsNotStoredAndCompletesWithTheToken()
    {
        var handler = new FakeHttpMessageHandler()
            .On("/v1/client/app", new FakeResponse(HttpStatusCode.OK, App()))
            .On("/v1/client/locate", new FakeResponse(HttpStatusCode.OK, new { region = "TR", host = Tr }))
            .On(Tr + "/v1/client/sign_in", new FakeResponse(HttpStatusCode.OK, Requirements()))
            .On(Tr + "/v1/client/profile", new FakeResponse(HttpStatusCode.OK, PhoneUser()))
            .On(Tr + "/v1/client/requirements/complete", new FakeResponse(HttpStatusCode.OK, Session(PhoneUser())));
        var client = Client(handler);

        var result = await client.SignInWithIdentifierAsync("+905321234567", "pw");
        Assert.True(result.IsRequirements);
        Assert.Equal(new[] { "data_required", "verification_required" }, result.Requirements);
        Assert.Equal("req_at", result.RequirementsToken);
        Assert.Equal(600, result.ExpiresIn);
        Assert.Equal("company", result.Details!.Fields!.Value[0].GetString());
        Assert.Null(client.User);
        Assert.Null(await client.GetTokenAsync());

        await client.UpdateRequirementsProfileAsync(result.RequirementsToken!, profile: new Dictionary<string, object?> { ["company"] = "Anka" });
        var patch = handler.Requests.Single(r => r.Method == "PATCH");
        Assert.Equal(Tr + "/v1/client/profile", patch.Uri.GetLeftPart(UriPartial.Path));
        Assert.Equal("Bearer req_at", patch.Headers["Authorization"]);
        Assert.Null(client.User);

        var done = await client.CompleteRequirementsAsync(result.RequirementsToken!);
        Assert.Equal(SignInResult.SignedInStatus, done.Status);
        var complete = handler.Requests.Single(r => r.Uri.AbsolutePath == "/v1/client/requirements/complete");
        Assert.Equal("Bearer req_at", complete.Headers["Authorization"]);
        Assert.Equal("at1", await client.GetTokenAsync());
    }

    [Fact]
    public async Task CompleteRequirementsStillPendingThrows()
    {
        var handler = new FakeHttpMessageHandler()
            .On("/v1/client/requirements/complete", new FakeResponse((HttpStatusCode)403,
                new { error = new { code = "requirements_pending", message = "no", details = new { requirements = new[] { "data_required" } } } }));
        var error = await Assert.ThrowsAsync<FoxLoginError>(() => Client(handler).CompleteRequirementsAsync("req_at"));
        Assert.Equal((403, FoxLoginErrorCodes.RequirementsPending), (error.Status, error.Code));
    }

    [Fact]
    public async Task PhoneSignUpSendsTheCodeAndVerifiesWithTheIdentifier()
    {
        var handler = new FakeHttpMessageHandler()
            .On("/v1/client/app", new FakeResponse(HttpStatusCode.OK, App()))
            .On(Tr + "/v1/client/sign_up", new FakeResponse(HttpStatusCode.Accepted, new { status = "verification_sent", channel = "phone" }))
            .On(Tr + "/v1/client/sign_up/verify", new FakeResponse(HttpStatusCode.OK, Session(PhoneUser())));
        var client = Client(handler);

        var sent = await client.SignUpAsync(new SignUpRequest { Phone = "+90 532 123 45 67", Password = "pw", Country = "TR" });
        Assert.True(sent.IsVerificationSent);
        Assert.Equal("phone", sent.Channel);
        var body = Body(handler.Requests.Single(r => r.Uri.AbsolutePath == "/v1/client/sign_up"));
        Assert.Equal("+905321234567", body.GetProperty("phone").GetString());
        Assert.False(body.TryGetProperty("email", out _));
        Assert.False(body.TryGetProperty("labels", out _));

        var signedIn = await client.VerifySignUpWithIdentifierAsync("+905321234567", "123456");
        Assert.Equal("usr_tr_1", signedIn.User!.Id);
        Assert.DoesNotContain(handler.Requests, r => r.Uri.AbsolutePath == "/v1/client/locate");
        var verify = handler.Requests.Single(r => r.Uri.AbsolutePath == "/v1/client/sign_up/verify");
        Assert.Equal(Tr + "/v1/client/sign_up/verify", verify.Uri.GetLeftPart(UriPartial.Path));
        Assert.Equal("+905321234567", Body(verify).GetProperty("identifier").GetString());
    }

    [Fact]
    public async Task UsernameOnlySignUpSignsInAtOnce()
    {
        var handler = new FakeHttpMessageHandler()
            .On("/v1/client/app", new FakeResponse(HttpStatusCode.OK, App()))
            .On(Tr + "/v1/client/sign_up", new FakeResponse(HttpStatusCode.OK, Session(PhoneUser())));
        var client = Client(handler);

        var result = await client.SignUpAsync(new SignUpRequest { Username = "ayse_k", Password = "pw", Country = "TR" });
        Assert.False(result.IsVerificationSent);
        Assert.Equal(SignInResult.SignedInStatus, result.Status);
        Assert.Equal("usr_tr_1", client.User!.Id);
    }

    [Fact]
    public async Task SignUpWithoutIdentifierOrWithBadPhoneFailsLocally()
    {
        var client = Client(new FakeHttpMessageHandler());
        var none = await Assert.ThrowsAsync<FoxLoginError>(() => client.SignUpAsync(new SignUpRequest { Password = "pw", Country = "TR" }));
        Assert.Equal((0, FoxLoginErrorCodes.MissingIdentifier), (none.Status, none.Code));
        var phone = await Assert.ThrowsAsync<FoxLoginError>(() => client.SignUpAsync(new SignUpRequest { Phone = "0532", Country = "TR" }));
        Assert.Equal(FoxLoginErrorCodes.InvalidPhone, phone.Code);
    }

    [Fact]
    public async Task SignInCodeByIdentifier()
    {
        var handler = new FakeHttpMessageHandler()
            .On("/v1/client/app", new FakeResponse(HttpStatusCode.OK, App()))
            .On("/v1/client/locate", new FakeResponse(HttpStatusCode.OK, new { region = "TR", host = Tr }))
            .On(Tr + "/v1/client/sign_in/code", new FakeResponse(HttpStatusCode.Accepted, new { status = "code_sent" }))
            .On(Tr + "/v1/client/sign_in/code/verify", new FakeResponse(HttpStatusCode.OK, Session(PhoneUser())));
        var client = Client(handler);

        Assert.Equal("code_sent", (await client.SendSignInCodeToIdentifierAsync("ayse_k")).Status);
        await client.VerifySignInCodeAsync("ayse_k", "123456");
        var locate = handler.Requests.Where(r => r.Uri.AbsolutePath == "/v1/client/locate").ToList();
        Assert.Single(locate);
        Assert.Equal("ayse_k", Body(locate[0]).GetProperty("username").GetString());
        var verify = handler.Requests.Single(r => r.Uri.AbsolutePath == "/v1/client/sign_in/code/verify");
        Assert.Equal("123456", Body(verify).GetProperty("code").GetString());
        Assert.Equal("ayse_k", Body(verify).GetProperty("identifier").GetString());
    }

    [Fact]
    public async Task PasswordResetByIdentifierSendsIdentifier()
    {
        var handler = new FakeHttpMessageHandler()
            .On("/v1/client/app", new FakeResponse(HttpStatusCode.OK, App()))
            .On("/v1/client/locate", new FakeResponse(HttpStatusCode.OK, new { region = "TR", host = Tr }))
            .On(Tr + "/v1/client/password_reset", new FakeResponse(HttpStatusCode.Accepted, new { status = "code_sent" }))
            .On(Tr + "/v1/client/password_reset/confirm", new FakeResponse(HttpStatusCode.OK, Session(PhoneUser())));
        var client = Client(handler);

        await client.StartPasswordResetWithIdentifierAsync("+905321234567");
        await client.ConfirmPasswordResetWithIdentifierAsync("+905321234567", "123456", "new-pw");
        var confirm = Body(handler.Requests.Single(r => r.Uri.AbsolutePath == "/v1/client/password_reset/confirm"));
        Assert.Equal("+905321234567", confirm.GetProperty("identifier").GetString());
        Assert.False(confirm.TryGetProperty("email", out _));
    }

    [Fact]
    public async Task IdentifierChangeFlow()
    {
        var change = new
        {
            id = "chg_1",
            action = "add",
            kind = "email",
            steps = new[] { new { step = "factor", done = false }, new { step = "new_code", done = false } },
            factors = new[] { "totp", "recovery_code" },
            expires_at = "2026-12-13T01:00:00Z",
        };
        var handler = new FakeHttpMessageHandler()
            .On("/v1/client/app", new FakeResponse(HttpStatusCode.OK, App()))
            .On("/v1/client/locate", new FakeResponse(HttpStatusCode.OK, new { region = "TR", host = Tr }))
            .On(Tr + "/v1/client/sign_in", new FakeResponse(HttpStatusCode.OK, Session(PhoneUser())))
            .On(Tr + "/v1/client/identifiers", new FakeResponse(HttpStatusCode.OK, new
            {
                identifiers = new[] { new { id = "idn_1", kind = "phone", value = "+905321234567", verified = true, verified_at = "2026-12-13T00:00:00Z", primary = true, source = "user", state = "active" } },
                factors = new { totp = true, passkey = false, recovery_codes = true },
                frozen = false,
            }))
            .On(Tr + "/v1/client/identifiers/changes", new FakeResponse(HttpStatusCode.Created, new { change }))
            .On(Tr + "/v1/client/identifiers/changes/chg_1/factor", new FakeResponse(HttpStatusCode.OK, new { change }))
            .On(Tr + "/v1/client/identifiers/changes/chg_1/confirm", new FakeResponse(HttpStatusCode.OK, new
            {
                user = new { id = "usr_tr_1", region = "TR", email = "a@b.com", email_verified = true, country = "TR", status = "active", labels = new { }, created_at = "2026-12-13T00:00:00Z" },
                identifiers = Array.Empty<object>(),
            }));
        var client = Client(handler);
        await client.SignInWithIdentifierAsync("+905321234567", "pw");

        var list = await client.ListIdentifiersAsync();
        Assert.Equal("phone", list.Identifiers[0].Kind);
        Assert.True(list.Identifiers[0].Primary);
        Assert.True(list.Factors.Totp);

        var started = await client.StartIdentifierChangeAsync(new IdentifierChangeRequest { Action = "add", Kind = "email", Value = "a@b.com" });
        Assert.Equal("chg_1", started.Id);
        Assert.Equal(new[] { "factor", "new_code" }, started.Steps.Select(s => s.Step));
        var create = Body(handler.Requests.Single(r => r.Uri.AbsolutePath == "/v1/client/identifiers/changes"));
        Assert.Equal("add", create.GetProperty("action").GetString());
        Assert.Equal("a@b.com", create.GetProperty("value").GetString());
        Assert.False(create.TryGetProperty("identifier_id", out _));

        await client.SubmitFactorAsync("chg_1", new StrongFactor { Totp = "222222" });
        var factor = handler.Requests.Single(r => r.Uri.AbsolutePath.EndsWith("/factor", StringComparison.Ordinal));
        Assert.Equal("222222", Body(factor).GetProperty("totp").GetString());
        Assert.Equal("Bearer at1", factor.Headers["Authorization"]);

        var result = await client.ConfirmIdentifierChangeAsync("chg_1", "333333");
        Assert.Equal("a@b.com", result.User!.Email);
        Assert.Equal("a@b.com", client.User!.Email);
    }

    [Fact]
    public async Task LegacyChangeStillTakesTheOldCode()
    {
        var change = new
        {
            id = "chg_1",
            action = "change",
            kind = "email",
            steps = new[] { new { step = "old_code", done = true }, new { step = "factor", done = false }, new { step = "new_code", done = false } },
        };
        var handler = new FakeHttpMessageHandler()
            .On("/v1/client/identifiers/changes/chg_1/old_code", new FakeResponse(HttpStatusCode.OK, new { change }));
#pragma warning disable CS0618 // SubmitOldCodeAsync is obsolete; legacy changes still use it
        var after = await Client(handler).SubmitOldCodeAsync("chg_1", "111111", requirementsToken: "req_at");
#pragma warning restore CS0618
        Assert.Equal("111111", Body(handler.Requests.Single()).GetProperty("code").GetString());
        Assert.True(after!.Steps[0].Done);
    }

    [Fact]
    public async Task ProfileUpdateOfAnIdentifierNeedsTheTwoFactorChange()
    {
        var handler = new FakeHttpMessageHandler()
            .On("/v1/client/profile", new FakeResponse(HttpStatusCode.Conflict, new
            {
                error = new
                {
                    code = "identifier_change_2fa_required",
                    message = "change identifiers with a strong factor",
                    details = new { field = "phone", factors = new[] { "totp" }, steps = new[] { "factor", "new_code" } },
                },
            }));
        var error = await Assert.ThrowsAsync<FoxLoginError>(() => Client(handler).UpdateRequirementsProfileAsync("req_at", "Ada",
            new Dictionary<string, object?> { ["phone"] = "+905329999999" }));
        Assert.Equal((409, FoxLoginErrorCodes.IdentifierChange2faRequired), (error.Status, error.Code));
        Assert.Equal("phone", error.Details["field"]?.ToString());
        Assert.True(error.Details.ContainsKey("steps"));
    }

    [Fact]
    public async Task StrongFactorRequiredCarriesFactors()
    {
        var handler = new FakeHttpMessageHandler()
            .On("/v1/client/identifiers/changes", new FakeResponse(HttpStatusCode.Forbidden,
                new { error = new { code = "strong_factor_required", message = "enable an authenticator app or a passkey first", details = new { factors = new[] { "totp", "passkey" } } } }));
        var client = Client(handler);
        var error = await Assert.ThrowsAsync<FoxLoginError>(() =>
            client.StartIdentifierChangeAsync(new IdentifierChangeRequest { Action = "add", Kind = "email", Value = "a@b.com" }, requirementsToken: "req_at"));
        Assert.Equal((403, FoxLoginErrorCodes.StrongFactorRequired), (error.Status, error.Code));
        Assert.True(error.Details.ContainsKey("factors"));
        Assert.Equal("Bearer req_at", handler.Requests.Single().Headers["Authorization"]);
    }

    [Fact]
    public async Task ServerCreateUserWithPhoneAndUsernameOnly()
    {
        var handler = new FakeHttpMessageHandler()
            .On("/v1/applications/app_1/users", new FakeResponse(HttpStatusCode.Created, PhoneUser()));
        var user = await Admin(handler).CreateUserAsync("app_1", new CreateUserRequest { Phone = "+905321234567", Username = "ayse_k", PhoneVerified = true, Country = "TR" });
        Assert.Null(user.Email);
        var body = Body(handler.Requests.Single());
        Assert.False(body.TryGetProperty("email", out _));
        Assert.Equal("+905321234567", body.GetProperty("phone").GetString());
        Assert.Equal("ayse_k", body.GetProperty("username").GetString());
        Assert.True(body.GetProperty("phone_verified").GetBoolean());
    }

    [Fact]
    public async Task ServerCreateUserWithUsernamePasswordAndCountryOnly()
    {
        // A guest: your server creates a username account (no email, no phone).
        var handler = new FakeHttpMessageHandler()
            .On("/v1/applications/app_1/users", new FakeResponse(HttpStatusCode.Created, PhoneUser()));
        await Admin(handler).CreateUserAsync("app_1", new CreateUserRequest { Username = "guest-7f3k", Password = "s3cret!pass", Country = "TR" });
        var body = Body(handler.Requests.Single());
        Assert.Equal("guest-7f3k", body.GetProperty("username").GetString());
        Assert.Equal("s3cret!pass", body.GetProperty("password").GetString());
        Assert.Equal("TR", body.GetProperty("country").GetString());
        Assert.False(body.TryGetProperty("email", out _));
        Assert.False(body.TryGetProperty("phone", out _));
        Assert.False(body.TryGetProperty("phone_verified", out _));
    }

    [Fact]
    public async Task ServerListUsersSendsVerifiedFilters()
    {
        var handler = new FakeHttpMessageHandler()
            .On("/v1/applications/app_1/users", new FakeResponse(HttpStatusCode.OK, new { data = new[] { PhoneUser() }, has_more = true, next_cursor = "c2" }));
        var page = await Admin(handler).ListUsersAsync("app_1", new ListUsersQuery { EmailVerified = false, PhoneVerified = false, Labels = new[] { "store:a", "role:b" }, Limit = 10 });
        Assert.True(page.HasMore);
        Assert.Equal("c2", page.NextCursor);
        Assert.Null(page.Data[0].Email);
        var query = handler.Requests.Single().Uri.Query;
        Assert.Contains("email_verified=false", query);
        Assert.Contains("phone_verified=false", query);
        Assert.Contains("label=store%3Aa", query);
        Assert.Contains("label=role%3Ab", query);
        Assert.Contains("limit=10", query);
    }

    [Fact]
    public async Task ServerSetLabels()
    {
        var handler = new FakeHttpMessageHandler()
            .On("/v1/applications/app_1/users/usr_tr_1/labels", new FakeResponse(HttpStatusCode.OK, new { plan = "pro" }));
        var labels = await Admin(handler).SetLabelsAsync("app_1", "usr_tr_1", new Labels { ["plan"] = "pro" });
        Assert.True(labels["plan"].Contains("pro"));
        var request = handler.Requests.Single();
        Assert.Equal("PUT", request.Method);
        Assert.Equal("pro", Body(request).GetProperty("plan").GetString());
    }

    [Fact]
    public async Task ServerOwnerIdentifierCallsAndApprovalRequests()
    {
        var handler = new FakeHttpMessageHandler()
            .On("/v1/applications/app_1/users/usr_tr_1/identifiers", r => r.Method == "GET"
                ? new FakeResponse(HttpStatusCode.OK, new { identifiers = new[] { new { id = "idn_1", kind = "username", value = "ayse_k", verified = false, primary = true, source = "owner", state = "active" } } })
                : new FakeResponse(HttpStatusCode.Accepted, new { status = "approval_requested", request = new { id = "apr_1" } }))
            .On("/v1/applications/app_1/users/usr_tr_1/identifiers/idn_1", new FakeResponse(HttpStatusCode.Locked, new { error = new { code = "identifiers_frozen", message = "frozen" } }))
            .On("/v1/applications/app_1/users/usr_tr_1/unfreeze", new FakeResponse(HttpStatusCode.OK, new { user = PhoneUser() }));
        var admin = Admin(handler);

        var ids = await admin.ListUserIdentifiersAsync("app_1", "usr_tr_1");
        Assert.Equal("owner", ids.Single().Source);

        var added = await admin.AddUserIdentifierAsync("app_1", "usr_tr_1", new AddIdentifierRequest { Kind = "email", Value = "a@b.com" });
        Assert.True(added.IsApprovalRequested);
        Assert.Equal("apr_1", added.Request!.Value.GetProperty("id").GetString());

        var frozen = await Assert.ThrowsAsync<FoxLoginError>(() => admin.DeleteUserIdentifierAsync("app_1", "usr_tr_1", "idn_1"));
        Assert.Equal((423, FoxLoginErrorCodes.IdentifiersFrozen), (frozen.Status, frozen.Code));

        var unfrozen = await admin.UnfreezeUserAsync("app_1", "usr_tr_1");
        Assert.Equal("usr_tr_1", unfrozen.User!.Id);
    }

    [Fact]
    public async Task ServerVerifyLink()
    {
        var handler = new FakeHttpMessageHandler()
            .On("/v1/links/verify", r => Body(r).GetProperty("token").GetString() == "good"
                ? new FakeResponse(HttpStatusCode.OK, new { valid = true, user_id = "usr_tr_1", identifier = new { kind = "email", value = "a@b.com" } })
                : new FakeResponse(HttpStatusCode.Gone, new { error = new { code = "link_stale", message = "stale" } }));
        var admin = Admin(handler);

        var ok = await admin.VerifyLinkAsync("good", new LinkExpectations { ExpectEmail = "a@b.com", ExpectUserId = "usr_tr_1" });
        Assert.True(ok.Valid);
        Assert.Equal("usr_tr_1", ok.UserId);
        var body = Body(handler.Requests[0]);
        Assert.Equal("a@b.com", body.GetProperty("expect_email").GetString());
        Assert.Equal("usr_tr_1", body.GetProperty("expect_user_id").GetString());

        var stale = await Assert.ThrowsAsync<FoxLoginError>(() => admin.VerifyLinkAsync("old"));
        Assert.Equal((410, FoxLoginErrorCodes.LinkStale), (stale.Status, stale.Code));
        Assert.False(Body(handler.Requests[1]).TryGetProperty("expect_email", out _));
    }
}
