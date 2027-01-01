using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Reflection;
using System.Text.Json;
using System.Threading.Tasks;
using FoxLogin;
using FoxLogin.Frontend;
using FoxLogin.Frontend.MagicLink;
using FoxLogin.Frontend.Passkeys;
using FoxLogin.Frontend.Sms;
using FoxLogin.Frontend.Social;
using FoxLogin.Models;
using FoxLogin.Server;
using Xunit;

namespace FoxLogin.Tests;

/// <summary>The frontend / server split: FoxLogin.Frontend (core), FoxLogin.Frontend.&lt;Feature&gt;, FoxLogin.Server.</summary>
public class SplitTests
{
    private const string Eu = "https://eu.auth.foxlogin.app";
    private const string Tr = "https://tr.auth.foxlogin.app";

    private static readonly string[] FeatureMethods =
    {
        "StartPasskeyRegistrationAsync", "OAuthSignInUrl", "GoogleSignInUrl", "HandleRedirectAsync", "SendMagicLinkAsync",
        "SignInWithMagicLinkAsync", "SignInWithMagicLinkCodeAsync",
        "SetupTotpAsync", "StepUpAsync", "SendSmsCodeAsync", "HostedSignInUrl", "AcceptInvitationAsync", "LookupInvitationAsync",
    };

    private static FoxLoginClientOptions Options(FakeHttpMessageHandler handler) => new()
    {
        PublishableKey = "pk_live_eu_x",
        HttpClient = handler.ToHttpClient(),
        RegionHosts = new Dictionary<string, string> { ["EU"] = Eu, ["TR"] = Tr },
    };

    private static object TrSession() => new
    {
        user = new { id = "usr_tr_1", region = "TR", email = "a@b.com", email_verified = true, country = "TR", status = "active", labels = new { }, created_at = "2026-12-10T00:00:00Z" },
        session_id = "ses_tr_1",
        access_token = "at1",
        refresh_token = "rt1",
        token_type = "Bearer",
        expires_in = 600,
    };

    [Fact]
    public void TheFrontendCoreHasNoFeatureMethods()
    {
        var core = typeof(FoxLoginFrontend);
        Assert.Equal("FoxLogin.Frontend", core.Namespace);
        foreach (var m in new[] { "SignInAsync", "SignUpAsync", "StartSignUpAsync", "SignInWithCodeAsync", "StartPasswordResetAsync", "VerifyMfaAsync", "GetTokenAsync", "RefreshAsync", "GetProfileAsync", "SignOutAsync", "CheckAvailabilityAsync", "CheckIpAsync", "RequestAsync", "GetAppConfigAsync" })
        {
            Assert.Contains(core.GetMethods(BindingFlags.Public | BindingFlags.Instance), x => x.Name == m);
        }
        foreach (var m in FeatureMethods)
        {
            Assert.DoesNotContain(core.GetMethods(BindingFlags.Public | BindingFlags.Instance), x => x.Name == m);
        }
    }

    [Fact]
    public void FeatureUnitsAreExtensionMethodsInTheirOwnNamespaces()
    {
        var units = typeof(FoxLoginFrontend).Assembly.GetExportedTypes()
            .Where(t => t.Namespace?.StartsWith("FoxLogin.Frontend.", StringComparison.Ordinal) == true)
            .ToDictionary(t => t.Namespace!, t => t.Name);
        Assert.Equal(new Dictionary<string, string>
        {
            ["FoxLogin.Frontend.Social"] = "FoxLoginSocial",
            ["FoxLogin.Frontend.MagicLink"] = "FoxLoginMagicLink",
            ["FoxLogin.Frontend.Passkeys"] = "FoxLoginPasskeys",
            ["FoxLogin.Frontend.Mfa"] = "FoxLoginMfa",
            ["FoxLogin.Frontend.Sms"] = "FoxLoginSms",
            ["FoxLogin.Frontend.Hosted"] = "FoxLoginHosted",
            ["FoxLogin.Frontend.Invitations"] = "FoxLoginInvitations",
            ["FoxLogin.Frontend.Identifiers"] = "FoxLoginIdentifiers",
        }, units);
        foreach (var type in typeof(FoxLoginSocial).Assembly.GetExportedTypes().Where(t => units.ContainsValue(t.Name)))
        {
            foreach (var m in type.GetMethods(BindingFlags.Public | BindingFlags.Static).Where(m => m.Name != "CreatePkce"))
            {
                Assert.True(m.IsDefined(typeof(System.Runtime.CompilerServices.ExtensionAttribute)), type.Name + "." + m.Name);
                Assert.Equal(typeof(FoxLoginFrontend), m.GetParameters()[0].ParameterType);
            }
        }
    }

    [Fact]
    public void TheAllInOneClientIsTheFrontendWithEveryFeature()
    {
        Assert.True(typeof(FoxLoginClient).IsSubclassOf(typeof(FoxLoginFrontend)));
        foreach (var m in FeatureMethods.Append("HandleMagicLinkRedirectAsync").Append("FinishPasskeyMfaAsync"))
        {
            Assert.NotNull(typeof(FoxLoginClient).GetMethods(BindingFlags.Public | BindingFlags.Instance | BindingFlags.DeclaredOnly).FirstOrDefault(x => x.Name == m));
        }
        Assert.NotNull(typeof(FoxLoginClient).GetMethod("CreatePkce", BindingFlags.Public | BindingFlags.Static));
    }

    [Fact]
    public async Task FeatureUnitsWorkWithTheCoreClient()
    {
        var handler = new FakeHttpMessageHandler()
            .On("/v1/client/locate", new FakeResponse(HttpStatusCode.OK, new { region = "TR", host = Tr }))
            .On(Tr + "/v1/client/sign_in/sms", new FakeResponse(HttpStatusCode.OK, new { status = "code_sent" }))
            .On(Tr + "/v1/client/sign_in/sms/verify", new FakeResponse(HttpStatusCode.OK, TrSession()));
        var fox = new FoxLoginFrontend(Options(handler));

        Assert.Equal("code_sent", (await fox.SendSmsCodeAsync("+90 532 123 45 67")).Status);
        var sent = handler.Requests.Single(r => r.Uri.GetLeftPart(UriPartial.Path) == Tr + "/v1/client/sign_in/sms");
        Assert.Equal("+905321234567", JsonDocument.Parse(sent.Body).RootElement.GetProperty("phone").GetString());

        var signedOut = await Assert.ThrowsAsync<FoxLoginError>(() => fox.ListPasskeysAsync());
        Assert.Equal("signed_out", signedOut.Code);

        Assert.Equal("signed_in", (await fox.SignInWithSmsAsync("+905321234567", "123456")).Status);
        Assert.Equal("at1", await fox.GetTokenAsync());

        Assert.Equal(Eu + "/v1/oauth/github/start", new Uri(fox.OAuthSignInUrl("github", "https://app.example/cb")).GetLeftPart(UriPartial.Path));
    }

    [Fact]
    public async Task SocialRedirectIgnoresMagicLinksMagicLinkHandlesThemTheClientDoesBoth()
    {
        var handler = new FakeHttpMessageHandler()
            .On(Tr + "/v1/client/sign_in/magic_link/verify", new FakeResponse(HttpStatusCode.OK, TrSession()))
            .On(Tr + "/v1/client/oauth/token", new FakeResponse(HttpStatusCode.OK, TrSession()));
        var core = new FoxLoginFrontend(Options(handler));

        Assert.Null(await core.HandleRedirectAsync("https://app.example/cb?fox_magic=fml_1&fox_region=tr"));
        Assert.Null(await core.HandleMagicLinkRedirectAsync("https://app.example/cb?fox_code=c1&fox_region=tr"));
        Assert.Empty(handler.Requests);

        Assert.Equal("signed_in", (await core.HandleMagicLinkRedirectAsync("https://app.example/cb?fox_magic=fml_1&fox_region=tr"))!.Status);
        Assert.Equal("signed_in", (await core.HandleRedirectAsync("https://app.example/cb?fox_code=c1&fox_region=tr&state=s1", "s1"))!.Status);

        var full = new FoxLoginClient(Options(handler));
        Assert.Equal("signed_in", (await full.HandleRedirectAsync("https://app.example/cb?fox_magic=fml_1&fox_region=tr", "other-browser"))!.Status);
        Assert.Equal("signed_in", (await full.HandleRedirectAsync("https://app.example/cb?fox_code=c1&fox_region=tr&state=s1", "s1"))!.Status);
        Assert.Equal(2, handler.Requests.Count(r => r.Uri.AbsolutePath == "/v1/client/sign_in/magic_link/verify"));
        Assert.Equal(2, handler.Requests.Count(r => r.Uri.AbsolutePath == "/v1/client/oauth/token"));
    }

    [Fact]
    public void FoxLoginServerIsTheManagementClient()
    {
        Assert.Equal("FoxLogin.Server", typeof(FoxLoginServer).Namespace);
        Assert.True(typeof(FoxLoginAdminClient).IsSubclassOf(typeof(FoxLoginServer)));
        FoxLoginServer server = new FoxLoginAdminClient(new FoxLoginAdminClientOptions { SecretKey = "sk_live_x" });
        Assert.IsAssignableFrom<FoxLoginServer>(server);
        Assert.NotNull(new FoxLoginServer(new FoxLoginAdminClientOptions { SecretKey = "sk_live_x" }));
        var bad = Assert.Throws<FoxLoginError>(() => new FoxLoginServer(new FoxLoginAdminClientOptions { SecretKey = "pk_live_eu_x" }));
        Assert.Equal("invalid_api_key", bad.Code);
    }

    [Fact]
    public async Task FoxLoginTokensVerifiesLikeTheVerifier()
    {
        var e = await Assert.ThrowsAsync<FoxLoginError>(() => FoxLoginTokens.VerifyAsync("not-a-jwt"));
        Assert.Equal("invalid_token", e.Code);
    }
}
