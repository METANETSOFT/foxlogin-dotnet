using System;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using Xunit;

namespace FoxLogin.Tests;

public class SocialPkceTests
{
    private static string Param(string url, string name) =>
        new Uri(url).Query.TrimStart('?').Split('&').Select(p => p.Split('=', 2))
            .Where(p => p[0] == name).Select(p => Uri.UnescapeDataString(p[1])).SingleOrDefault() ?? "";

    private static string S256(string verifier) =>
        Convert.ToBase64String(SHA256.HashData(Encoding.ASCII.GetBytes(verifier))).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static (FoxLoginClient Fox, FakeHttpMessageHandler Handler) Client()
    {
        var handler = new FakeHttpMessageHandler()
            .On("/v1/client/oauth/token", new FakeResponse(System.Net.HttpStatusCode.OK, Fixtures.Session(1)));
        return (new FoxLoginClient(new FoxLoginClientOptions { PublishableKey = "pk_live_eu_x", HttpClient = handler.ToHttpClient() }), handler);
    }

    private static JsonElement Body(FakeHttpMessageHandler handler) =>
        JsonDocument.Parse(handler.Requests.Last(r => r.Uri.AbsolutePath == "/v1/client/oauth/token").Body).RootElement;

    [Fact]
    public async Task KeptStateAndVerifierAreSentCheckedAndClearedAfterSuccess()
    {
        var (fox, handler) = Client();
        var url = fox.GoogleSignInUrl("https://a.example/cb");
        var state = Param(url, "state");
        Assert.Equal(43, state.Length);
        Assert.Equal("S256", Param(url, "code_challenge_method"));
        var second = fox.OAuthSignInUrl("github", "https://a.example/cb");
        Assert.Equal(state, Param(second, "state"));
        Assert.Equal(Param(url, "code_challenge"), Param(second, "code_challenge"));

        await fox.HandleRedirectAsync($"https://a.example/cb?fox_code=c1&state={state}");
        Assert.Equal(Param(url, "code_challenge"), S256(Body(handler).GetProperty("code_verifier").GetString()!));

        var replay = await Assert.ThrowsAsync<FoxLoginError>(() => fox.HandleRedirectAsync($"https://a.example/cb?fox_code=c1&state={state}"));
        Assert.Equal("invalid_state", replay.Code);
        Assert.Single(handler.Requests, r => r.Uri.AbsolutePath == "/v1/client/oauth/token");
    }

    [Theory]
    [InlineData("fox_code=attacker")]
    [InlineData("fox_code=attacker&state=guess")]
    [InlineData("fox_code=attacker&fox_status=social_link_ready")]
    [InlineData("fox_status=country_required&fox_ticket=t")]
    public async Task AReturnThatCannotBeCheckedIsRefusedWithoutARequest(string query)
    {
        var (fox, handler) = Client();
        var none = await Assert.ThrowsAsync<FoxLoginError>(() => fox.HandleRedirectAsync("https://a.example/cb?" + query));
        Assert.Equal("invalid_state", none.Code);
        fox.GoogleSignInUrl("https://a.example/cb");
        var other = await Assert.ThrowsAsync<FoxLoginError>(() => fox.HandleRedirectAsync("https://a.example/cb?" + query));
        Assert.Equal("invalid_state", other.Code);
        Assert.Empty(handler.Requests);
    }

    [Fact]
    public async Task AProviderErrorWithoutAnyStateIsReportedAsItIs()
    {
        var (fox, _) = Client();
        var error = await Assert.ThrowsAsync<FoxLoginError>(() => fox.HandleRedirectAsync("https://a.example/cb?fox_error=access_denied"));
        Assert.Equal("access_denied", error.Code);
    }

    [Fact]
    public async Task ABackendKeepsItsOwnPairAndNothingIsStored()
    {
        var (fox, handler) = Client();
        var pkce = FoxLoginClient.CreatePkce();
        var url = fox.OAuthSignInUrl("github", "https://a.example/cb", "s1", null, pkce.CodeChallenge);
        Assert.Equal("s1", Param(url, "state"));
        Assert.Equal(pkce.CodeChallenge, Param(url, "code_challenge"));
        var nothingKept = await Assert.ThrowsAsync<FoxLoginError>(() => fox.HandleRedirectAsync("https://a.example/cb?fox_code=c1&state=s1"));
        Assert.Equal("invalid_state", nothingKept.Code);

        await fox.HandleRedirectAsync("https://a.example/cb?fox_code=c1&state=s1", "s1", pkce.CodeVerifier);
        Assert.Equal(pkce.CodeVerifier, Body(handler).GetProperty("code_verifier").GetString());

        Assert.Throws<FoxLoginError>(() => fox.GoogleSignInUrl("https://a.example/cb", null, null, pkce.CodeChallenge));
    }
}
