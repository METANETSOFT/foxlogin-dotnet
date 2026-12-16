using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using FoxLogin;
using FoxLogin.AspNetCore;
using FoxLogin.Models;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using NSec.Cryptography;
using Xunit;

namespace FoxLogin.AspNetCore.Tests;

public sealed class FoxLoginAspNetCoreTests : IAsyncLifetime
{
    private const string Kid = "eu-v1";
    private readonly Key _key = Key.Create(SignatureAlgorithm.Ed25519);
    private WebApplication _app = null!;
    private HttpClient _client = null!;

    public async Task InitializeAsync()
    {
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Services.AddFoxLogin(o =>
        {
            o.ApplicationId = "app_1";
            o.Keys = new Dictionary<string, PublicKey> { [Kid] = _key.PublicKey };
        });
        builder.Services.AddAuthorization(o =>
            o.AddPolicy("admins", p => p.AddAuthenticationSchemes(FoxLoginDefaults.AuthenticationScheme).RequireRole("admin")));

        _app = builder.Build();
        _app.UseAuthentication();
        _app.UseAuthorization();
        _app.UseWhen(c => c.Request.Path.StartsWithSegments("/branch"), b => b.UseFoxLoginRequired());

        _app.MapGet("/api/me", (HttpContext c) => c.GetFoxUser()!.Sub).RequireFoxLogin();
        _app.MapGet("/admin", (HttpContext c) => "admin " + c.GetFoxUser()!.Sub)
            .RequireFoxLogin(p => p.RequireFoxLabel("role", "admin"));
        _app.MapGet("/roles", () => "ok").RequireAuthorization("admins");
        _app.MapGet("/sensitive", () => "ok").RequireFoxLogin(p => p.RequireFreshFoxAuth(new FreshAuthOptions { Mfa = true }));
        _app.MapGet("/public", (HttpContext c) => $"signedIn={c.GetFoxUser() is not null}");
        _app.MapGet("/branch/me", (HttpContext c) => c.GetFoxUser()!.Sub);

        await _app.StartAsync();
        _client = _app.GetTestClient();
    }

    public async Task DisposeAsync()
    {
        _client.Dispose();
        await _app.DisposeAsync();
        _key.Dispose();
    }

    private static string B64(byte[] bytes) => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private string Token(string app = "app_1", object? labels = null, Dictionary<string, object>? extra = null)
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var payload = new Dictionary<string, object>
        {
            ["iss"] = FoxLoginTokenVerifier.Issuer,
            ["sub"] = "usr_1",
            ["rgn"] = "EU",
            ["app"] = app,
            ["aud"] = app,
            ["sid"] = "ses_1",
            ["labels"] = labels ?? new Dictionary<string, object>(),
            ["iat"] = now,
            ["exp"] = now + 600,
        };
        foreach (var (k, v) in extra ?? new()) payload[k] = v;
        var input = B64(JsonSerializer.SerializeToUtf8Bytes(new { alg = "EdDSA", kid = Kid, typ = "JWT" })) + "." + B64(JsonSerializer.SerializeToUtf8Bytes(payload));
        return input + "." + B64(SignatureAlgorithm.Ed25519.Sign(_key, Encoding.ASCII.GetBytes(input)));
    }

    private Task<HttpResponseMessage> Get(string path, string? token = null)
    {
        var req = new HttpRequestMessage(HttpMethod.Get, path);
        if (token is not null) req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return _client.SendAsync(req);
    }

    private static async Task<string> ErrorCode(HttpResponseMessage r)
    {
        using var doc = JsonDocument.Parse(await r.Content.ReadAsStringAsync());
        return doc.RootElement.GetProperty("error").GetProperty("code").GetString()!;
    }

    [Fact]
    public async Task ValidTokenAttachesTheUser()
    {
        var r = await Get("/api/me", Token());
        Assert.Equal(HttpStatusCode.OK, r.StatusCode);
        Assert.Equal("usr_1", await r.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task CookieIsReadWithoutHeader()
    {
        var req = new HttpRequestMessage(HttpMethod.Get, "/api/me");
        req.Headers.Add("Cookie", "foxlogin_token=" + Token());
        var r = await _client.SendAsync(req);
        Assert.Equal(HttpStatusCode.OK, r.StatusCode);
    }

    [Fact]
    public async Task MissingTokenIs401Json()
    {
        var r = await Get("/api/me");
        Assert.Equal(HttpStatusCode.Unauthorized, r.StatusCode);
        Assert.Equal("application/json", r.Content.Headers.ContentType?.MediaType);
        Assert.Equal("signed_out", await ErrorCode(r));
    }

    [Fact]
    public async Task InvalidTokenIs401()
    {
        var r = await Get("/api/me", "not.a.token");
        Assert.Equal(HttpStatusCode.Unauthorized, r.StatusCode);
        Assert.Equal("invalid_token", await ErrorCode(r));
    }

    [Fact]
    public async Task OtherApplicationsTokenIs401()
    {
        var r = await Get("/api/me", Token(app: "app_attacker", labels: new { role = "admin" }));
        Assert.Equal(HttpStatusCode.Unauthorized, r.StatusCode);
        Assert.Equal("wrong_application", await ErrorCode(r));
    }

    [Fact]
    public async Task RequirementsTokenIs403()
    {
        var r = await Get("/api/me", Token(extra: new() { ["req"] = new[] { "data_required" } }));
        Assert.Equal(HttpStatusCode.Forbidden, r.StatusCode);
        Assert.Equal("requirements_pending", await ErrorCode(r));
    }

    [Fact]
    public async Task LabelCheckIs403WithoutTheRole()
    {
        var staff = await Get("/admin", Token(labels: new { role = "staff" }));
        Assert.Equal(HttpStatusCode.Forbidden, staff.StatusCode);
        Assert.Equal("forbidden", await ErrorCode(staff));
        Assert.Equal(HttpStatusCode.Unauthorized, (await Get("/admin")).StatusCode);
        var admin = await Get("/admin", Token(labels: new { role = new[] { "staff", "admin" } }));
        Assert.Equal(HttpStatusCode.OK, admin.StatusCode);
        Assert.Equal("admin usr_1", await admin.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task RoleLabelMapsToRoles()
    {
        Assert.Equal(HttpStatusCode.Forbidden, (await Get("/roles", Token(labels: new { role = "staff" }))).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await Get("/roles", Token(labels: new { role = "admin" }))).StatusCode);
    }

    [Fact]
    public async Task FreshAuthIs403StepUp()
    {
        var r = await Get("/sensitive", Token());
        Assert.Equal(HttpStatusCode.Forbidden, r.StatusCode);
        Assert.Equal("step_up_required", await ErrorCode(r));
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var ok = await Get("/sensitive", Token(extra: new() { ["mfa"] = true, ["mfa_time"] = now, ["auth_time"] = now }));
        Assert.Equal(HttpStatusCode.OK, ok.StatusCode);
    }

    [Fact]
    public async Task PublicRouteGoesOn()
    {
        Assert.Equal("signedIn=False", await (await Get("/public")).Content.ReadAsStringAsync());
        Assert.Equal("signedIn=True", await (await Get("/public", Token())).Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task MiddlewareProtectsABranch()
    {
        var r = await Get("/branch/me");
        Assert.Equal(HttpStatusCode.Unauthorized, r.StatusCode);
        Assert.Equal("signed_out", await ErrorCode(r));
        Assert.Equal(HttpStatusCode.OK, (await Get("/branch/me", Token())).StatusCode);
    }

    [Fact]
    public void ApplicationIdIsRequired()
    {
        Assert.Throws<InvalidOperationException>(() => new FoxLoginAuthenticationOptions().Validate());
        new FoxLoginAuthenticationOptions { MultiApp = true }.Validate();
    }
}
