using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Text.Json;
using System.Threading.Tasks;
using FoxLogin;
using Xunit;

namespace FoxLogin.Tests;

/// <summary>Contract 0.10 management calls: users/batch, user passkeys, invitations, providers, token_alg.</summary>
public class FoxLoginAdminClientV010Tests
{
    private static JsonElement Body(CapturedRequest r) => JsonDocument.Parse(r.Body).RootElement;

    private static object Invitation(string status = "pending") => new
    {
        id = "inv_1",
        region = "TR",
        email = "n@b.com",
        country = "TR",
        labels = new Dictionary<string, string> { ["plan"] = "pro" },
        redirect_url = "https://app.example/join",
        inviter_name = "Mehmet",
        status,
        created_at = "2026-12-10T00:00:00Z",
        expires_at = "2026-12-17T00:00:00Z",
        sent_at = "2026-12-10T00:00:00Z",
        send_count = 1,
    };

    [Fact]
    public async Task BatchPasskeysInvitationsProvidersAndTokenAlg()
    {
        var provider = new { provider = "github", enabled = true, mode = "custom", client_id = "Iv1.abc", secret_set = true, status = "ready", redirect_url = "https://api.foxlogin.app/v1/oauth/github/callback" };
        var handler = new FakeHttpMessageHandler()
            .On("/v1/applications/app_1", new FakeResponse(HttpStatusCode.OK, new { id = "app_1", name = "Anka", region = "TR", publishable_key = "pk_live_tr_x", token_alg = "ML-DSA-44" }))
            .On("/v1/applications/app_1/users/batch", new FakeResponse(HttpStatusCode.OK, new { data = new[] { Fixtures.User() }, not_found = new[] { "usr_tr_9" }, regions_unavailable = new string[0], partial = false }))
            .On("/v1/applications/app_1/users/usr_1/passkeys", new FakeResponse(HttpStatusCode.OK, new { data = new[] { new { id = "pk_1", name = "Mac", backed_up = false, created_at = "x" } } }))
            .On("/v1/applications/app_1/users/usr_1/passkeys/pk_1", new FakeResponse(HttpStatusCode.NoContent))
            .On("/v1/applications/app_1/invitations", r => r.Method == "POST"
                ? new FakeResponse(HttpStatusCode.Created, Invitation())
                : new FakeResponse(HttpStatusCode.OK, new { data = new[] { Invitation() }, next_cursor = "c2", partial = false, regions_unavailable = new string[0], counts = new { pending = 1 } }))
            .On("/v1/applications/app_1/invitations/bulk", new FakeResponse(HttpStatusCode.OK, new
            {
                data = new object[]
                {
                    new { email = "a@b.com", status = "created", invitation = Invitation() },
                    new { email = "bad", status = "failed", error = new { code = "invalid_email", message = "no", details = new { field = "email" } } },
                },
                created = 1,
                failed = 1,
            }))
            .On("/v1/applications/app_1/invitations/inv_1", new FakeResponse(HttpStatusCode.OK, Invitation()))
            .On("/v1/applications/app_1/invitations/inv_1/revoke", new FakeResponse(HttpStatusCode.OK, Invitation("revoked")))
            .On("/v1/applications/app_1/invitations/inv_1/resend", new FakeResponse(HttpStatusCode.OK, Invitation()))
            .On("/v1/applications/app_1/providers", new FakeResponse(HttpStatusCode.OK, new { data = new[] { provider } }))
            .On("/v1/applications/app_1/providers/github", new FakeResponse(HttpStatusCode.OK, provider));
        var admin = new FoxLoginAdminClient(new FoxLoginAdminClientOptions { SecretKey = "sk_live_tr_x", HttpClient = handler.ToHttpClient(), BaseUrl = "https://api.test" });

        Assert.Equal("ML-DSA-44", (await admin.GetApplicationAsync("app_1")).TokenAlg);

        var batch = await admin.BatchUsersAsync("app_1", new[] { "usr_eu_1", "usr_tr_9" });
        Assert.Equal(("usr_eu_1", "usr_tr_9", false), (batch.Data.Single().Id, batch.NotFound.Single(), batch.Partial));
        Assert.Equal(new[] { "usr_eu_1", "usr_tr_9" }, Body(handler.Requests.Last()).GetProperty("ids").EnumerateArray().Select(e => e.GetString()));

        Assert.Equal("pk_1", (await admin.ListUserPasskeysAsync("app_1", "usr_1")).Single().Id);
        await admin.DeleteUserPasskeyAsync("app_1", "usr_1", "pk_1");
        Assert.Equal("DELETE", handler.Requests.Last().Method);

        var inv = await admin.CreateInvitationAsync("app_1", new CreateInvitationRequest
        {
            Email = "n@b.com",
            Country = "TR",
            RedirectUrl = "https://app.example/join",
            ExpiresInDays = 7,
            InviterName = "Mehmet",
        });
        Assert.Equal(("inv_1", "pending", 1), (inv.Id, inv.Status, inv.SendCount));
        var create = Body(handler.Requests.Last());
        Assert.Equal(("https://app.example/join", 7, "Mehmet"), (create.GetProperty("redirect_url").GetString(), create.GetProperty("expires_in_days").GetInt32(), create.GetProperty("inviter_name").GetString()));
        Assert.False(create.TryGetProperty("name", out _));

        var bulk = await admin.BulkInvitationsAsync("app_1", new BulkInvitationsRequest { Emails = new[] { "a@b.com", "bad" }, Country = "TR" });
        Assert.Equal((1, 1, "invalid_email"), (bulk.Created, bulk.Failed, bulk.Data[1].Error!.Code));
        Assert.Equal(2, Body(handler.Requests.Last()).GetProperty("emails").GetArrayLength());

        var list = await admin.ListInvitationsAsync("app_1", status: "pending", limit: 20, cursor: "c 1");
        Assert.Equal(("c2", 1), (list.NextCursor, list.Counts["pending"]));
        Assert.Equal("?status=pending&limit=20&cursor=c%201", handler.Requests.Last().Uri.Query);
        await admin.ListInvitationsAsync("app_1");
        Assert.Equal("", handler.Requests.Last().Uri.Query);

        Assert.Equal("inv_1", (await admin.GetInvitationAsync("app_1", "inv_1")).Id);
        Assert.Equal("revoked", (await admin.RevokeInvitationAsync("app_1", "inv_1")).Status);
        await admin.ResendInvitationAsync("app_1", "inv_1");
        Assert.Equal("POST", handler.Requests.Last().Method);

        Assert.Equal("github", (await admin.ListProvidersAsync("app_1")).Single().Provider);
        Assert.True((await admin.GetProviderAsync("app_1", "github")).SecretSet);
        var updated = await admin.UpdateProviderAsync("app_1", "github", new UpdateProviderRequest
        {
            Enabled = true,
            Mode = "custom",
            Credentials = new ProviderCredentials { ClientId = "Iv1.abc", ClientSecret = "test-secret" },
        });
        Assert.Equal("ready", updated.Status);
        var put = handler.Requests.Last();
        Assert.Equal("PUT", put.Method);
        Assert.Equal("""{"enabled":true,"mode":"custom","credentials":{"client_id":"Iv1.abc","client_secret":"test-secret"}}""", put.Body);
        Assert.All(handler.Requests, r => Assert.Equal("Bearer sk_live_tr_x", r.Headers["Authorization"]));
    }
}
