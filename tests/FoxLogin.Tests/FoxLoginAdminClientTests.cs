using System.Net;
using System.Threading.Tasks;
using FoxLogin;
using Xunit;

namespace FoxLogin.Tests;

public class FoxLoginAdminClientTests
{
    [Fact]
    public async Task SendsTheApiKeyAndMapsA409()
    {
        var handler = new FakeHttpMessageHandler()
            .On("/v1/applications/app_1/users", captured =>
            {
                var isDuplicate = captured.Body.Contains("dup@b.com");
                return isDuplicate
                    ? new FakeResponse(HttpStatusCode.Conflict, new { error = new { code = "email_exists", message = "exists", details = new { user_id = "usr_eu_9" } } })
                    : new FakeResponse(HttpStatusCode.Created, Fixtures.User());
            });

        var admin = new FoxLoginAdminClient(new FoxLoginAdminClientOptions
        {
            ApiKey = "fk_live_x",
            HttpClient = handler.ToHttpClient(),
            BaseUrl = "https://api.test",
        });

        var user = await admin.CreateUserAsync("app_1", new CreateUserRequest { Email = "a@b.com", Country = "DE" });
        Assert.Equal("usr_eu_1", user.Id);
        Assert.Equal("Bearer fk_live_x", handler.Requests[0].Headers["Authorization"]);

        var error = await Assert.ThrowsAsync<FoxLoginError>(() =>
            admin.CreateUserAsync("app_1", new CreateUserRequest { Email = "dup@b.com", Country = "DE" }));
        Assert.Equal("email_exists", error.Code);
        Assert.Equal("usr_eu_9", error.Details["user_id"]?.ToString());
    }

    [Fact]
    public void RejectsANonTenantApiKey()
    {
        Assert.Throws<FoxLoginError>(() => new FoxLoginAdminClient(new FoxLoginAdminClientOptions { ApiKey = "pk_live_eu_x" }));
    }
}
