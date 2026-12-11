using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Text.Json;
using System.Threading.Tasks;
using FoxLogin;
using FoxLogin.Models;
using Xunit;

namespace FoxLogin.Tests;

/// <summary>Label values are a string or a list of strings, wherever labels appear.</summary>
public class LabelsTests
{
    private const string Lists = """{"store":"kadikoy","roles":["owner","staff"],"none":[]}""";
    private const string Plain = """{"store":"kadikoy"}""";

    private static string UserJson(string labels) =>
        """{"id":"usr_eu_1","region":"EU","email":"a@b.com","email_verified":true,"name":null,"country":"DE","status":"active","labels":"""
        + labels + ""","created_at":"2026-12-02T00:00:00Z","last_sign_in_at":null}""";

    private static string InvitationInfoJson(string labels) =>
        """{"status":"pending","application":{"id":"app_1","name":"Anka"},"email":"n@b.com","country":"TR","name":null,"profile":{},"inviter_name":null,"labels":"""
        + labels + ""","redirect_url":null,"expires_at":"2026-12-17T00:00:00Z","password":{"allowed":true,"required":true}}""";

    private static string InvitationJson(string labels) =>
        """{"id":"inv_1","region":"TR","email":"n@b.com","country":"TR","name":null,"labels":""" + labels + ""","status":"pending"}""";

    private static string ClaimsJson(string labels) =>
        """{"iss":"https://api.foxlogin.app","sub":"usr_eu_1","rgn":"EU","app":"app_1","sid":"ses_1","labels":""" + labels + ""","iat":1,"exp":2}""";

    [Fact]
    public void AListValuedLabelDecodesOnAUserAnInvitationAndSessionClaims()
    {
        var user = JsonSerializer.Deserialize<User>(UserJson(Lists))!;
        var info = JsonSerializer.Deserialize<InvitationInfo>(InvitationInfoJson(Lists))!;
        var invitation = JsonSerializer.Deserialize<UserInvitation>(InvitationJson(Lists))!;
        var claims = JsonSerializer.Deserialize<SessionClaims>(ClaimsJson(Lists))!;
        foreach (var labels in new[] { user.Labels, info.Labels, invitation.Labels, claims.Labels })
        {
            Assert.True(labels["roles"].IsList);
            Assert.Equal(new[] { "owner", "staff" }, labels["roles"].Values);
            Assert.Null(labels["roles"].Value);
            Assert.True(labels["roles"].Contains("staff"));
            Assert.False(labels["roles"].Contains("x"));
            Assert.Equal("kadikoy", labels["store"].Value);
            Assert.True(labels["store"] == "kadikoy");
            Assert.Empty(labels["none"].Values);
            Assert.True(labels["none"].IsList);
            // Encoding gives back the same JSON.
            Assert.Equal(Lists, JsonSerializer.Serialize(labels));
        }
        Assert.Equal(Lists, JsonDocument.Parse(JsonSerializer.Serialize(user)).RootElement.GetProperty("labels").GetRawText());
    }

    [Fact]
    public void LabelsAreBuiltFromStringsAndListsAndNothingElseDecodes()
    {
        var labels = new Labels { ["store"] = "kadikoy", ["roles"] = new[] { "owner", "staff" }, ["none"] = new List<string>() };
        Assert.Equal(Lists, JsonSerializer.Serialize(labels));
        Labels fromStrings = new Dictionary<string, string> { ["store"] = "kadikoy" };
        Assert.Equal(Plain, JsonSerializer.Serialize(fromStrings));
        Assert.Equal(new LabelValue(new[] { "a" }), new LabelValue(new List<string> { "a" }));
        Assert.NotEqual(new LabelValue("a"), new LabelValue(new[] { "a" }));
        Assert.Equal("\"\"", JsonSerializer.Serialize(default(LabelValue)));
        foreach (var bad in new[] { """{"a":1}""", """{"a":{"b":"c"}}""", """{"a":["b",2]}""", """{"a":null}""", """{"a":["b",null]}""", """{"a":true}""" })
        {
            Assert.Throws<JsonException>(() => JsonSerializer.Deserialize<Labels>(bad));
        }
    }

    [Fact]
    public async Task TheManagementApiSendsBothShapes()
    {
        var handler = new FakeHttpMessageHandler()
            .On("/v1/applications/app_1/users", new FakeResponse(HttpStatusCode.Created, JsonDocument.Parse(UserJson(Lists)).RootElement))
            .On("/v1/applications/app_1/invitations", new FakeResponse(HttpStatusCode.Created, JsonDocument.Parse(InvitationJson(Lists)).RootElement));
        var admin = new FoxLoginAdminClient(new FoxLoginAdminClientOptions { ApiKey = "fk_live_x", BaseUrl = "https://api.test", HttpClient = new System.Net.Http.HttpClient(handler) });
        var labels = new Labels { ["store"] = "kadikoy", ["roles"] = new[] { "owner", "staff" }, ["none"] = new string[0] };

        var user = await admin.CreateUserAsync("app_1", new CreateUserRequest { Email = "a@b.com", Country = "DE", Labels = labels });
        Assert.True(user.Labels["roles"].Contains("owner"));
        var invitation = await admin.CreateInvitationAsync("app_1", new CreateInvitationRequest { Email = "n@b.com", Country = "TR", Labels = labels });
        Assert.Equal("kadikoy", invitation.Labels["store"].Value);
        // The string-only dictionary of earlier releases still compiles and is sent as strings.
        await admin.CreateUserAsync("app_1", new CreateUserRequest { Email = "a@b.com", Country = "DE", Labels = new Dictionary<string, string> { ["store"] = "kadikoy" } });

        var sent = handler.Requests.Select(r => JsonDocument.Parse(r.Body).RootElement.GetProperty("labels").GetRawText()).ToArray();
        Assert.Equal(new[] { Lists, Lists, Plain }, sent);
    }

    [Fact]
    public void AStringValuedLabelStillDecodes()
    {
        var user = JsonSerializer.Deserialize<User>(UserJson(Plain))!;
        var info = JsonSerializer.Deserialize<InvitationInfo>(InvitationInfoJson(Plain))!;
        var invitation = JsonSerializer.Deserialize<UserInvitation>(InvitationJson(Plain))!;
        var claims = JsonSerializer.Deserialize<SessionClaims>(ClaimsJson(Plain))!;
        foreach (var labels in new[] { user.Labels, info.Labels, invitation.Labels, claims.Labels })
        {
            Assert.Equal("kadikoy", labels["store"].Value);
            Assert.Equal("kadikoy", labels["store"].ToString());
            Assert.Equal(new[] { "kadikoy" }, labels["store"].Values);
            Assert.False(labels["store"].IsList);
        }
    }
}
