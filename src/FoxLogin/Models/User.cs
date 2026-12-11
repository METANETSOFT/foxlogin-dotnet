using System.Collections.Generic;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace FoxLogin.Models;

public sealed record User
{
    [JsonPropertyName("id")]
    public string Id { get; init; } = "";

    [JsonPropertyName("region")]
    public string Region { get; init; } = "";

    [JsonPropertyName("email")]
    public string Email { get; init; } = "";

    [JsonPropertyName("email_verified")]
    public bool EmailVerified { get; init; }

    [JsonPropertyName("name")]
    public string? Name { get; init; }

    [JsonPropertyName("country")]
    public string Country { get; init; } = "";

    [JsonPropertyName("status")]
    public string Status { get; init; } = "";

    /// <summary>Each value is a string or a list of strings.</summary>
    [JsonPropertyName("labels")]
    public Labels Labels { get; init; } = new();

    [JsonPropertyName("created_at")]
    public string CreatedAt { get; init; } = "";

    [JsonPropertyName("last_sign_in_at")]
    public string? LastSignInAt { get; init; }

    /// <summary>Values of the application's user fields (username, phone, custom fields…), or null.</summary>
    [JsonPropertyName("profile")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public Dictionary<string, JsonElement>? Profile { get; init; }
}
