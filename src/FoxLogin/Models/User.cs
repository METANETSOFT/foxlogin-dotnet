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

    /// <summary>The primary email; null when the account has none (it signed up with a phone or a username).</summary>
    [JsonPropertyName("email")]
    public string? Email { get; init; }

    [JsonPropertyName("email_verified")]
    public bool EmailVerified { get; init; }

    /// <summary>The primary phone number (E.164); null when the account has none.</summary>
    [JsonPropertyName("phone")]
    public string? Phone { get; init; }

    [JsonPropertyName("phone_verified")]
    public bool PhoneVerified { get; init; }

    /// <summary>The primary username; null when the account has none.</summary>
    [JsonPropertyName("username")]
    public string? Username { get; init; }

    /// <summary>Every sign-in identifier of the account, when the server sends them (management user object, identifier calls); null otherwise.</summary>
    [JsonPropertyName("identifiers")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public List<Identifier>? Identifiers { get; init; }

    /// <summary>Identifier changes are frozen (a change was disputed), when the server sends it.</summary>
    [JsonPropertyName("frozen")]
    public bool Frozen { get; init; }

    /// <summary>Management user object: a summary of a pending identifier change, or null. Its shape is the server's.</summary>
    [JsonPropertyName("identifier_change")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public JsonElement? IdentifierChange { get; init; }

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
