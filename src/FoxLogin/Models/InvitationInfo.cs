using System.Collections.Generic;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace FoxLogin.Models;

/// <summary>
/// What an invited person sees before accepting, from
/// <see cref="FoxLoginClient.LookupInvitationAsync"/>.
/// </summary>
public sealed record InvitationInfo
{
    /// <summary><c>pending</c> (the only status that can be accepted).</summary>
    [JsonPropertyName("status")]
    public string Status { get; init; } = "";

    [JsonPropertyName("application")]
    public InvitationApplication Application { get; init; } = new();

    [JsonPropertyName("email")]
    public string Email { get; init; } = "";

    [JsonPropertyName("country")]
    public string Country { get; init; } = "";

    [JsonPropertyName("name")]
    public string? Name { get; init; }

    [JsonPropertyName("profile")]
    public Dictionary<string, JsonElement>? Profile { get; init; }

    [JsonPropertyName("inviter_name")]
    public string? InviterName { get; init; }

    /// <summary>Each value is a string or a list of strings.</summary>
    [JsonPropertyName("labels")]
    public Labels Labels { get; init; } = new();

    [JsonPropertyName("redirect_url")]
    public string? RedirectUrl { get; init; }

    [JsonPropertyName("expires_at")]
    public string ExpiresAt { get; init; } = "";

    /// <summary>Whether accepting takes a password.</summary>
    [JsonPropertyName("password")]
    public InvitationPassword Password { get; init; } = new();

    /// <summary>The application's user fields, to show the right form.</summary>
    [JsonPropertyName("user_fields")]
    public UserFields? UserFields { get; init; }
}

/// <summary>The application an invitation is for.</summary>
public sealed record InvitationApplication
{
    [JsonPropertyName("id")]
    public string Id { get; init; } = "";

    [JsonPropertyName("name")]
    public string Name { get; init; } = "";
}

/// <summary><see cref="Allowed"/>: password sign-in is on; <see cref="Required"/>: the account needs one.</summary>
public sealed record InvitationPassword
{
    [JsonPropertyName("allowed")]
    public bool Allowed { get; init; }

    [JsonPropertyName("required")]
    public bool Required { get; init; }
}
