using System.Collections.Generic;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace FoxLogin.Models;

/// <summary>A WebAuthn passkey of a user.</summary>
public sealed record Passkey
{
    [JsonPropertyName("id")]
    public string Id { get; init; } = "";

    [JsonPropertyName("name")]
    public string Name { get; init; } = "";

    /// <summary>The passkey's provider syncs it to the user's other devices.</summary>
    [JsonPropertyName("backed_up")]
    public bool BackedUp { get; init; }

    [JsonPropertyName("created_at")]
    public string CreatedAt { get; init; } = "";

    [JsonPropertyName("last_used_at")]
    public string? LastUsedAt { get; init; }
}

/// <summary>
/// The start of a passkey ceremony. Hand <see cref="Options"/> (<c>{"publicKey": {...}}</c>) to
/// the platform's WebAuthn API (in a browser <c>navigator.credentials.create</c> / <c>.get</c>)
/// and send the credential's JSON (<c>toJSON()</c>) back with <see cref="PasskeyToken"/>, which
/// works once, for 5 minutes.
/// </summary>
public sealed record PasskeyChallenge
{
    [JsonPropertyName("passkey_token")]
    public string PasskeyToken { get; init; } = "";

    [JsonPropertyName("options")]
    public JsonElement Options { get; init; }

    [JsonPropertyName("expires_in")]
    public int ExpiresIn { get; init; }
}

internal sealed record PasskeyList
{
    [JsonPropertyName("data")]
    public List<Passkey> Data { get; init; } = new();
}

/// <summary>The facts of the fresh access token from <see cref="FoxLoginClient.StepUpAsync"/>.</summary>
public sealed record StepUpResult
{
    [JsonPropertyName("auth_time")]
    public long AuthTime { get; init; }

    [JsonPropertyName("amr")]
    public List<string> Amr { get; init; } = new();

    [JsonPropertyName("mfa")]
    public bool Mfa { get; init; }
}

/// <summary>
/// The answer of <see cref="FoxLoginClient.EnableSmsMfaAsync"/>: the phone number and, when SMS
/// two-factor was set up during a sign-in, the signed-in user.
/// </summary>
public sealed record SmsMfaEnableResult
{
    public string Phone { get; init; } = "";
    public User? User { get; init; }
}

/// <summary>
/// A PKCE pair for the hosted pages and for magic links, from <see cref="FoxLoginClient.CreatePkce"/>:
/// keep <see cref="CodeVerifier"/> (for example in the visitor's server-side session) until the
/// return, and put <see cref="CodeChallenge"/> in <see cref="FoxLoginClient.HostedSignInUrl"/> or
/// <see cref="FoxLoginClient.SendMagicLinkAsync(string, string, string?, System.Threading.CancellationToken)"/>.
/// </summary>
public sealed record Pkce(string CodeVerifier, string CodeChallenge);
