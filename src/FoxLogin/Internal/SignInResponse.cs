using System.Collections.Generic;
using System.Text.Json.Serialization;
using FoxLogin.Models;

namespace FoxLogin.Internal;

/// <summary>
/// Raw shape of a sign-in-step response: either a full session, or
/// <c>{"status":"mfa_required"|"mfa_setup_required","mfa_token"}</c>.
/// </summary>
internal sealed record SignInResponse
{
    [JsonPropertyName("status")]
    public string? Status { get; init; }

    [JsonPropertyName("user")]
    public User? User { get; init; }

    [JsonPropertyName("mfa_token")]
    public string? MfaToken { get; init; }

    [JsonPropertyName("factors")]
    public List<string>? Factors { get; init; }

    [JsonPropertyName("session_id")]
    public string? SessionId { get; init; }

    [JsonPropertyName("access_token")]
    public string? AccessToken { get; init; }

    [JsonPropertyName("refresh_token")]
    public string? RefreshToken { get; init; }

    [JsonPropertyName("token_type")]
    public string? TokenType { get; init; }

    [JsonPropertyName("expires_in")]
    public int ExpiresIn { get; init; }

    [JsonPropertyName("requirements")]
    public List<string>? Requirements { get; init; }

    [JsonPropertyName("details")]
    public RequirementsDetails? Details { get; init; }

    [JsonPropertyName("requirements_token")]
    public string? RequirementsToken { get; init; }
}
