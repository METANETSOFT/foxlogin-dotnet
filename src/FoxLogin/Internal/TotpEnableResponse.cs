using System.Collections.Generic;
using System.Text.Json.Serialization;
using FoxLogin.Models;

namespace FoxLogin.Internal;

/// <summary>
/// Raw shape of <c>POST /v1/client/mfa/totp/enable</c>: the recovery codes and, with an MFA
/// token, the session that finishes the sign-in.
/// </summary>
internal sealed record TotpEnableResponse
{
    [JsonPropertyName("recovery_codes")]
    public List<string>? RecoveryCodes { get; init; }

    [JsonPropertyName("user")]
    public User? User { get; init; }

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
}
