using System.Text.Json.Serialization;

namespace FoxLogin.Models;

public sealed record Session
{
    [JsonPropertyName("user")]
    public User User { get; init; } = new();

    [JsonPropertyName("session_id")]
    public string SessionId { get; init; } = "";

    [JsonPropertyName("access_token")]
    public string AccessToken { get; init; } = "";

    [JsonPropertyName("refresh_token")]
    public string RefreshToken { get; init; } = "";

    [JsonPropertyName("token_type")]
    public string TokenType { get; init; } = "Bearer";

    [JsonPropertyName("expires_in")]
    public int ExpiresIn { get; init; }

    public TokenPair ToTokenPair() => new()
    {
        SessionId = SessionId,
        AccessToken = AccessToken,
        RefreshToken = RefreshToken,
        TokenType = TokenType,
        ExpiresIn = ExpiresIn,
    };
}
