using System.Text.Json.Serialization;

namespace FoxLogin.Models;

/// <summary>
/// Answer of <see cref="FoxLoginClient.SetupTotpAsync"/>: the shared secret and an
/// <c>otpauth://</c> URL to show as a QR code.
/// </summary>
public sealed record TotpSetup
{
    [JsonPropertyName("secret")]
    public string Secret { get; init; } = "";

    [JsonPropertyName("otpauth_url")]
    public string OtpauthUrl { get; init; } = "";
}
