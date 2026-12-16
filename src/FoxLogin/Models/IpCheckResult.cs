using System.Text.Json.Serialization;

namespace FoxLogin.Models;

/// <summary>
/// Answer of <see cref="FoxLogin.Frontend.FoxLoginFrontend.CheckIpAsync"/>: the visitor's IP country (null when
/// unknown) and whether the application lets them sign up / sign in from there.
/// </summary>
public sealed record IpCheckResult
{
    [JsonPropertyName("country")]
    public string? Country { get; init; }

    [JsonPropertyName("sign_up_allowed")]
    public bool SignUpAllowed { get; init; }

    [JsonPropertyName("sign_in_allowed")]
    public bool SignInAllowed { get; init; }

    [JsonPropertyName("ip_check")]
    public bool IpCheck { get; init; }
}
