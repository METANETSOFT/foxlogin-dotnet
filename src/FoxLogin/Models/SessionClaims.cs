using System.Collections.Generic;
using System.Text.Json.Serialization;

namespace FoxLogin.Models;

/// <summary>The decoded, verified claims of a Fox Login session token.</summary>
public sealed record SessionClaims
{
    [JsonPropertyName("iss")]
    public string Iss { get; init; } = "";

    [JsonPropertyName("sub")]
    public string Sub { get; init; } = "";

    [JsonPropertyName("rgn")]
    public string Rgn { get; init; } = "";

    [JsonPropertyName("app")]
    public string App { get; init; } = "";

    /// <summary>
    /// The application this token was issued for (fox-operations#3960). Null on tokens signed
    /// before this claim existed; the verifier then falls back to <see cref="App"/>.
    /// </summary>
    [JsonPropertyName("aud")]
    public string? Aud { get; init; }

    /// <summary>
    /// The audience compared against <see cref="VerifyOptions.ApplicationId"/>: <see cref="Aud"/>,
    /// or <see cref="App"/> for a token signed before <c>aud</c> existed.
    /// </summary>
    [JsonIgnore]
    public string AudienceOrApp => string.IsNullOrEmpty(Aud) ? App : Aud;

    [JsonPropertyName("sid")]
    public string Sid { get; init; } = "";

    /// <summary>Each value is a string or a list of strings.</summary>
    [JsonPropertyName("labels")]
    public Labels Labels { get; init; } = new();

    [JsonPropertyName("iat")]
    public long Iat { get; init; }

    [JsonPropertyName("exp")]
    public long Exp { get; init; }

    /// <summary>
    /// How the user authenticated in this session: <c>pwd</c>, <c>otp</c>, <c>sms</c>,
    /// <c>google</c>, <c>passkey</c>, <c>totp</c>, <c>recovery</c>, <c>mfa</c>. Empty on older tokens.
    /// </summary>
    [JsonPropertyName("amr")]
    public List<string> Amr { get; init; } = new();

    /// <summary>When the user last authenticated (Unix seconds): sign-in or step-up; a refresh keeps it. Null on older tokens.</summary>
    [JsonPropertyName("auth_time")]
    public long? AuthTime { get; init; }

    /// <summary>A second factor was passed in this session.</summary>
    [JsonPropertyName("mfa")]
    public bool Mfa { get; init; }

    /// <summary>When the second factor was last passed (Unix seconds), or null.</summary>
    [JsonPropertyName("mfa_time")]
    public long? MfaTime { get; init; }

    /// <summary>The user's email, when the application puts it in tokens (<c>token.email_claims</c>); null when the user has no email.</summary>
    [JsonPropertyName("email")]
    public string? Email { get; init; }

    /// <summary>Whether <see cref="Email"/> is verified, when the application puts it in tokens.</summary>
    [JsonPropertyName("email_verified")]
    public bool? EmailVerified { get; init; }

    /// <summary>The primary phone (E.164), when the application puts identifiers in tokens (<c>token.identifier_claims</c>) and the user has one.</summary>
    [JsonPropertyName("phone_number")]
    public string? PhoneNumber { get; init; }

    /// <summary>Whether <see cref="PhoneNumber"/> is verified, when present.</summary>
    [JsonPropertyName("phone_number_verified")]
    public bool? PhoneNumberVerified { get; init; }

    /// <summary>The primary username, with <c>token.identifier_claims</c>.</summary>
    [JsonPropertyName("preferred_username")]
    public string? PreferredUsername { get; init; }

    /// <summary>
    /// The open requirements of a restricted (requirements) token: <c>data_required</c>,
    /// <c>mfa_setup_required</c>, <c>verification_required</c>. Empty on a full session token.
    /// <see cref="FoxLoginTokenVerifier.VerifyTokenAsync"/> refuses a token with requirements
    /// (<c>403 requirements_pending</c>), so verified claims always have it empty.
    /// </summary>
    [JsonPropertyName("req")]
    public List<string> Req { get; init; } = new();
}
