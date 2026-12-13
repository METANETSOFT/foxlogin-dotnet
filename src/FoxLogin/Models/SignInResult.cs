using System;
using System.Collections.Generic;

namespace FoxLogin.Models;

/// <summary>
/// Result of a sign-in step (<see cref="FoxLogin.Frontend.FoxLoginFrontend.SignInAsync"/>,
/// <see cref="FoxLogin.Frontend.FoxLoginFrontend.VerifySignUpAsync"/>, <see cref="FoxLogin.Frontend.FoxLoginFrontend.SignInWithCodeAsync"/>,
/// <see cref="FoxLoginClient.SignInWithSmsAsync"/>, <see cref="FoxLogin.Frontend.FoxLoginFrontend.ConfirmPasswordResetAsync"/>).
/// <see cref="Status"/> is one of:
/// <list type="bullet">
/// <item><c>signed_in</c>: done, <see cref="User"/> is set.</item>
/// <item><c>mfa_required</c> (<see cref="IsMfaRequired"/>): ask for the 6-digit (or recovery)
/// code, then <see cref="FoxLogin.Frontend.FoxLoginFrontend.VerifyMfaAsync(string, string, System.Threading.CancellationToken)"/>.</item>
/// <item><c>mfa_setup_required</c> (<see cref="IsMfaSetupRequired"/>): the application requires
/// two-factor and this user has none yet: show the QR from
/// <see cref="FoxLoginClient.SetupTotpAsync"/> with <see cref="MfaToken"/>, then
/// <see cref="FoxLoginClient.EnableTotpAsync"/> with it signs in.</item>
/// <item><c>requirements</c> (<see cref="IsRequirements"/>): the sign-in is right but the user
/// still owes something (<see cref="Requirements"/>: <c>data_required</c>,
/// <c>mfa_setup_required</c>, <c>verification_required</c>; <see cref="Details"/> says what).
/// <see cref="RequirementsToken"/> only works for meeting them: the profile, adding/verifying an
/// identifier, then <see cref="FoxLogin.Frontend.FoxLoginFrontend.CompleteRequirementsAsync"/>.</item>
/// </list>
/// Nothing is stored until the status is <c>signed_in</c>.
/// </summary>
public sealed record SignInResult
{
    public const string SignedInStatus = "signed_in";
    public const string MfaRequiredStatus = "mfa_required";
    public const string MfaSetupRequiredStatus = "mfa_setup_required";
    public const string RequirementsStatus = "requirements";

    /// <summary><c>signed_in</c>, <c>mfa_required</c>, <c>mfa_setup_required</c> or <c>requirements</c>.</summary>
    public string Status { get; init; } = SignedInStatus;

    public bool IsMfaRequired { get; init; }
    public bool IsMfaSetupRequired => Status == MfaSetupRequiredStatus;
    public bool IsRequirements => Status == RequirementsStatus;
    public User? User { get; init; }
    public string? MfaToken { get; init; }

    /// <summary>With <c>requirements</c>: <c>data_required</c>, <c>mfa_setup_required</c>, <c>verification_required</c>.</summary>
    public IReadOnlyList<string> Requirements { get; init; } = Array.Empty<string>();

    /// <summary>With <c>requirements</c>: the missing fields, identifiers and the value waiting for its code.</summary>
    public RequirementsDetails? Details { get; init; }

    /// <summary>With <c>requirements</c>: the restricted token (Bearer) for the calls that meet them.</summary>
    public string? RequirementsToken { get; init; }

    /// <summary>With <c>requirements</c>: seconds the <see cref="RequirementsToken"/> is valid.</summary>
    public int ExpiresIn { get; init; }

    /// <summary>
    /// With <c>mfa_required</c>: the second factors the user can use (<c>totp</c>, <c>sms</c>,
    /// <c>passkey</c>), when the server sends them; empty otherwise. For <c>sms</c> call
    /// <see cref="FoxLoginClient.SendMfaSmsCodeAsync"/>, for <c>passkey</c>
    /// <see cref="FoxLoginClient.StartPasskeyMfaAsync"/>.
    /// </summary>
    public IReadOnlyList<string> Factors { get; init; } = Array.Empty<string>();

    public static SignInResult SignedIn(User user) => new() { Status = SignedInStatus, IsMfaRequired = false, User = user };

    public static SignInResult MfaRequired(string mfaToken) => MfaRequired(mfaToken, null);

    public static SignInResult MfaRequired(string mfaToken, IReadOnlyList<string>? factors) =>
        new() { Status = MfaRequiredStatus, IsMfaRequired = true, MfaToken = mfaToken, Factors = factors ?? Array.Empty<string>() };

    public static SignInResult MfaSetupRequired(string mfaToken) => MfaSetupRequired(mfaToken, null);

    public static SignInResult MfaSetupRequired(string mfaToken, IReadOnlyList<string>? factors) =>
        new() { Status = MfaSetupRequiredStatus, IsMfaRequired = false, MfaToken = mfaToken, Factors = factors ?? Array.Empty<string>() };

    public static SignInResult RequirementsPending(string requirementsToken, IReadOnlyList<string>? requirements, RequirementsDetails? details, int expiresIn, User? user = null) =>
        new()
        {
            Status = RequirementsStatus,
            RequirementsToken = requirementsToken,
            Requirements = requirements ?? Array.Empty<string>(),
            Details = details,
            ExpiresIn = expiresIn,
            User = user,
        };
}

/// <summary>
/// What a <c>requirements</c> sign-in still needs: <see cref="Fields"/> (user field keys to
/// fill), <see cref="Identifiers"/> (kinds to add or verify) and <see cref="Verify"/> (the value a
/// code was sent to, when one was). Values are kept as the server sent them.
/// </summary>
public sealed record RequirementsDetails
{
    [System.Text.Json.Serialization.JsonPropertyName("fields")]
    public System.Text.Json.JsonElement? Fields { get; init; }

    [System.Text.Json.Serialization.JsonPropertyName("identifiers")]
    public System.Text.Json.JsonElement? Identifiers { get; init; }

    [System.Text.Json.Serialization.JsonPropertyName("verify")]
    public System.Text.Json.JsonElement? Verify { get; init; }
}
