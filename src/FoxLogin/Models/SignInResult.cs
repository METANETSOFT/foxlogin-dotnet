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
/// </list>
/// Nothing is stored until the status is <c>signed_in</c>.
/// </summary>
public sealed record SignInResult
{
    public const string SignedInStatus = "signed_in";
    public const string MfaRequiredStatus = "mfa_required";
    public const string MfaSetupRequiredStatus = "mfa_setup_required";

    /// <summary><c>signed_in</c>, <c>mfa_required</c> or <c>mfa_setup_required</c>.</summary>
    public string Status { get; init; } = SignedInStatus;

    public bool IsMfaRequired { get; init; }
    public bool IsMfaSetupRequired => Status == MfaSetupRequiredStatus;
    public User? User { get; init; }
    public string? MfaToken { get; init; }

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
}
