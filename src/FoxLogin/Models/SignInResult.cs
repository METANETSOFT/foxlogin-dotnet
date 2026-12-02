namespace FoxLogin.Models;

/// <summary>
/// Result of a sign-in step (<see cref="FoxLoginClient.SignInAsync"/>,
/// <see cref="FoxLoginClient.VerifySignUpAsync"/>, <see cref="FoxLoginClient.SignInWithCodeAsync"/>,
/// <see cref="FoxLoginClient.ConfirmPasswordResetAsync"/>): either the user signed in directly, or
/// a second factor (<see cref="FoxLoginClient.VerifyMfaAsync"/>) is required to finish. Nothing is
/// stored while <see cref="IsMfaRequired"/> is true.
/// </summary>
public sealed record SignInResult
{
    public bool IsMfaRequired { get; init; }
    public User? User { get; init; }
    public string? MfaToken { get; init; }

    public static SignInResult SignedIn(User user) => new() { IsMfaRequired = false, User = user };

    public static SignInResult MfaRequired(string mfaToken) => new() { IsMfaRequired = true, MfaToken = mfaToken };
}
