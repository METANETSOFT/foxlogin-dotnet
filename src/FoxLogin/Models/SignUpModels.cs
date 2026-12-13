using System.Collections.Generic;

namespace FoxLogin.Models;

/// <summary>
/// The payload of <see cref="FoxLogin.Frontend.FoxLoginFrontend.SignUpAsync(SignUpRequest, System.Threading.CancellationToken)"/>:
/// at least one of <see cref="Email"/>, <see cref="Phone"/>, <see cref="Username"/>, and every
/// kind the application requires (<see cref="AppConfig.Identifiers"/>). Users cannot pick
/// labels at sign-up any more (<c>400 labels_not_allowed</c>): set them from your backend.
/// </summary>
public sealed record SignUpRequest
{
    public string? Email { get; init; }

    /// <summary>International format (<c>+905321234567</c>).</summary>
    public string? Phone { get; init; }

    public string? Username { get; init; }

    /// <summary>Null for passwordless accounts, when the application allows them.</summary>
    public string? Password { get; init; }

    /// <summary>ISO 3166-1 alpha-2; decides the region that stores the user.</summary>
    public required string Country { get; init; }

    public string? Name { get; init; }

    /// <summary>The values of the application's user fields.</summary>
    public IReadOnlyDictionary<string, object?>? Profile { get; init; }
}

/// <summary>
/// The answer of a sign-up: <c>verification_sent</c> (<see cref="Channel"/> <c>email</c> or
/// <c>phone</c>: the code went there, also when the value already has an account), or, for a
/// username-only sign-up, the sign-in outcome in <see cref="SignIn"/> (<see cref="Status"/> is its status).
/// </summary>
public sealed record SignUpResult
{
    public const string VerificationSentStatus = "verification_sent";

    public string Status { get; init; } = VerificationSentStatus;

    /// <summary><c>email</c> or <c>phone</c> with <c>verification_sent</c>; null otherwise.</summary>
    public string? Channel { get; init; }

    /// <summary>Set when the sign-up signed in at once (username only).</summary>
    public SignInResult? SignIn { get; init; }

    public bool IsVerificationSent => Status == VerificationSentStatus;
}

/// <summary>
/// The payload of <see cref="FoxLogin.Frontend.FoxLoginFrontend.CompleteSignUpAsync(CompleteSignUpRequest, System.Threading.CancellationToken)"/>
/// (step 3 of sign-up in steps). Name the verified value with <see cref="Identifier"/>,
/// <see cref="Email"/> or <see cref="Phone"/> and give <see cref="Code"/>; a username-only
/// sign-up gives <see cref="Username"/> and <see cref="Country"/> and no code.
/// </summary>
public sealed record CompleteSignUpRequest
{
    public string? Identifier { get; init; }
    public string? Email { get; init; }
    public string? Phone { get; init; }
    public string? Code { get; init; }
    public string? Password { get; init; }
    public string? Username { get; init; }
    public string? Name { get; init; }
    public IReadOnlyDictionary<string, object?>? Profile { get; init; }
    public string? Country { get; init; }
}
