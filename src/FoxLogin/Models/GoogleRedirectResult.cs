using System.Collections.Generic;

namespace FoxLogin.Models;

/// <summary>
/// Result of <see cref="FoxLoginClient.HandleRedirectAsync"/>. <see cref="Status"/> is:
/// <list type="bullet">
/// <item><c>signed_in</c>, <c>mfa_required</c>, <c>mfa_setup_required</c>: the code was exchanged;
/// <see cref="SignIn"/> holds the result.</item>
/// <item><c>country_required</c>: a new user; ask the country, then
/// <see cref="FoxLoginClient.CompleteGoogleSignUpAsync(string, string, System.Threading.CancellationToken)"/>
/// with <see cref="Ticket"/>.</item>
/// <item><c>profile_required</c>: a new user; the application requires <see cref="Fields"/> that
/// Google does not give (and the country when <see cref="Country"/> is null). Ask for them, then
/// call <c>CompleteGoogleSignUpAsync</c> with <see cref="Ticket"/> and the profile.</item>
/// </list>
/// </summary>
public sealed record GoogleRedirectResult
{
    public const string CountryRequiredStatus = "country_required";
    public const string ProfileRequiredStatus = "profile_required";

    public string Status { get; init; } = "";

    /// <summary>Set when the code was exchanged (<c>signed_in</c> / <c>mfa_required</c> / <c>mfa_setup_required</c>).</summary>
    public SignInResult? SignIn { get; init; }

    /// <summary>The sign-up ticket for <c>country_required</c> and <c>profile_required</c>.</summary>
    public string? Ticket { get; init; }

    /// <summary>The required user fields for <c>profile_required</c> (e.g. <c>username</c>); empty otherwise.</summary>
    public IReadOnlyList<string> Fields { get; init; } = new List<string>();

    /// <summary>The country carried by a <c>profile_required</c> redirect; null when it must be asked.</summary>
    public string? Country { get; init; }
}
