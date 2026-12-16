using Microsoft.AspNetCore.Authentication;
using NSec.Cryptography;

namespace FoxLogin.AspNetCore;

/// <summary>Options of the Fox Login authentication handler; they become <see cref="VerifyOptions"/>.</summary>
public sealed class FoxLoginAuthenticationOptions : AuthenticationSchemeOptions
{
    /// <summary>The application whose tokens are accepted. Required unless <see cref="MultiApp"/> is set.</summary>
    public string? ApplicationId { get; set; }

    /// <summary>
    /// Accept tokens of any application and check <see cref="Models.SessionClaims.App"/> yourself.
    /// Only for a backend that serves several of your own applications.
    /// </summary>
    public bool MultiApp { get; set; }

    /// <summary>The cookie read when there is no <c>Authorization: Bearer</c> header; null reads the header only.</summary>
    public string? CookieName { get; set; } = FoxLoginDefaults.Cookie;

    /// <summary>
    /// A label whose values become role claims (<c>[Authorize(Roles = "admin")]</c>,
    /// <c>User.IsInRole</c>). Default <c>role</c>; null maps none.
    /// </summary>
    public string? RoleLabel { get; set; } = "role";

    /// <inheritdoc cref="VerifyOptions.DiscoveryUrl"/>
    public string? DiscoveryUrl { get; set; }

    /// <inheritdoc cref="VerifyOptions.Issuer"/>
    public string? Issuer { get; set; }

    /// <inheritdoc cref="VerifyOptions.JwksUrl"/>
    public string? JwksUrl { get; set; }

    /// <inheritdoc cref="VerifyOptions.AllowedHosts"/>
    public IReadOnlyList<string>? AllowedHosts { get; set; }

    /// <inheritdoc cref="VerifyOptions.Algorithm"/>
    public string? Algorithm { get; set; }

    /// <inheritdoc cref="VerifyOptions.Keys"/>
    public IReadOnlyDictionary<string, PublicKey>? Keys { get; set; }

    /// <inheritdoc cref="VerifyOptions.VerificationKeys"/>
    public IReadOnlyDictionary<string, VerificationKey>? VerificationKeys { get; set; }

    /// <inheritdoc cref="VerifyOptions.HttpClient"/>
    public HttpClient? HttpClient { get; set; }

    /// <summary>Checks the options at startup: an application id (or <see cref="MultiApp"/>) is required.</summary>
    public override void Validate()
    {
        base.Validate();
        if (string.IsNullOrEmpty(ApplicationId) && !MultiApp)
        {
            throw new InvalidOperationException(
                "Fox Login: set ApplicationId (or MultiApp = true and check SessionClaims.App yourself): " +
                "every application of a region shares the signing key.");
        }
    }

    internal VerifyOptions ToVerifyOptions() => new()
    {
        ApplicationId = MultiApp && string.IsNullOrEmpty(ApplicationId) ? null : ApplicationId,
        MultiApp = MultiApp && string.IsNullOrEmpty(ApplicationId),
        DiscoveryUrl = DiscoveryUrl,
        Issuer = Issuer,
        JwksUrl = JwksUrl,
        AllowedHosts = AllowedHosts,
        Algorithm = Algorithm,
        Keys = Keys,
        VerificationKeys = VerificationKeys,
        HttpClient = HttpClient,
    };
}
