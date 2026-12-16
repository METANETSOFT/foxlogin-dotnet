using System.Threading;
using System.Threading.Tasks;
using FoxLogin.Models;

namespace FoxLogin.Server;

/// <summary>
/// Server entry point: verification of end-user session tokens on your backend (EdDSA and
/// ML-DSA-44, JWKS fetched and cached). The same as <see cref="FoxLoginTokenVerifier"/>, under
/// the <c>FoxLogin.Server</c> namespace so the import says which side the code runs on.
/// </summary>
public static class FoxLoginTokens
{
    /// <inheritdoc cref="FoxLoginTokenVerifier.VerifyTokenAsync"/>
    public static Task<SessionClaims> VerifyAsync(string token, VerifyOptions? options = null, CancellationToken cancellationToken = default) =>
        FoxLoginTokenVerifier.VerifyTokenAsync(token, options, cancellationToken);

    /// <inheritdoc cref="FoxLoginTokenVerifier.RequireFreshAuth"/>
    public static void RequireFreshAuth(SessionClaims claims, FreshAuthOptions options) =>
        FoxLoginTokenVerifier.RequireFreshAuth(claims, options);
}
