using System;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using FoxLogin.Frontend.Hosted;
using FoxLogin.Models;

namespace FoxLogin.Frontend.MagicLink;

/// <summary>
/// Feature unit <c>FoxLogin.Frontend.MagicLink</c>: sign-in links by email. Extension methods
/// on <see cref="FoxLoginFrontend"/>.
///
/// <para>A link signs in only where it was asked for (PKCE, S256): sending makes a verifier, keeps
/// it for 15 minutes in the client's <see cref="ISessionStore"/> and sends its challenge; the
/// sign-in calls send the verifier. A web backend that serves several visitors keeps each verifier
/// in the visitor's own server-side session instead and passes <c>codeChallenge</c> and
/// <c>codeVerifier</c>.</para>
/// </summary>
public static class FoxLoginMagicLink
{
    /// <summary>A magic link lives 15 minutes; its verifier is kept that long after the last request.</summary>
    private static readonly TimeSpan Life = TimeSpan.FromMinutes(15);

    /// <summary>
    /// Emails a sign-in link. <paramref name="redirectUri"/> is the page of yours the link returns
    /// to (one of the application's redirect URLs), with <c>fox_magic</c> and <c>fox_region</c>
    /// in the query: <see cref="HandleMagicLinkRedirectAsync(FoxLoginFrontend, string, CancellationToken)"/>
    /// signs in there. Always resolves to <c>link_sent</c>. The link works once, for 15 minutes,
    /// and only with the PKCE verifier this call keeps in the client's <see cref="ISessionStore"/>
    /// (use a persistent one when the app may restart before the link is opened). Asking again
    /// keeps the verifier, so an earlier link still works. The email also carries a six-digit code
    /// for <see cref="SignInWithMagicLinkCodeAsync"/>.
    /// </summary>
    public static Task<StatusResult> SendMagicLinkAsync(this FoxLoginFrontend fox, string email, string redirectUri, CancellationToken cancellationToken = default) =>
        SendMagicLinkAsync(fox, email, redirectUri, null, cancellationToken);

    /// <summary>
    /// The same for an application that keeps the verifier itself (a web backend): sends
    /// <paramref name="codeChallenge"/> and stores nothing. Make the pair with
    /// <see cref="FoxLoginHosted.CreatePkce"/> and pass the verifier to the sign-in call. Null
    /// lets the client make and keep the verifier.
    /// </summary>
    public static async Task<StatusResult> SendMagicLinkAsync(this FoxLoginFrontend fox, string email, string redirectUri, string? codeChallenge, CancellationToken cancellationToken = default)
    {
        var host = await fox.HostForEmailAsync(email, cancellationToken).ConfigureAwait(false);
        var challenge = string.IsNullOrEmpty(codeChallenge)
            ? FoxLoginHosted.S256(await KeepVerifierAsync(fox, cancellationToken).ConfigureAwait(false))
            : codeChallenge;
        return await fox.CallAsync<StatusResult>("client.sign_in.magic_link", new { email, redirect_uri = redirectUri, code_challenge = challenge }, cancellationToken, host).ConfigureAwait(false)
            ?? new StatusResult { Status = "link_sent" };
    }

    /// <summary>
    /// Signs in with the token of a magic link (<c>fox_magic</c>), at the region the link names
    /// (<c>fox_region</c>), with the verifier the client kept when it sent the link; the verifier
    /// is removed when the call succeeds.
    /// <see cref="HandleMagicLinkRedirectAsync(FoxLoginFrontend, string, CancellationToken)"/> does
    /// this for you. Throws <see cref="FoxLoginError"/> <c>link_other_browser</c> (400) when this
    /// client did not ask for the link: nobody is signed in and the link stays usable where it was
    /// asked for. <c>invalid_link</c> (400): it was used, has expired or is wrong.
    /// </summary>
    public static Task<SignInResult> SignInWithMagicLinkAsync(this FoxLoginFrontend fox, string token, string? region = null, CancellationToken cancellationToken = default) =>
        SignInWithMagicLinkAsync(fox, token, region, null, cancellationToken);

    /// <summary>The same with the verifier the application kept (null uses the client's).</summary>
    public static async Task<SignInResult> SignInWithMagicLinkAsync(this FoxLoginFrontend fox, string token, string? region, string? codeVerifier, CancellationToken cancellationToken = default)
    {
        var own = !string.IsNullOrEmpty(codeVerifier);
        var verifier = own ? codeVerifier : await StoredVerifierAsync(fox, cancellationToken).ConfigureAwait(false);
        var host = string.IsNullOrWhiteSpace(region) ? null : await fox.HostOfAsync(region, cancellationToken).ConfigureAwait(false);
        object body = verifier is null ? new { token } : new { token, code_verifier = verifier };
        var result = await fox.CompleteSignInAsync("client.sign_in.magic_link.verify", body, cancellationToken, host).ConfigureAwait(false);
        if (!own) await ForgetVerifierAsync(fox).ConfigureAwait(false);
        return result;
    }

    /// <summary>
    /// For an email opened on another device: signs this client in with the six-digit
    /// <paramref name="code"/> from the magic-link email, with the verifier the client kept when it
    /// sent the link (or <paramref name="codeVerifier"/>). The stored verifier is removed when the
    /// call succeeds. Throws <see cref="FoxLoginError"/> <c>magic_link_not_started</c> (status 0,
    /// nothing is sent) when this client asked for no link in the last 15 minutes,
    /// <c>invalid_code</c> for a wrong code and <c>too_many_wrong_codes</c> (wait
    /// <see cref="FoxLoginError.RetryAfter"/> seconds; the link itself keeps working).
    /// </summary>
    public static async Task<SignInResult> SignInWithMagicLinkCodeAsync(this FoxLoginFrontend fox, string email, string code, string? codeVerifier = null, CancellationToken cancellationToken = default)
    {
        var own = !string.IsNullOrEmpty(codeVerifier);
        var verifier = (own ? codeVerifier : await StoredVerifierAsync(fox, cancellationToken).ConfigureAwait(false))
            ?? throw new FoxLoginError(0, FoxLoginErrorCodes.MagicLinkNotStarted,
                "This browser did not ask for a sign-in link, or asked more than 15 minutes ago. Send a new link.");
        var host = await fox.HostForEmailAsync(email, cancellationToken).ConfigureAwait(false);
        var result = await fox.CompleteSignInAsync("client.sign_in.magic_link.code", new { email, code, code_verifier = verifier }, cancellationToken, host).ConfigureAwait(false);
        if (!own) await ForgetVerifierAsync(fox).ConfigureAwait(false);
        return result;
    }

    /// <summary>
    /// On the page a magic link returns to, with its full <paramref name="url"/>: null when the
    /// URL carries no <c>fox_magic</c>; otherwise signs in at <c>fox_region</c> like
    /// <see cref="SignInWithMagicLinkAsync(FoxLoginFrontend, string, string?, CancellationToken)"/>,
    /// with the same errors (<c>link_other_browser</c> when this client did not ask for the link).
    /// Social returns are handled by <c>FoxLogin.Frontend.Social</c>'s <c>HandleRedirectAsync</c>.
    /// </summary>
    public static Task<SignInResult?> HandleMagicLinkRedirectAsync(this FoxLoginFrontend fox, string url, CancellationToken cancellationToken = default) =>
        HandleMagicLinkRedirectAsync(fox, url, null, cancellationToken);

    /// <summary>The same with the verifier the application kept (null uses the client's).</summary>
    public static async Task<SignInResult?> HandleMagicLinkRedirectAsync(this FoxLoginFrontend fox, string url, string? codeVerifier, CancellationToken cancellationToken = default)
    {
        var q = FoxLoginFrontend.ParseQuery(new Uri(url).Query);
        if (!q.TryGetValue("fox_magic", out var magic) || string.IsNullOrEmpty(magic)) return null;
        q.TryGetValue("fox_region", out var region);
        return await SignInWithMagicLinkAsync(fox, magic, region, codeVerifier, cancellationToken).ConfigureAwait(false);
    }

    private static string VerifierKey(FoxLoginFrontend fox) => fox._storageKey + ":magic";

    /// <summary>The live stored verifier, or a new one, stored with the time of this request.</summary>
    private static async Task<string> KeepVerifierAsync(FoxLoginFrontend fox, CancellationToken cancellationToken)
    {
        await fox._magicGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var verifier = await StoredVerifierAsync(fox, cancellationToken).ConfigureAwait(false) ?? FoxLoginHosted.CreatePkce().CodeVerifier;
            var kept = JsonSerializer.Serialize(new { v = verifier, at = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() });
            await fox._store.SetAsync(VerifierKey(fox), kept, cancellationToken).ConfigureAwait(false);
            return verifier;
        }
        finally
        {
            fox._magicGate.Release();
        }
    }

    /// <summary>The verifier of the links asked for in the last 15 minutes; null when none is live.</summary>
    private static async Task<string?> StoredVerifierAsync(FoxLoginFrontend fox, CancellationToken cancellationToken)
    {
        var raw = await fox._store.GetAsync(VerifierKey(fox), cancellationToken).ConfigureAwait(false);
        if (string.IsNullOrEmpty(raw)) return null;
        try
        {
            using var doc = JsonDocument.Parse(raw);
            var kept = doc.RootElement;
            if (kept.ValueKind != JsonValueKind.Object
                || !kept.TryGetProperty("v", out var v) || v.ValueKind != JsonValueKind.String
                || !kept.TryGetProperty("at", out var at) || at.ValueKind != JsonValueKind.Number)
            {
                return null;
            }
            var live = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() - at.GetDouble() < Life.TotalMilliseconds;
            return live && v.GetString() is { Length: > 0 } verifier ? verifier : null;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    /// <summary>The sign-in is done: a store that fails here must not hide its result (the verifier expires).</summary>
    private static async Task ForgetVerifierAsync(FoxLoginFrontend fox)
    {
        try
        {
            await fox._store.RemoveAsync(VerifierKey(fox), CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception)
        {
            // Kept until it expires.
        }
    }
}
