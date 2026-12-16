using System;
using System.Threading;
using System.Threading.Tasks;
using FoxLogin.Models;

namespace FoxLogin.Frontend.MagicLink;

/// <summary>
/// Feature unit <c>FoxLogin.Frontend.MagicLink</c>: sign-in links by email. Extension methods
/// on <see cref="FoxLoginFrontend"/>.
/// </summary>
public static class FoxLoginMagicLink
{
    /// <summary>
    /// Emails a sign-in link. <paramref name="redirectUri"/> is the page of yours the link returns
    /// to (one of the application's redirect URLs), with <c>fox_magic</c> and <c>fox_region</c>
    /// in the query: <see cref="HandleMagicLinkRedirectAsync"/> signs in there. Always resolves to
    /// <c>link_sent</c>.
    /// </summary>
    public static async Task<StatusResult> SendMagicLinkAsync(this FoxLoginFrontend fox, string email, string redirectUri, CancellationToken cancellationToken = default)
    {
        var host = await fox.HostForEmailAsync(email, cancellationToken).ConfigureAwait(false);
        return await fox.CallAsync<StatusResult>("client.sign_in.magic_link", new { email, redirect_uri = redirectUri }, cancellationToken, host).ConfigureAwait(false)
            ?? new StatusResult { Status = "link_sent" };
    }

    /// <summary>
    /// Signs in with the token of a magic link (<c>fox_magic</c>), at the region the link names
    /// (<c>fox_region</c>). <see cref="HandleMagicLinkRedirectAsync"/> does this for you. There is
    /// no state check: the link may be opened in another browser than the one that asked for it.
    /// </summary>
    public static async Task<SignInResult> SignInWithMagicLinkAsync(this FoxLoginFrontend fox, string token, string? region = null, CancellationToken cancellationToken = default)
    {
        var host = string.IsNullOrWhiteSpace(region) ? null : await fox.HostOfAsync(region, cancellationToken).ConfigureAwait(false);
        return await fox.CompleteSignInAsync("client.sign_in.magic_link.verify", new { token }, cancellationToken, host).ConfigureAwait(false);
    }

    /// <summary>
    /// On the page a magic link returns to, with its full <paramref name="url"/>: null when the
    /// URL carries no <c>fox_magic</c>; otherwise signs in at <c>fox_region</c> (no state check).
    /// Social returns are handled by <c>FoxLogin.Frontend.Social</c>'s <c>HandleRedirectAsync</c>.
    /// </summary>
    public static async Task<SignInResult?> HandleMagicLinkRedirectAsync(this FoxLoginFrontend fox, string url, CancellationToken cancellationToken = default)
    {
        var q = FoxLoginFrontend.ParseQuery(new Uri(url).Query);
        if (!q.TryGetValue("fox_magic", out var magic) || string.IsNullOrEmpty(magic)) return null;
        q.TryGetValue("fox_region", out var region);
        return await SignInWithMagicLinkAsync(fox, magic, region, cancellationToken).ConfigureAwait(false);
    }
}
