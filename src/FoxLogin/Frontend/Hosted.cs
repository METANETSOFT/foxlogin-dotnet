using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using FoxLogin.Internal;
using FoxLogin.Models;

namespace FoxLogin.Frontend.Hosted;

/// <summary>
/// Feature unit <c>FoxLogin.Frontend.Hosted</c>: the sign-in, sign-up, reset-password and
/// sign-out pages Fox Login hosts, with PKCE. Extension methods on <see cref="FoxLoginFrontend"/>.
/// </summary>
public static class FoxLoginHosted
{
    /// <summary>
    /// A random PKCE code verifier (43 characters) and its S256 challenge, for the hosted pages and
    /// for magic links whose verifier the application keeps itself.
    /// </summary>
    public static Pkce CreatePkce()
    {
        var verifier = Base64Url.Encode(RandomNumberGenerator.GetBytes(32));
        return new Pkce(verifier, S256(verifier));
    }

    /// <summary>The PKCE S256 challenge of a verifier: base64url (no padding) of its SHA-256.</summary>
    internal static string S256(string codeVerifier) => Base64Url.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(codeVerifier)));

    /// <summary>
    /// The URL of a page Fox Login hosts for the application; redirect the browser to it.
    /// <paramref name="page"/> is <c>sign-in</c>, <c>sign-up</c> or <c>reset-password</c>;
    /// <paramref name="locale"/> <c>en</c>, <c>tr</c> or <c>de</c>. Keep <paramref name="state"/>
    /// (required) and the PKCE verifier; the page returns to <paramref name="redirectUri"/> with
    /// <c>code</c>, <c>state</c> and <c>fox_region</c> for <see cref="HandleHostedRedirectAsync"/>.
    /// </summary>
    public static string HostedSignInUrl(this FoxLoginFrontend fox, string redirectUri, string state, string codeChallenge, string page = "sign-in", string? locale = null)
    {
        page = string.IsNullOrEmpty(page) ? "sign-in" : page;
        if (!FoxLoginFrontend.HostedPages.Contains(page))
        {
            throw new FoxLoginError(0, "invalid_field", "page must be sign-in, sign-up or reset-password.",
                details: new Dictionary<string, object?> { ["field"] = "page" });
        }
        if (string.IsNullOrEmpty(state))
        {
            throw new FoxLoginError(0, "invalid_state", "state is required: keep it and compare it on return.");
        }
        var query = new List<(string, string)>
        {
            ("publishable_key", fox._key),
            ("redirect_uri", redirectUri),
            ("state", state),
            ("code_challenge", codeChallenge),
            ("code_challenge_method", "S256"),
        };
        if (!string.IsNullOrEmpty(locale)) query.Add(("locale", locale));
        return FoxLoginFrontend.BuildUrl(fox.EntryHost() + fox.PathNow(page switch { "sign-up" => "hosted.sign_up", "reset-password" => "hosted.reset_password", _ => "hosted.sign_in" }), query);
    }

    /// <summary>
    /// Exchanges the code a hosted page returned for a session, at the region in
    /// <c>fox_region</c> (<paramref name="region"/>). A refusal is <c>invalid_grant</c> (400)
    /// with <c>Details["reason"]</c>.
    /// </summary>
    public static async Task<SignInResult> ExchangeHostedCodeAsync(this FoxLoginFrontend fox, string code, string codeVerifier, string redirectUri, string? region = null, CancellationToken cancellationToken = default)
    {
        var host = string.IsNullOrWhiteSpace(region) ? null : await fox.HostOfAsync(region, cancellationToken).ConfigureAwait(false);
        return await fox.CompleteSignInAsync("client.hosted.token",
            new { code, code_verifier = codeVerifier, redirect_uri = redirectUri }, cancellationToken, host).ConfigureAwait(false);
    }

    /// <summary>
    /// Call on the page a hosted page returns to, with its full <paramref name="url"/> and what
    /// you kept. Returns null when the URL carries no <c>code</c>; throws <c>invalid_state</c>
    /// (400) unless its <c>state</c> is <paramref name="state"/>; otherwise exchanges the code at
    /// <c>fox_region</c> and signs the user in.
    /// </summary>
    public static async Task<SignInResult?> HandleHostedRedirectAsync(this FoxLoginFrontend fox, string url, string state, string codeVerifier, string redirectUri, CancellationToken cancellationToken = default)
    {
        var q = FoxLoginFrontend.ParseQuery(new Uri(url).Query);
        if (!q.TryGetValue("code", out var code) || string.IsNullOrEmpty(code)) return null;
        q.TryGetValue("state", out var returned);
        if (string.IsNullOrEmpty(state) || returned is null
            || !CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(returned), Encoding.UTF8.GetBytes(state)))
        {
            throw FoxLoginFrontend.InvalidStateError();
        }
        q.TryGetValue("fox_region", out var region);
        return await ExchangeHostedCodeAsync(fox, code, codeVerifier, redirectUri, region, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// The URL of the hosted sign-out page for the current session, at the user's region; null
    /// when nobody is signed in or the stored session has no id (sessions stored before 0.10).
    /// </summary>
    public static async Task<string?> HostedSignOutUrlAsync(this FoxLoginFrontend fox, string redirectUri, string? state = null, string? locale = null, CancellationToken cancellationToken = default)
    {
        await fox._loaded.ConfigureAwait(false);
        var session = fox.CurrentSession();
        if (session is null || string.IsNullOrEmpty(session.SessionId)) return null;
        var query = new List<(string, string)> { ("publishable_key", fox._key), ("redirect_uri", redirectUri), ("session_id", session.SessionId) };
        if (!string.IsNullOrEmpty(state)) query.Add(("state", state));
        if (!string.IsNullOrEmpty(locale)) query.Add(("locale", locale));
        var (_, path, _) = await fox.ResolveAsync("hosted.sign_out", null, null, cancellationToken).ConfigureAwait(false);
        var host = await fox.SessionHostAsync(session, cancellationToken).ConfigureAwait(false);
        return FoxLoginFrontend.BuildUrl(host + path, query);
    }
}
