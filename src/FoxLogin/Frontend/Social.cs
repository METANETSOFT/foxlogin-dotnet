using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using FoxLogin.Models;

namespace FoxLogin.Frontend.Social;

/// <summary>
/// Feature unit <c>FoxLogin.Frontend.Social</c>: sign-in with Google, Microsoft, GitHub and
/// Apple, and the page they return to. Extension methods on <see cref="FoxLoginFrontend"/>;
/// <c>using FoxLogin.Frontend.Social;</c> makes them available, and an application that never
/// calls them does not keep them after trimming.
/// </summary>
public static class FoxLoginSocial
{
    /// <summary>
    /// The URL that starts Google sign-in; redirect the browser to it. <paramref name="redirectUri"/>
    /// must be one of the application's redirect URLs. Fox Login picks the Google app itself (its
    /// own, or the application's own when set up in the dashboard), so the URL is the same in both
    /// modes. Keep <paramref name="state"/> in the user's session and compare it on return;
    /// <paramref name="country"/> is used when Google sign-in creates a new user.
    /// </summary>
    public static string GoogleSignInUrl(this FoxLoginFrontend fox, string redirectUri, string? state = null, string? country = null)
    {
        var url = $"{fox.EntryHost()}{fox.PathNow("oauth.google.start")}?publishable_key={Uri.EscapeDataString(fox._key)}&redirect_uri={Uri.EscapeDataString(redirectUri)}";
        if (!string.IsNullOrEmpty(state)) url += "&state=" + Uri.EscapeDataString(state);
        if (!string.IsNullOrEmpty(country)) url += "&country=" + Uri.EscapeDataString(country);
        return url;
    }

    /// <summary>
    /// The URL that starts sign-in with <paramref name="provider"/> (<c>google</c>,
    /// <c>microsoft</c>, <c>github</c> or <c>apple</c>); redirect the browser to it. The return
    /// is handled by <see cref="HandleRedirectAsync"/>, the same way for every provider. Any
    /// other provider throws <c>invalid_provider</c> (status 0, <c>Details["field"]</c>
    /// <c>provider</c>).
    /// </summary>
    public static string OAuthSignInUrl(this FoxLoginFrontend fox, string provider, string redirectUri, string? state = null, string? country = null)
    {
        if (!FoxLoginFrontend.SocialProviders.Contains(provider))
        {
            throw new FoxLoginError(0, "invalid_provider", "Provider must be one of: google, microsoft, github, apple.",
                details: new Dictionary<string, object?> { ["field"] = "provider" });
        }
        var query = new List<(string, string)> { ("publishable_key", fox._key), ("redirect_uri", redirectUri) };
        if (!string.IsNullOrEmpty(state)) query.Add(("state", state));
        if (!string.IsNullOrEmpty(country)) query.Add(("country", country));
        return FoxLoginFrontend.BuildUrl(fox.EntryHost() + fox.PathNow("oauth.start", new Dictionary<string, string> { ["provider"] = provider }), query);
    }

    /// <summary>
    /// On the redirect URI: exchanges the <c>fox_code</c> query parameter for a session, with the
    /// same result as <see cref="FoxLoginFrontend.SignInAsync"/>. When the return carries
    /// <c>fox_status=country_required</c> and <c>fox_ticket</c> instead, ask the user's country and
    /// call <see cref="CompleteGoogleSignUpAsync(FoxLoginFrontend, string, string?, IReadOnlyDictionary{string, object?}?, CancellationToken)"/>;
    /// <c>fox_error</c> means the sign-in did not finish. Pass the <c>fox_region</c> query
    /// parameter too, with the overload that takes a region.
    /// </summary>
    public static Task<SignInResult> ExchangeGoogleCodeAsync(this FoxLoginFrontend fox, string code, CancellationToken cancellationToken = default) =>
        ExchangeGoogleCodeAsync(fox, code, region: null, cancellationToken);

    /// <summary>
    /// Same as <see cref="ExchangeGoogleCodeAsync(FoxLoginFrontend, string, CancellationToken)"/>, at the host of
    /// <paramref name="region"/>: the <c>fox_region</c> query parameter (<c>eu</c>, <c>tr</c>) of
    /// the redirect URI, the region that issued the code. Null uses the entry host.
    /// </summary>
    public static async Task<SignInResult> ExchangeGoogleCodeAsync(this FoxLoginFrontend fox, string code, string? region, CancellationToken cancellationToken = default)
    {
        var host = string.IsNullOrEmpty(region) ? null : await fox.HostOfAsync(region, cancellationToken).ConfigureAwait(false);
        return await fox.CompleteSignInAsync("client.oauth.token", new { code }, cancellationToken, host).ConfigureAwait(false);
    }

    /// <summary>
    /// On the redirect URI, with the full URL a social sign-in (Google, Microsoft, GitHub, Apple)
    /// returned to: returns null when the URL is not a social Fox Login return (a magic link,
    /// <c>fox_magic</c>, is not one: see <c>FoxLogin.Frontend.MagicLink</c>); otherwise exchanges
    /// <c>fox_code</c> at <c>fox_region</c> (<c>signed_in</c> / <c>mfa_required</c> /
    /// <c>mfa_setup_required</c>), or, for a new user, asks first: <c>country_required</c> (the
    /// country) or <c>profile_required</c> (the application's required fields in
    /// <see cref="GoogleRedirectResult.Fields"/>, plus the country when
    /// <see cref="GoogleRedirectResult.Country"/> is null). Then call
    /// <see cref="CompleteGoogleSignUpAsync(FoxLoginFrontend, string, string?, IReadOnlyDictionary{string, object?}?, CancellationToken)"/>.
    /// Pass the <paramref name="expectedState"/> you kept for <see cref="GoogleSignInUrl"/>: a
    /// different <c>state</c> throws <c>invalid_state</c>. A <c>fox_error</c> throws
    /// <see cref="FoxLoginError"/> with that code. <see cref="FoxLogin.FoxLoginClient.HandleRedirectAsync"/>
    /// handles both social returns and magic links.
    /// </summary>
    public static async Task<GoogleRedirectResult?> HandleRedirectAsync(this FoxLoginFrontend fox, string url, string? expectedState = null, CancellationToken cancellationToken = default)
    {
        var q = FoxLoginFrontend.ParseQuery(new Uri(url).Query);
        if (!q.ContainsKey("fox_code") && !q.ContainsKey("fox_status") && !q.ContainsKey("fox_error")) return null;

        if (!string.IsNullOrEmpty(expectedState) && (!q.TryGetValue("state", out var state) || state != expectedState))
        {
            throw FoxLoginFrontend.InvalidStateError();
        }
        if (q.TryGetValue("fox_error", out var err) && !string.IsNullOrEmpty(err))
        {
            throw new FoxLoginError(400, err, $"The sign-in did not finish ({err}).", retryable: err is not ("access_denied" or "email_not_verified"));
        }
        q.TryGetValue("fox_status", out var status);
        q.TryGetValue("fox_ticket", out var ticket);
        if (status == GoogleRedirectResult.CountryRequiredStatus)
        {
            return new GoogleRedirectResult { Status = status, Ticket = ticket ?? "" };
        }
        if (status == GoogleRedirectResult.ProfileRequiredStatus)
        {
            q.TryGetValue("fox_fields", out var fields);
            q.TryGetValue("fox_country", out var country);
            return new GoogleRedirectResult
            {
                Status = status,
                Ticket = ticket ?? "",
                Fields = (fields ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries).ToList(),
                Country = string.IsNullOrEmpty(country) ? null : country,
            };
        }
        q.TryGetValue("fox_code", out var code);
        q.TryGetValue("fox_region", out var region);
        var result = await ExchangeGoogleCodeAsync(fox, code ?? "", region, cancellationToken).ConfigureAwait(false);
        return new GoogleRedirectResult { Status = result.Status, SignIn = result };
    }

    /// <summary>New Google user: creates the account in the chosen country and signs in.</summary>
    public static Task<SignInResult> CompleteGoogleSignUpAsync(this FoxLoginFrontend fox, string ticket, string country, CancellationToken cancellationToken = default) =>
        CompleteGoogleSignUpAsync(fox, ticket, country, profile: null, cancellationToken);

    /// <summary>
    /// New Google user: creates the account and signs in. <paramref name="country"/> is needed
    /// unless the redirect carried one (null leaves it out); <paramref name="profile"/> holds the
    /// required fields from <c>profile_required</c> (and optional ones). A <c>phone</c> value that
    /// isn't an international number throws <c>invalid_field</c> (status 0) before anything is
    /// sent. Field errors (<c>missing_field</c>, <c>invalid_field</c>, <c>field_taken</c>) can be
    /// fixed and sent again with the same ticket.
    /// </summary>
    public static Task<SignInResult> CompleteGoogleSignUpAsync(this FoxLoginFrontend fox, string ticket, string? country, IReadOnlyDictionary<string, object?>? profile, CancellationToken cancellationToken = default)
    {
        FoxLoginFrontend.CheckProfilePhone(profile);
        var body = new Dictionary<string, object?> { ["ticket"] = ticket };
        if (country is not null) body["country"] = country;
        if (profile is not null) body["profile"] = profile;
        return fox.CompleteSignInAsync("client.oauth.complete", body, cancellationToken);
    }
}
