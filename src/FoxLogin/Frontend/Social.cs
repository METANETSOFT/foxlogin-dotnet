using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using FoxLogin.Frontend.Hosted;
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
    /// modes. The URL always carries <c>state</c> and an S256 PKCE challenge: the client makes them
    /// (or takes your <paramref name="state"/>), keeps them 15 minutes in memory and
    /// <see cref="HandleRedirectAsync(FoxLoginFrontend, string, string?, CancellationToken)"/>
    /// checks them. <paramref name="country"/> is used when Google sign-in creates a new user.
    /// </summary>
    public static string GoogleSignInUrl(this FoxLoginFrontend fox, string redirectUri, string? state = null, string? country = null) =>
        GoogleSignInUrl(fox, redirectUri, state, country, codeChallenge: null);

    /// <summary>
    /// The same for an application that keeps the PKCE verifier itself (a web backend): sends
    /// <paramref name="state"/> (required then) and <paramref name="codeChallenge"/> and stores
    /// nothing. Make the pair with <see cref="FoxLoginHosted.CreatePkce"/> and pass the state and
    /// the verifier on return. Null lets the client make and keep them.
    /// </summary>
    public static string GoogleSignInUrl(this FoxLoginFrontend fox, string redirectUri, string? state, string? country, string? codeChallenge)
    {
        var url = $"{fox.EntryHost()}{fox.PathNow("oauth.google.start")}?publishable_key={Uri.EscapeDataString(fox._key)}&redirect_uri={Uri.EscapeDataString(redirectUri)}";
        var (sentState, challenge) = StartPair(fox, state, codeChallenge);
        url += "&state=" + Uri.EscapeDataString(sentState) + "&code_challenge=" + Uri.EscapeDataString(challenge) + "&code_challenge_method=S256";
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
    public static string OAuthSignInUrl(this FoxLoginFrontend fox, string provider, string redirectUri, string? state = null, string? country = null) =>
        OAuthSignInUrl(fox, provider, redirectUri, state, country, codeChallenge: null);

    /// <summary>
    /// The same for an application that keeps the PKCE verifier itself: see
    /// <see cref="GoogleSignInUrl(FoxLoginFrontend, string, string?, string?, string?)"/>.
    /// </summary>
    public static string OAuthSignInUrl(this FoxLoginFrontend fox, string provider, string redirectUri, string? state, string? country, string? codeChallenge)
    {
        if (!FoxLoginFrontend.SocialProviders.Contains(provider))
        {
            throw new FoxLoginError(0, "invalid_provider", "Provider must be one of: google, microsoft, github, apple.",
                details: new Dictionary<string, object?> { ["field"] = "provider" });
        }
        var query = new List<(string, string)> { ("publishable_key", fox._key), ("redirect_uri", redirectUri) };
        var (sentState, challenge) = StartPair(fox, state, codeChallenge);
        query.Add(("state", sentState));
        query.Add(("code_challenge", challenge));
        query.Add(("code_challenge_method", "S256"));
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
    public static Task<SignInResult> ExchangeGoogleCodeAsync(this FoxLoginFrontend fox, string code, string? region, CancellationToken cancellationToken = default) =>
        ExchangeGoogleCodeAsync(fox, code, region, codeVerifier: null, cancellationToken);

    /// <summary>
    /// The same with the PKCE verifier the application kept (null uses the client's, which is
    /// removed when the call succeeds).
    /// </summary>
    public static async Task<SignInResult> ExchangeGoogleCodeAsync(this FoxLoginFrontend fox, string code, string? region, string? codeVerifier, CancellationToken cancellationToken = default)
    {
        var own = !string.IsNullOrEmpty(codeVerifier);
        var pending = own ? null : LivePending(fox);
        var verifier = own ? codeVerifier : pending?.Verifier;
        var host = string.IsNullOrEmpty(region) ? null : await fox.HostOfAsync(region, cancellationToken).ConfigureAwait(false);
        object body = verifier is null ? new { code } : new { code, code_verifier = verifier };
        var result = await fox.CompleteSignInAsync("client.oauth.token", body, cancellationToken, host).ConfigureAwait(false);
        if (pending is not null)
        {
            // Only the pair that was used: a sign-in started meanwhile keeps its own.
            lock (fox._socialGate)
            {
                if (ReferenceEquals(fox._socialPending, pending)) fox._socialPending = null;
            }
        }
        return result;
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
    /// The <c>state</c> is compared with <paramref name="expectedState"/>, or with the one the
    /// client kept when it built the URL: a different one throws <c>invalid_state</c>, and so does
    /// a return that cannot be compared with any. A <c>fox_error</c> throws
    /// <see cref="FoxLoginError"/> with that code. <see cref="FoxLogin.FoxLoginClient.HandleRedirectAsync"/>
    /// handles both social returns and magic links.
    /// </summary>
    public static Task<GoogleRedirectResult?> HandleRedirectAsync(this FoxLoginFrontend fox, string url, string? expectedState = null, CancellationToken cancellationToken = default) =>
        HandleRedirectAsync(fox, url, expectedState, codeVerifier: null, cancellationToken);

    /// <summary>The same with the PKCE verifier the application kept (null uses the client's).</summary>
    public static async Task<GoogleRedirectResult?> HandleRedirectAsync(this FoxLoginFrontend fox, string url, string? expectedState, string? codeVerifier, CancellationToken cancellationToken = default)
    {
        var q = FoxLoginFrontend.ParseQuery(new Uri(url).Query);
        if (!q.ContainsKey("fox_code") && !q.ContainsKey("fox_status") && !q.ContainsKey("fox_error")) return null;

        var expected = string.IsNullOrEmpty(expectedState) ? LivePending(fox)?.State : expectedState;
        if (expected is not null && (!q.TryGetValue("state", out var state) || state != expected))
        {
            throw FoxLoginFrontend.InvalidStateError();
        }
        var failed = q.TryGetValue("fox_error", out var err) && !string.IsNullOrEmpty(err);
        // A provider's own error is reported as it is; nothing else passes without a state.
        if (expected is null && !failed) throw FoxLoginFrontend.InvalidStateError();
        if (failed)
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
        var result = await ExchangeGoogleCodeAsync(fox, code ?? "", region, codeVerifier, cancellationToken).ConfigureAwait(false);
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

    /// <summary>
    /// The state and challenge to send. Without <paramref name="codeChallenge"/> the client makes
    /// both (or uses <paramref name="state"/>), keeps them and reuses a live pair, so one URL per
    /// provider button stays valid.
    /// </summary>
    private static (string State, string Challenge) StartPair(FoxLoginFrontend fox, string? state, string? codeChallenge)
    {
        if (!string.IsNullOrEmpty(codeChallenge))
        {
            if (string.IsNullOrEmpty(state))
            {
                throw new FoxLoginError(0, "invalid_state", "Pass state together with codeChallenge.");
            }
            return (state, codeChallenge);
        }
        lock (fox._socialGate)
        {
            var kept = LivePending(fox);
            var sent = string.IsNullOrEmpty(state) ? kept?.State ?? FoxLoginHosted.CreatePkce().CodeVerifier : state;
            var verifier = kept?.Verifier ?? FoxLoginHosted.CreatePkce().CodeVerifier;
            fox._socialPending = new SocialPending(sent, verifier, DateTimeOffset.UtcNow);
            return (sent, FoxLoginHosted.S256(verifier));
        }
    }

    /// <summary>The social sign-in started in the last 15 minutes; null when none is.</summary>
    private static SocialPending? LivePending(FoxLoginFrontend fox)
    {
        var kept = fox._socialPending;
        return kept is not null && DateTimeOffset.UtcNow - kept.At < TimeSpan.FromMinutes(15) ? kept : null;
    }
}

/// <summary>State and PKCE verifier of a started social sign-in.</summary>
internal sealed record SocialPending(string State, string Verifier, DateTimeOffset At);
