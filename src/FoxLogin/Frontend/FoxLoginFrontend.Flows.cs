using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using FoxLogin.Internal;
using FoxLogin.Models;

namespace FoxLogin.Frontend;

// Core flows of contract 0.10 (sign-up in steps, reset links) and the internal helpers the
// feature units (FoxLogin.Frontend.Social, .MagicLink, .Passkeys, .Mfa, .Sms, .Hosted, .Invitations) use.
public partial class FoxLoginFrontend
{
    internal static readonly string[] SocialProviders = { "google", "microsoft", "github", "apple" };
    internal static readonly string[] HostedPages = { "sign-in", "sign-up", "reset-password" };
    private static readonly Regex TokenRegionPattern = new(@"^(prt|fit)_([a-z]{2})(?:[1-9][0-9]*)?_", RegexOptions.Compiled);

    internal static FoxLoginError EmptyResponse() => new(0, "empty_response", "The server returned an empty response.");

    internal static FoxLoginError InvalidStateError() => new(400, "invalid_state", "The sign-in did not start in this browser. Start again.");

    internal static void CheckProfilePhone(IReadOnlyDictionary<string, object?>? profile)
    {
        if (profile is not null && profile.TryGetValue("phone", out var phone) && phone is string p && p.Trim().Length > 0 && FoxLoginValidators.NormalizePhone(p) is null)
        {
            throw InvalidPhone();
        }
    }

    /// <summary>The host of the region a token names (<c>prt_tr_…</c>, <c>fit_eu_…</c>), or null (the entry host).</summary>
    internal async Task<string?> HostOfTokenAsync(string token, string prefix, CancellationToken cancellationToken)
    {
        var match = TokenRegionPattern.Match(token ?? "");
        return match.Success && match.Groups[1].Value == prefix
            ? await HostOfAsync(match.Groups[2].Value, cancellationToken).ConfigureAwait(false)
            : null;
    }

    /// <summary>The host to retry at for a 409 <c>wrong_region</c> answer, or null.</summary>
    internal string? WrongRegionHost(FoxLoginError e)
    {
        if (e.Code != "wrong_region" || !e.Details.TryGetValue("host", out var h) || h is not string host || host.Length == 0) return null;
        var region = (e.Details.TryGetValue("region", out var r) ? r?.ToString() : null) ?? "";
        return _hostOverrides.TryGetValue(region.ToUpperInvariant(), out var overridden) ? overridden : host.TrimEnd('/');
    }

    /// <summary>Posts, following one <c>wrong_region</c> answer. Returns the answer and the host that gave it.</summary>
    internal async Task<(T? Result, string Host)> PostFollowingRegionAsync<T>(string? host, string operationId, object body, CancellationToken cancellationToken)
    {
        await _discovery.CurrentAsync(cancellationToken).ConfigureAwait(false);
        host ??= EntryHost();
        try
        {
            return (await CallAsync<T>(operationId, body, cancellationToken, host).ConfigureAwait(false), host);
        }
        catch (FoxLoginError e) when (WrongRegionHost(e) is { } next)
        {
            return (await CallAsync<T>(operationId, body, cancellationToken, next).ConfigureAwait(false), next);
        }
    }

    /// <summary>A call for the signed-in user, at the region the account lives in (follows one <c>wrong_region</c> answer). Throws <c>signed_out</c> (401) without a session.</summary>
    internal async Task<T?> AuthedAsync<T>(string operationId, IReadOnlyDictionary<string, string>? pathParams, object? body, CancellationToken cancellationToken)
    {
        var token = await GetTokenAsync(cancellationToken).ConfigureAwait(false)
            ?? throw new FoxLoginError(401, "signed_out", "Sign in first.");
        return await AtAccountHostAsync<T>(operationId, pathParams, body, token, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>The host that issued an MFA token, else the entry host.</summary>
    internal string MfaHost(string mfaToken) => _mfaHosts.TryGetValue(mfaToken, out var h) ? h : EntryHost();

    internal static string BuildUrl(string baseUrl, IEnumerable<(string Key, string Value)> query) =>
        baseUrl + "?" + string.Join("&", query.Select(kv => Uri.EscapeDataString(kv.Key) + "=" + Uri.EscapeDataString(kv.Value)));

    // ---- sign-up in steps ----

    /// <summary>
    /// Sign-up in steps, step 1: emails a code to the address. Always resolves to
    /// <c>verification_sent</c>, also when the address already has an account. The request goes
    /// to the region of <paramref name="country"/> (and follows one <c>wrong_region</c> answer).
    /// A malformed email throws <c>invalid_email</c> (status 0) before anything is sent.
    /// </summary>
    public async Task<StatusResult> StartSignUpAsync(string email, string country, CancellationToken cancellationToken = default)
    {
        if (!FoxLoginValidators.IsValidEmail(email))
        {
            throw new FoxLoginError(0, "invalid_email", "Enter a valid email address.", details: new Dictionary<string, object?> { ["field"] = "email" });
        }
        var first = await HostOfAsync(await RegionForCountryAsync(country, cancellationToken).ConfigureAwait(false), cancellationToken).ConfigureAwait(false);
        var (_, host) = await PostFollowingRegionAsync<JsonElement>(first, "client.sign_up.start", new { email, country }, cancellationToken).ConfigureAwait(false);
        _emailHosts[EmailKey(email)] = host;
        return new StatusResult { Status = "verification_sent" };
    }

    /// <summary>Step 2 (optional): is the emailed code right? Resolves to <c>code_valid</c>; the code stays usable for <see cref="CompleteSignUpAsync(string, string, string, string?, IReadOnlyDictionary{string, object?}?, CancellationToken)"/>.</summary>
    public async Task<StatusResult> CheckSignUpCodeAsync(string email, string code, CancellationToken cancellationToken = default)
    {
        var host = await HostForEmailAsync(email, cancellationToken).ConfigureAwait(false);
        return await CallAsync<StatusResult>("client.sign_up.code", new { email, code }, cancellationToken, host).ConfigureAwait(false)
            ?? throw EmptyResponse();
    }

    /// <summary>
    /// Step 3: creates the account with the code, the password, and optionally the name and the
    /// values of the application's user fields, and signs in. A <c>phone</c> value that isn't an
    /// international number throws <c>invalid_field</c> (status 0) before anything is sent.
    /// </summary>
    public async Task<SignInResult> CompleteSignUpAsync(string email, string code, string password, string? name = null,
        IReadOnlyDictionary<string, object?>? profile = null, CancellationToken cancellationToken = default)
    {
        CheckProfilePhone(profile);
        var host = await HostForEmailAsync(email, cancellationToken).ConfigureAwait(false);
        var body = new Dictionary<string, object?> { ["email"] = email, ["code"] = code, ["password"] = password };
        if (name is not null) body["name"] = name;
        if (profile is not null) body["profile"] = profile;
        return await CompleteSignInAsync("client.sign_up.complete", body, cancellationToken, host).ConfigureAwait(false);
    }

    // ---- password reset by link ----

    /// <summary>Whether the token of a password reset link (<c>prt_…</c>) is still usable: resolves to <c>valid</c>. Sent to the region the token names.</summary>
    public async Task<StatusResult> CheckPasswordResetLinkAsync(string token, CancellationToken cancellationToken = default)
    {
        var host = await HostOfTokenAsync(token, "prt", cancellationToken).ConfigureAwait(false);
        return await CallAsync<StatusResult>("client.password_reset.link.check", new { token }, cancellationToken, host).ConfigureAwait(false)
            ?? throw EmptyResponse();
    }

    /// <summary>Sets the new password with the token of a reset link, ends all other sessions and signs in.</summary>
    public async Task<SignInResult> ConfirmPasswordResetLinkAsync(string token, string password, CancellationToken cancellationToken = default)
    {
        var host = await HostOfTokenAsync(token, "prt", cancellationToken).ConfigureAwait(false);
        return await CompleteSignInAsync("client.password_reset.link.confirm", new { token, password }, cancellationToken, host).ConfigureAwait(false);
    }

    /// <summary>Stores the access token a step-up returned; the refresh token stays.</summary>
    internal async Task ReplaceAccessTokenAsync(string accessToken, int expiresIn, string? sessionId, CancellationToken cancellationToken)
    {
        lock (_sessionGate)
        {
            if (_session is null) return;
            _session = _session with
            {
                AccessToken = accessToken,
                ExpiresAt = DateTimeOffset.UtcNow.AddSeconds(expiresIn),
                SessionId = string.IsNullOrEmpty(sessionId) ? _session.SessionId : sessionId,
            };
        }
        await PersistAsync(cancellationToken).ConfigureAwait(false);
        Emit();
    }
}
