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

namespace FoxLogin;

// Contract 0.10: sign-up in steps, reset links, step-up, invitations, other providers, magic
// links, SMS as a second factor, passkeys and hosted pages.
public sealed partial class FoxLoginClient
{
    private static readonly string[] SocialProviders = { "google", "microsoft", "github", "apple" };
    private static readonly string[] HostedPages = { "sign-in", "sign-up", "reset-password" };
    private static readonly Regex TokenRegionPattern = new(@"^(prt|fit)_([a-z]{2})_", RegexOptions.Compiled);

    private static FoxLoginError EmptyResponse() => new(0, "empty_response", "The server returned an empty response.");

    private static FoxLoginError InvalidStateError() => new(400, "invalid_state", "The sign-in did not start in this browser. Start again.");

    private static void CheckProfilePhone(IReadOnlyDictionary<string, object?>? profile)
    {
        if (profile is not null && profile.TryGetValue("phone", out var phone) && phone is string p && p.Trim().Length > 0 && FoxLoginValidators.NormalizePhone(p) is null)
        {
            throw InvalidPhone();
        }
    }

    /// <summary>The host of the region a token names (<c>prt_tr_…</c>, <c>fit_eu_…</c>), or the entry host.</summary>
    private async Task<string> HostOfTokenAsync(string token, string prefix, CancellationToken cancellationToken)
    {
        var match = TokenRegionPattern.Match(token ?? "");
        return match.Success && match.Groups[1].Value == prefix
            ? await HostOfAsync(match.Groups[2].Value, cancellationToken).ConfigureAwait(false)
            : BaseUrl;
    }

    /// <summary>The host to retry at for a 409 <c>wrong_region</c> answer, or null.</summary>
    private string? WrongRegionHost(FoxLoginError e)
    {
        if (e.Code != "wrong_region" || !e.Details.TryGetValue("host", out var h) || h is not string host || host.Length == 0) return null;
        var region = (e.Details.TryGetValue("region", out var r) ? r?.ToString() : null) ?? "";
        return _hostOverrides.TryGetValue(region.ToUpperInvariant(), out var overridden) ? overridden : host.TrimEnd('/');
    }

    /// <summary>Posts, following one <c>wrong_region</c> answer. Returns the answer and the host that gave it.</summary>
    private async Task<(T? Result, string Host)> PostFollowingRegionAsync<T>(string host, string path, object body, CancellationToken cancellationToken)
    {
        try
        {
            return (await PostAsync<T>(path, body, cancellationToken, host).ConfigureAwait(false), host);
        }
        catch (FoxLoginError e) when (WrongRegionHost(e) is { } next)
        {
            return (await PostAsync<T>(path, body, cancellationToken, next).ConfigureAwait(false), next);
        }
    }

    /// <summary>A call for the signed-in user, at their region. Throws <c>signed_out</c> (401) without a session.</summary>
    private async Task<T?> AuthedAsync<T>(HttpMethod method, string path, object? body, CancellationToken cancellationToken)
    {
        var token = await GetTokenAsync(cancellationToken).ConfigureAwait(false)
            ?? throw new FoxLoginError(401, "signed_out", "Sign in first.");
        var host = await SessionHostAsync(CurrentSession(), cancellationToken).ConfigureAwait(false);
        return await JsonHttp.SendAsync<T>(
            _httpClient,
            method,
            host + path,
            new Dictionary<string, string> { ["X-Fox-Publishable-Key"] = _key, ["Authorization"] = "Bearer " + token },
            body,
            cancellationToken).ConfigureAwait(false);
    }

    private string MfaHost(string mfaToken) => _mfaHosts.TryGetValue(mfaToken, out var h) ? h : BaseUrl;

    private static string BuildUrl(string baseUrl, IEnumerable<(string Key, string Value)> query) =>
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
        var (_, host) = await PostFollowingRegionAsync<JsonElement>(first, "/v1/client/sign_up/start", new { email, country }, cancellationToken).ConfigureAwait(false);
        _emailHosts[EmailKey(email)] = host;
        return new StatusResult { Status = "verification_sent" };
    }

    /// <summary>Step 2 (optional): is the emailed code right? Resolves to <c>code_valid</c>; the code stays usable for <see cref="CompleteSignUpAsync"/>.</summary>
    public async Task<StatusResult> CheckSignUpCodeAsync(string email, string code, CancellationToken cancellationToken = default)
    {
        var host = await HostForEmailAsync(email, cancellationToken).ConfigureAwait(false);
        return await PostAsync<StatusResult>("/v1/client/sign_up/code", new { email, code }, cancellationToken, host).ConfigureAwait(false)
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
        return await CompleteSignInAsync("/v1/client/sign_up/complete", body, cancellationToken, host).ConfigureAwait(false);
    }

    // ---- password reset by link ----

    /// <summary>Whether the token of a password reset link (<c>prt_…</c>) is still usable: resolves to <c>valid</c>. Sent to the region the token names.</summary>
    public async Task<StatusResult> CheckPasswordResetLinkAsync(string token, CancellationToken cancellationToken = default)
    {
        var host = await HostOfTokenAsync(token, "prt", cancellationToken).ConfigureAwait(false);
        return await PostAsync<StatusResult>("/v1/client/password_reset/link/check", new { token }, cancellationToken, host).ConfigureAwait(false)
            ?? throw EmptyResponse();
    }

    /// <summary>Sets the new password with the token of a reset link, ends all other sessions and signs in.</summary>
    public async Task<SignInResult> ConfirmPasswordResetLinkAsync(string token, string password, CancellationToken cancellationToken = default)
    {
        var host = await HostOfTokenAsync(token, "prt", cancellationToken).ConfigureAwait(false);
        return await CompleteSignInAsync("/v1/client/password_reset/link/confirm", new { token, password }, cancellationToken, host).ConfigureAwait(false);
    }

    // ---- step-up ----

    /// <summary>
    /// The signed-in user confirms it is them, with their <paramref name="password"/> or a
    /// second-factor <paramref name="code"/> (TOTP, recovery or SMS; give exactly one). The
    /// stored access token is replaced with a fresh one whose <c>auth_time</c> (and
    /// <c>mfa_time</c> for a code) is now; the refresh token stays. Call it when your backend
    /// answers <c>step_up_required</c> (see <see cref="FoxLoginTokenVerifier.RequireFreshAuth"/>),
    /// then send the request again.
    /// </summary>
    public async Task<StepUpResult> StepUpAsync(string? password = null, string? code = null, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrEmpty(password) == string.IsNullOrEmpty(code))
        {
            throw new FoxLoginError(0, "invalid_field", "Give the password or a code, not both.", details: new Dictionary<string, object?> { ["field"] = password is null ? "password" : "code" });
        }
        object body = string.IsNullOrEmpty(password) ? new { code } : new { password };
        var r = await AuthedAsync<JsonElement>(HttpMethod.Post, "/v1/client/step_up", body, cancellationToken).ConfigureAwait(false);
        if (r.ValueKind != JsonValueKind.Object) throw EmptyResponse();
        var accessToken = r.TryGetProperty("access_token", out var at) && at.ValueKind == JsonValueKind.String ? at.GetString() : null;
        if (!string.IsNullOrEmpty(accessToken))
        {
            var expiresIn = r.TryGetProperty("expires_in", out var ei) && ei.TryGetInt32(out var seconds) ? seconds : 0;
            var sessionId = r.TryGetProperty("session_id", out var sid) && sid.ValueKind == JsonValueKind.String ? sid.GetString() : null;
            await ReplaceAccessTokenAsync(accessToken, expiresIn, sessionId, cancellationToken).ConfigureAwait(false);
        }
        return r.Deserialize<StepUpResult>() ?? throw EmptyResponse();
    }

    /// <summary>Stores the access token a step-up returned; the refresh token stays.</summary>
    private async Task ReplaceAccessTokenAsync(string accessToken, int expiresIn, string? sessionId, CancellationToken cancellationToken)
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

    // ---- invitations ----

    /// <summary>
    /// What an invitation link (<c>fit_…</c> token) invites to: the application, the email, the
    /// country, the fields to fill in and whether a password is needed. Sent to the region the
    /// token names (following one <c>wrong_region</c> answer).
    /// </summary>
    public async Task<InvitationInfo> LookupInvitationAsync(string token, CancellationToken cancellationToken = default)
    {
        var host = await HostOfTokenAsync(token, "fit", cancellationToken).ConfigureAwait(false);
        var (info, _) = await PostFollowingRegionAsync<InvitationInfo>(host, "/v1/client/invitations/lookup", new { token }, cancellationToken).ConfigureAwait(false);
        return info ?? throw EmptyResponse();
    }

    /// <summary>
    /// Accepts an invitation: creates the account (the email is already verified) and signs in.
    /// <paramref name="password"/> when <see cref="InvitationInfo.Password"/> asks for one.
    /// </summary>
    public async Task<SignInResult> AcceptInvitationAsync(string token, string? password = null, string? name = null,
        IReadOnlyDictionary<string, object?>? profile = null, CancellationToken cancellationToken = default)
    {
        CheckProfilePhone(profile);
        var body = new Dictionary<string, object?> { ["token"] = token };
        if (password is not null) body["password"] = password;
        if (name is not null) body["name"] = name;
        if (profile is not null) body["profile"] = profile;
        var host = await HostOfTokenAsync(token, "fit", cancellationToken).ConfigureAwait(false);
        try
        {
            return await CompleteSignInAsync("/v1/client/invitations/accept", body, cancellationToken, host).ConfigureAwait(false);
        }
        catch (FoxLoginError e) when (WrongRegionHost(e) is { } next)
        {
            return await CompleteSignInAsync("/v1/client/invitations/accept", body, cancellationToken, next).ConfigureAwait(false);
        }
    }

    // ---- providers and magic links ----

    /// <summary>
    /// The URL that starts sign-in with <paramref name="provider"/> (<c>google</c>,
    /// <c>microsoft</c>, <c>github</c> or <c>apple</c>); redirect the browser to it. The return
    /// is handled by <see cref="HandleRedirectAsync"/>, the same way for every provider. Any
    /// other provider throws <c>invalid_provider</c> (status 0, <c>Details["field"]</c>
    /// <c>provider</c>).
    /// </summary>
    public string OAuthSignInUrl(string provider, string redirectUri, string? state = null, string? country = null)
    {
        if (!SocialProviders.Contains(provider))
        {
            throw new FoxLoginError(0, "invalid_provider", "Provider must be one of: google, microsoft, github, apple.",
                details: new Dictionary<string, object?> { ["field"] = "provider" });
        }
        var query = new List<(string, string)> { ("publishable_key", _key), ("redirect_uri", redirectUri) };
        if (!string.IsNullOrEmpty(state)) query.Add(("state", state));
        if (!string.IsNullOrEmpty(country)) query.Add(("country", country));
        return BuildUrl($"{BaseUrl}/v1/oauth/{provider}/start", query);
    }

    /// <summary>
    /// Emails a sign-in link. <paramref name="redirectUri"/> is the page of yours the link returns
    /// to (one of the application's redirect URLs), with <c>fox_magic</c> and <c>fox_region</c>
    /// in the query: <see cref="HandleRedirectAsync"/> signs in there. Always resolves to
    /// <c>link_sent</c>.
    /// </summary>
    public async Task<StatusResult> SendMagicLinkAsync(string email, string redirectUri, CancellationToken cancellationToken = default)
    {
        var host = await HostForEmailAsync(email, cancellationToken).ConfigureAwait(false);
        return await PostAsync<StatusResult>("/v1/client/sign_in/magic_link", new { email, redirect_uri = redirectUri }, cancellationToken, host).ConfigureAwait(false)
            ?? new StatusResult { Status = "link_sent" };
    }

    /// <summary>
    /// Signs in with the token of a magic link (<c>fox_magic</c>), at the region the link names
    /// (<c>fox_region</c>). <see cref="HandleRedirectAsync"/> does this for you. There is no state
    /// check: the link may be opened in another browser than the one that asked for it.
    /// </summary>
    public async Task<SignInResult> SignInWithMagicLinkAsync(string token, string? region = null, CancellationToken cancellationToken = default)
    {
        var host = string.IsNullOrWhiteSpace(region) ? BaseUrl : await HostOfAsync(region, cancellationToken).ConfigureAwait(false);
        return await CompleteSignInAsync("/v1/client/sign_in/magic_link/verify", new { token }, cancellationToken, host).ConfigureAwait(false);
    }

    // ---- SMS as a second factor ----

    /// <summary>
    /// Texts the code during a sign-in that returned <c>mfa_required</c> with <c>sms</c> in
    /// <see cref="SignInResult.Factors"/>. Then call
    /// <see cref="VerifyMfaAsync(string, string, string?, CancellationToken)"/> with factor <c>sms</c>.
    /// </summary>
    public async Task<StatusResult> SendMfaSmsCodeAsync(string mfaToken, CancellationToken cancellationToken = default) =>
        await PostAsync<StatusResult>("/v1/client/sign_in/mfa/sms", new { mfa_token = mfaToken }, cancellationToken, MfaHost(mfaToken)).ConfigureAwait(false)
        ?? new StatusResult { Status = "code_sent" };

    /// <summary>
    /// Starts SMS two-factor setup: texts a code to <paramref name="phone"/>. For the signed-in
    /// user, or with <paramref name="mfaToken"/> from <c>mfa_setup_required</c>. A malformed
    /// number throws <c>invalid_field</c> (status 0) before anything is sent.
    /// </summary>
    public async Task<StatusResult> SetupSmsMfaAsync(string phone, string? mfaToken = null, CancellationToken cancellationToken = default)
    {
        var normalized = FoxLoginValidators.NormalizePhone(phone) ?? throw InvalidPhone();
        return await MfaCallAsync<StatusResult>("/v1/client/mfa/sms/setup", new Dictionary<string, object?> { ["phone"] = normalized }, mfaToken, cancellationToken).ConfigureAwait(false)
            ?? new StatusResult { Status = "code_sent" };
    }

    /// <summary>
    /// Turns SMS two-factor on with the texted code. With <paramref name="mfaToken"/> the waiting
    /// sign-in finishes too: the session is stored and <see cref="SmsMfaEnableResult.User"/> is set.
    /// </summary>
    public async Task<SmsMfaEnableResult> EnableSmsMfaAsync(string code, string? mfaToken = null, CancellationToken cancellationToken = default)
    {
        var r = await MfaCallAsync<JsonElement>("/v1/client/mfa/sms/enable", new Dictionary<string, object?> { ["code"] = code }, mfaToken, cancellationToken).ConfigureAwait(false);
        if (r.ValueKind != JsonValueKind.Object) throw EmptyResponse();
        var phone = r.TryGetProperty("phone", out var p) && p.ValueKind == JsonValueKind.String ? p.GetString() ?? "" : "";
        User? user = null;
        if (mfaToken is not null && r.TryGetProperty("access_token", out _) && r.TryGetProperty("user", out _))
        {
            var session = r.Deserialize<Session>() ?? throw EmptyResponse();
            var host = MfaHost(mfaToken);
            _mfaHosts.TryRemove(mfaToken, out _);
            await SaveAsync(session.User, session.ToTokenPair(), cancellationToken, host).ConfigureAwait(false);
            user = session.User;
        }
        return new SmsMfaEnableResult { Phone = phone, User = user };
    }

    /// <summary>Texts a code to the signed-in user's two-factor phone (to remove the factor, or for <see cref="StepUpAsync"/>).</summary>
    public async Task<StatusResult> SendSmsMfaCodeAsync(CancellationToken cancellationToken = default) =>
        await MfaCallAsync<StatusResult>("/v1/client/mfa/sms/send", new Dictionary<string, object?>(), null, cancellationToken).ConfigureAwait(false)
        ?? new StatusResult { Status = "code_sent" };

    /// <summary>Turns SMS two-factor off for the signed-in user; needs a current code.</summary>
    public async Task RemoveSmsMfaAsync(string code, CancellationToken cancellationToken = default) =>
        await MfaCallAsync<JsonElement>("/v1/client/mfa/sms/remove", new Dictionary<string, object?> { ["code"] = code }, null, cancellationToken).ConfigureAwait(false);

    // ---- passkeys ----
    //
    // .NET has no WebAuthn prompt of its own. Hand PasskeyChallenge.Options to the platform's
    // authenticator API (in a browser: navigator.credentials.create / .get with its publicKey)
    // and send the credential's JSON (toJSON()) back as `credential`.

    /// <summary>Step 1 of the signed-in user adding a passkey: the creation options.</summary>
    public async Task<PasskeyChallenge> StartPasskeyRegistrationAsync(CancellationToken cancellationToken = default) =>
        await AuthedAsync<PasskeyChallenge>(HttpMethod.Post, "/v1/client/passkeys/register/start", null, cancellationToken).ConfigureAwait(false)
        ?? throw EmptyResponse();

    /// <summary>Step 2: the authenticator's answer (<paramref name="credential"/>, any JSON-serialisable value such as a <see cref="JsonElement"/>). Returns the new passkey.</summary>
    public async Task<Passkey> FinishPasskeyRegistrationAsync(string passkeyToken, object credential, string? name = null, CancellationToken cancellationToken = default)
    {
        var body = new Dictionary<string, object?> { ["passkey_token"] = passkeyToken, ["credential"] = credential };
        if (!string.IsNullOrEmpty(name)) body["name"] = name;
        return await AuthedAsync<Passkey>(HttpMethod.Post, "/v1/client/passkeys/register/finish", body, cancellationToken).ConfigureAwait(false)
            ?? throw EmptyResponse();
    }

    /// <summary>The signed-in user's passkeys.</summary>
    public async Task<IReadOnlyList<Passkey>> ListPasskeysAsync(CancellationToken cancellationToken = default)
    {
        var list = await AuthedAsync<PasskeyList>(HttpMethod.Get, "/v1/client/passkeys", null, cancellationToken).ConfigureAwait(false);
        return list?.Data ?? new List<Passkey>();
    }

    /// <summary>Renames one of the signed-in user's passkeys.</summary>
    public async Task<Passkey> RenamePasskeyAsync(string id, string name, CancellationToken cancellationToken = default) =>
        await AuthedAsync<Passkey>(HttpMethod.Patch, "/v1/client/passkeys/" + Uri.EscapeDataString(id), new { name }, cancellationToken).ConfigureAwait(false)
        ?? throw EmptyResponse();

    /// <summary>Removes one of the signed-in user's passkeys.</summary>
    public async Task DeletePasskeyAsync(string id, CancellationToken cancellationToken = default) =>
        await AuthedAsync<JsonElement>(HttpMethod.Delete, "/v1/client/passkeys/" + Uri.EscapeDataString(id), null, cancellationToken).ConfigureAwait(false);

    /// <summary>Starts a sign-in with a passkey, with no email typed: the request options.</summary>
    public async Task<PasskeyChallenge> StartPasskeySignInAsync(CancellationToken cancellationToken = default) =>
        await JsonHttp.SendAsync<PasskeyChallenge>(
            _httpClient,
            HttpMethod.Post,
            BaseUrl + "/v1/client/sign_in/passkey",
            new Dictionary<string, string> { ["X-Fox-Publishable-Key"] = _key },
            null,
            cancellationToken).ConfigureAwait(false)
        ?? throw EmptyResponse();

    /// <summary>Sends the authenticator's answer and signs the user in.</summary>
    public Task<SignInResult> FinishPasskeySignInAsync(string passkeyToken, object credential, CancellationToken cancellationToken = default) =>
        CompleteSignInAsync("/v1/client/sign_in/passkey/verify", new { passkey_token = passkeyToken, credential }, cancellationToken, BaseUrl);

    /// <summary>
    /// The request options for the user's passkey during a sign-in that returned
    /// <c>mfa_required</c> with <c>passkey</c> in <see cref="SignInResult.Factors"/>.
    /// </summary>
    public async Task<PasskeyChallenge> StartPasskeyMfaAsync(string mfaToken, CancellationToken cancellationToken = default) =>
        await PostAsync<PasskeyChallenge>("/v1/client/sign_in/mfa/passkey", new { mfa_token = mfaToken }, cancellationToken, MfaHost(mfaToken)).ConfigureAwait(false)
        ?? throw EmptyResponse();

    /// <summary>Uses the passkey as the second factor: finishes the sign-in, stores the session and returns the user.</summary>
    public async Task<User> FinishPasskeyMfaAsync(string mfaToken, string passkeyToken, object credential, CancellationToken cancellationToken = default)
    {
        var host = MfaHost(mfaToken);
        var session = await PostAsync<Session>("/v1/client/sign_in/mfa/passkey/verify",
                new { mfa_token = mfaToken, passkey_token = passkeyToken, credential }, cancellationToken, host).ConfigureAwait(false)
            ?? throw EmptyResponse();
        _mfaHosts.TryRemove(mfaToken, out _);
        await SaveAsync(session.User, session.ToTokenPair(), cancellationToken, host).ConfigureAwait(false);
        return session.User;
    }

    // ---- hosted pages ----

    /// <summary>A random PKCE code verifier (43 characters) and its S256 challenge, for the hosted pages.</summary>
    public static Pkce CreatePkce()
    {
        var verifier = Base64Url.Encode(RandomNumberGenerator.GetBytes(32));
        var challenge = Base64Url.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)));
        return new Pkce(verifier, challenge);
    }

    /// <summary>
    /// The URL of a page Fox Login hosts for the application; redirect the browser to it.
    /// <paramref name="page"/> is <c>sign-in</c>, <c>sign-up</c> or <c>reset-password</c>;
    /// <paramref name="locale"/> <c>en</c>, <c>tr</c> or <c>de</c>. Keep <paramref name="state"/>
    /// (required) and the PKCE verifier; the page returns to <paramref name="redirectUri"/> with
    /// <c>code</c>, <c>state</c> and <c>fox_region</c> for <see cref="HandleHostedRedirectAsync"/>.
    /// </summary>
    public string HostedSignInUrl(string redirectUri, string state, string codeChallenge, string page = "sign-in", string? locale = null)
    {
        page = string.IsNullOrEmpty(page) ? "sign-in" : page;
        if (!HostedPages.Contains(page))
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
            ("publishable_key", _key),
            ("redirect_uri", redirectUri),
            ("state", state),
            ("code_challenge", codeChallenge),
            ("code_challenge_method", "S256"),
        };
        if (!string.IsNullOrEmpty(locale)) query.Add(("locale", locale));
        return BuildUrl($"{BaseUrl}/hosted/{page}", query);
    }

    /// <summary>
    /// Exchanges the code a hosted page returned for a session, at the region in
    /// <c>fox_region</c> (<paramref name="region"/>). A refusal is <c>invalid_grant</c> (400)
    /// with <c>Details["reason"]</c>.
    /// </summary>
    public async Task<SignInResult> ExchangeHostedCodeAsync(string code, string codeVerifier, string redirectUri, string? region = null, CancellationToken cancellationToken = default)
    {
        var host = string.IsNullOrWhiteSpace(region) ? BaseUrl : await HostOfAsync(region, cancellationToken).ConfigureAwait(false);
        return await CompleteSignInAsync("/v1/client/hosted/token",
            new { code, code_verifier = codeVerifier, redirect_uri = redirectUri }, cancellationToken, host).ConfigureAwait(false);
    }

    /// <summary>
    /// Call on the page a hosted page returns to, with its full <paramref name="url"/> and what
    /// you kept. Returns null when the URL carries no <c>code</c>; throws <c>invalid_state</c>
    /// (400) unless its <c>state</c> is <paramref name="state"/>; otherwise exchanges the code at
    /// <c>fox_region</c> and signs the user in.
    /// </summary>
    public async Task<SignInResult?> HandleHostedRedirectAsync(string url, string state, string codeVerifier, string redirectUri, CancellationToken cancellationToken = default)
    {
        var q = ParseQuery(new Uri(url).Query);
        if (!q.TryGetValue("code", out var code) || string.IsNullOrEmpty(code)) return null;
        q.TryGetValue("state", out var returned);
        if (string.IsNullOrEmpty(state) || returned is null
            || !CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(returned), Encoding.UTF8.GetBytes(state)))
        {
            throw InvalidStateError();
        }
        q.TryGetValue("fox_region", out var region);
        return await ExchangeHostedCodeAsync(code, codeVerifier, redirectUri, region, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// The URL of the hosted sign-out page for the current session, at the user's region; null
    /// when nobody is signed in or the stored session has no id (sessions stored before 0.10).
    /// </summary>
    public async Task<string?> HostedSignOutUrlAsync(string redirectUri, string? state = null, string? locale = null, CancellationToken cancellationToken = default)
    {
        await _loaded.ConfigureAwait(false);
        var session = CurrentSession();
        if (session is null || string.IsNullOrEmpty(session.SessionId)) return null;
        var query = new List<(string, string)> { ("publishable_key", _key), ("redirect_uri", redirectUri), ("session_id", session.SessionId) };
        if (!string.IsNullOrEmpty(state)) query.Add(("state", state));
        if (!string.IsNullOrEmpty(locale)) query.Add(("locale", locale));
        var host = await SessionHostAsync(session, cancellationToken).ConfigureAwait(false);
        return BuildUrl(host + "/hosted/sign-out", query);
    }
}
