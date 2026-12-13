using System;
using System.Collections.Generic;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using FoxLogin.Internal;
using FoxLogin.Models;

namespace FoxLogin.Frontend.Mfa;

/// <summary>
/// Feature unit <c>FoxLogin.Frontend.Mfa</c>: the authenticator app (TOTP), SMS as a second
/// factor and step-up. Extension methods on <see cref="FoxLoginFrontend"/>. The second sign-in
/// step with a code (<see cref="FoxLoginFrontend.VerifyMfaAsync(string, string, CancellationToken)"/>)
/// is in the core.
/// </summary>
public static class FoxLoginMfa
{
    /// <summary>
    /// Starts two-factor setup: returns the secret and an <c>otpauth://</c> URL to show as a QR
    /// code. For the signed-in user, or with <paramref name="mfaToken"/> from
    /// <c>mfa_setup_required</c> during a sign-in in an application that requires two-factor. Not
    /// active until <see cref="EnableTotpAsync"/>.
    /// </summary>
    public static async Task<TotpSetup> SetupTotpAsync(this FoxLoginFrontend fox, string? mfaToken = null, CancellationToken cancellationToken = default) =>
        await fox.MfaCallAsync<TotpSetup>("client.mfa.totp.setup", new Dictionary<string, object?>(), mfaToken, cancellationToken).ConfigureAwait(false)
        ?? throw FoxLoginFrontend.EmptyResponse();

    /// <summary>
    /// Turns two-factor on with the first <paramref name="code"/> from the authenticator app.
    /// Returns the one-time recovery codes (empty when the application turned them off) — show
    /// them once. With <paramref name="mfaToken"/> the waiting sign-in finishes too: the session is
    /// stored and <see cref="TotpEnableResult.User"/> is the signed-in user.
    /// </summary>
    public static async Task<TotpEnableResult> EnableTotpAsync(this FoxLoginFrontend fox, string code, string? mfaToken = null, CancellationToken cancellationToken = default)
    {
        var r = await fox.MfaCallAsync<TotpEnableResponse>("client.mfa.totp.enable", new Dictionary<string, object?> { ["code"] = code }, mfaToken, cancellationToken).ConfigureAwait(false)
            ?? new TotpEnableResponse();
        User? user = null;
        if (mfaToken is not null && r.User is not null && r.AccessToken is not null)
        {
            var host = fox.MfaHost(mfaToken);
            fox._mfaHosts.TryRemove(mfaToken, out _);
            var tokens = new TokenPair
            {
                SessionId = r.SessionId ?? "",
                AccessToken = r.AccessToken,
                RefreshToken = r.RefreshToken ?? "",
                TokenType = r.TokenType ?? "Bearer",
                ExpiresIn = r.ExpiresIn,
            };
            await fox.SaveAsync(r.User, tokens, cancellationToken, host).ConfigureAwait(false);
            user = r.User;
        }
        return new TotpEnableResult { RecoveryCodes = r.RecoveryCodes ?? new List<string>(), User = user };
    }

    /// <summary>Turns two-factor off for the signed-in user; needs a current code (or a recovery code).</summary>
    public static async Task DisableTotpAsync(this FoxLoginFrontend fox, string code, CancellationToken cancellationToken = default) =>
        await fox.MfaCallAsync<object>("client.mfa.totp.disable", new Dictionary<string, object?> { ["code"] = code }, null, cancellationToken).ConfigureAwait(false);

    /// <summary>
    /// Texts the code during a sign-in that returned <c>mfa_required</c> with <c>sms</c> in
    /// <see cref="SignInResult.Factors"/>. Then call
    /// <see cref="FoxLoginFrontend.VerifyMfaAsync(string, string, string?, CancellationToken)"/> with factor <c>sms</c>.
    /// </summary>
    public static async Task<StatusResult> SendMfaSmsCodeAsync(this FoxLoginFrontend fox, string mfaToken, CancellationToken cancellationToken = default) =>
        await fox.CallAsync<StatusResult>("client.sign_in.mfa.sms", new { mfa_token = mfaToken }, cancellationToken, fox.MfaHost(mfaToken)).ConfigureAwait(false)
        ?? new StatusResult { Status = "code_sent" };

    /// <summary>
    /// Starts SMS two-factor setup: texts a code to <paramref name="phone"/>. For the signed-in
    /// user, or with <paramref name="mfaToken"/> from <c>mfa_setup_required</c>. A malformed
    /// number throws <c>invalid_field</c> (status 0) before anything is sent.
    /// </summary>
    public static async Task<StatusResult> SetupSmsMfaAsync(this FoxLoginFrontend fox, string phone, string? mfaToken = null, CancellationToken cancellationToken = default)
    {
        var normalized = FoxLoginValidators.NormalizePhone(phone) ?? throw FoxLoginFrontend.InvalidPhone();
        return await fox.MfaCallAsync<StatusResult>("client.mfa.sms.setup", new Dictionary<string, object?> { ["phone"] = normalized }, mfaToken, cancellationToken).ConfigureAwait(false)
            ?? new StatusResult { Status = "code_sent" };
    }

    /// <summary>
    /// Turns SMS two-factor on with the texted code. With <paramref name="mfaToken"/> the waiting
    /// sign-in finishes too: the session is stored and <see cref="SmsMfaEnableResult.User"/> is set.
    /// </summary>
    public static async Task<SmsMfaEnableResult> EnableSmsMfaAsync(this FoxLoginFrontend fox, string code, string? mfaToken = null, CancellationToken cancellationToken = default)
    {
        var r = await fox.MfaCallAsync<JsonElement>("client.mfa.sms.enable", new Dictionary<string, object?> { ["code"] = code }, mfaToken, cancellationToken).ConfigureAwait(false);
        if (r.ValueKind != JsonValueKind.Object) throw FoxLoginFrontend.EmptyResponse();
        var phone = r.TryGetProperty("phone", out var p) && p.ValueKind == JsonValueKind.String ? p.GetString() ?? "" : "";
        User? user = null;
        if (mfaToken is not null && r.TryGetProperty("access_token", out _) && r.TryGetProperty("user", out _))
        {
            var session = r.Deserialize<Session>() ?? throw FoxLoginFrontend.EmptyResponse();
            var host = fox.MfaHost(mfaToken);
            fox._mfaHosts.TryRemove(mfaToken, out _);
            await fox.SaveAsync(session.User, session.ToTokenPair(), cancellationToken, host).ConfigureAwait(false);
            user = session.User;
        }
        return new SmsMfaEnableResult { Phone = phone, User = user };
    }

    /// <summary>Texts a code to the signed-in user's two-factor phone (to remove the factor, or for <see cref="StepUpAsync"/>).</summary>
    public static async Task<StatusResult> SendSmsMfaCodeAsync(this FoxLoginFrontend fox, CancellationToken cancellationToken = default) =>
        await fox.MfaCallAsync<StatusResult>("client.mfa.sms.send", new Dictionary<string, object?>(), null, cancellationToken).ConfigureAwait(false)
        ?? new StatusResult { Status = "code_sent" };

    /// <summary>Turns SMS two-factor off for the signed-in user; needs a current code.</summary>
    public static async Task RemoveSmsMfaAsync(this FoxLoginFrontend fox, string code, CancellationToken cancellationToken = default) =>
        await fox.MfaCallAsync<JsonElement>("client.mfa.sms.remove", new Dictionary<string, object?> { ["code"] = code }, null, cancellationToken).ConfigureAwait(false);

    /// <summary>
    /// The signed-in user confirms it is them, with their <paramref name="password"/> or a
    /// second-factor <paramref name="code"/> (TOTP, recovery or SMS; give exactly one). The
    /// stored access token is replaced with a fresh one whose <c>auth_time</c> (and
    /// <c>mfa_time</c> for a code) is now; the refresh token stays. Call it when your backend
    /// answers <c>step_up_required</c> (see <see cref="FoxLoginTokenVerifier.RequireFreshAuth"/>),
    /// then send the request again.
    /// </summary>
    public static async Task<StepUpResult> StepUpAsync(this FoxLoginFrontend fox, string? password = null, string? code = null, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrEmpty(password) == string.IsNullOrEmpty(code))
        {
            throw new FoxLoginError(0, "invalid_field", "Give the password or a code, not both.", details: new Dictionary<string, object?> { ["field"] = password is null ? "password" : "code" });
        }
        object body = string.IsNullOrEmpty(password) ? new { code } : new { password };
        var r = await fox.AuthedAsync<JsonElement>("client.step_up", null, body, cancellationToken).ConfigureAwait(false);
        if (r.ValueKind != JsonValueKind.Object) throw FoxLoginFrontend.EmptyResponse();
        var accessToken = r.TryGetProperty("access_token", out var at) && at.ValueKind == JsonValueKind.String ? at.GetString() : null;
        if (!string.IsNullOrEmpty(accessToken))
        {
            var expiresIn = r.TryGetProperty("expires_in", out var ei) && ei.TryGetInt32(out var seconds) ? seconds : 0;
            var sessionId = r.TryGetProperty("session_id", out var sid) && sid.ValueKind == JsonValueKind.String ? sid.GetString() : null;
            await fox.ReplaceAccessTokenAsync(accessToken, expiresIn, sessionId, cancellationToken).ConfigureAwait(false);
        }
        return r.Deserialize<StepUpResult>() ?? throw FoxLoginFrontend.EmptyResponse();
    }
}
