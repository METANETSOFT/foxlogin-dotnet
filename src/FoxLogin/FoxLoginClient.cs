using System;
using System.Collections.Generic;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using FoxLogin.Frontend;
using FoxLogin.Frontend.Hosted;
using FoxLogin.Frontend.Identifiers;
using FoxLogin.Frontend.Invitations;
using FoxLogin.Frontend.MagicLink;
using FoxLogin.Frontend.Mfa;
using FoxLogin.Frontend.Passkeys;
using FoxLogin.Frontend.Sms;
using FoxLogin.Frontend.Social;
using FoxLogin.Models;

namespace FoxLogin;

/// <summary>
/// The all-in-one end-user client: <see cref="FoxLoginFrontend"/> with every feature unit
/// (social, magic link, passkeys, two-factor, SMS, hosted pages, invitations) as a method. One
/// instance per application. Its API is the one of earlier versions; for a smaller trimmed app
/// use <see cref="FoxLoginFrontend"/> and import only the <c>FoxLogin.Frontend.&lt;Feature&gt;</c>
/// namespaces you call. Each method here is the same-named extension method of that namespace.
///
/// <code>
/// var fox = new FoxLoginClient(new FoxLoginClientOptions { PublishableKey = "pk_live_eu_..." });
/// await fox.SignUpAsync("a@b.com", "password", "TR"); // sent to the TR region
/// await fox.VerifySignUpAsync("a@b.com", "123456");
/// var token = await fox.GetTokenAsync(); // send to your backend as Bearer
/// </code>
/// </summary>
public sealed class FoxLoginClient : FoxLoginFrontend
{
    public FoxLoginClient(FoxLoginClientOptions options) : base(options)
    {
    }

    // ---- social (FoxLogin.Frontend.Social) ----

    /// <inheritdoc cref="FoxLoginSocial.GoogleSignInUrl"/>
    public string GoogleSignInUrl(string redirectUri, string? state = null, string? country = null) =>
        FoxLoginSocial.GoogleSignInUrl(this, redirectUri, state, country);

    /// <inheritdoc cref="FoxLoginSocial.GoogleSignInUrl(FoxLoginFrontend, string, string?, string?, string?)"/>
    public string GoogleSignInUrl(string redirectUri, string? state, string? country, string? codeChallenge) =>
        FoxLoginSocial.GoogleSignInUrl(this, redirectUri, state, country, codeChallenge);

    /// <inheritdoc cref="FoxLoginSocial.OAuthSignInUrl"/>
    public string OAuthSignInUrl(string provider, string redirectUri, string? state = null, string? country = null) =>
        FoxLoginSocial.OAuthSignInUrl(this, provider, redirectUri, state, country);

    /// <inheritdoc cref="FoxLoginSocial.OAuthSignInUrl(FoxLoginFrontend, string, string, string?, string?, string?)"/>
    public string OAuthSignInUrl(string provider, string redirectUri, string? state, string? country, string? codeChallenge) =>
        FoxLoginSocial.OAuthSignInUrl(this, provider, redirectUri, state, country, codeChallenge);

    /// <inheritdoc cref="FoxLoginSocial.ExchangeGoogleCodeAsync(FoxLoginFrontend, string, CancellationToken)"/>
    public Task<SignInResult> ExchangeGoogleCodeAsync(string code, CancellationToken cancellationToken = default) =>
        FoxLoginSocial.ExchangeGoogleCodeAsync(this, code, cancellationToken);

    /// <inheritdoc cref="FoxLoginSocial.ExchangeGoogleCodeAsync(FoxLoginFrontend, string, string?, CancellationToken)"/>
    public Task<SignInResult> ExchangeGoogleCodeAsync(string code, string? region, CancellationToken cancellationToken = default) =>
        FoxLoginSocial.ExchangeGoogleCodeAsync(this, code, region, cancellationToken);

    /// <inheritdoc cref="FoxLoginSocial.ExchangeGoogleCodeAsync(FoxLoginFrontend, string, string?, string?, CancellationToken)"/>
    public Task<SignInResult> ExchangeGoogleCodeAsync(string code, string? region, string? codeVerifier, CancellationToken cancellationToken = default) =>
        FoxLoginSocial.ExchangeGoogleCodeAsync(this, code, region, codeVerifier, cancellationToken);

    /// <summary>
    /// On the redirect URI, with the full URL the browser returned to: a magic link
    /// (<c>fox_magic</c>) signs in as <see cref="HandleMagicLinkRedirectAsync(string, CancellationToken)"/>
    /// does (with the verifier this client kept; <c>link_other_browser</c> when it did not ask for
    /// the link, and <paramref name="expectedState"/> is not compared); every other return is
    /// handled as <see cref="FoxLoginSocial.HandleRedirectAsync"/> does (Google, Microsoft,
    /// GitHub, Apple). Null when the URL is not a Fox Login return.
    /// </summary>
    public Task<GoogleRedirectResult?> HandleRedirectAsync(string url, string? expectedState = null, CancellationToken cancellationToken = default) =>
        HandleRedirectAsync(url, expectedState, codeVerifier: null, cancellationToken);

    /// <summary>
    /// The same with the PKCE verifier of a social sign-in that the application kept. A magic link
    /// return uses the client's verifier here.
    /// </summary>
    public async Task<GoogleRedirectResult?> HandleRedirectAsync(string url, string? expectedState, string? codeVerifier, CancellationToken cancellationToken = default)
    {
        var signIn = await FoxLoginMagicLink.HandleMagicLinkRedirectAsync(this, url, cancellationToken).ConfigureAwait(false);
        if (signIn is not null) return new GoogleRedirectResult { Status = signIn.Status, SignIn = signIn };
        return await FoxLoginSocial.HandleRedirectAsync(this, url, expectedState, codeVerifier, cancellationToken).ConfigureAwait(false);
    }

    /// <inheritdoc cref="FoxLoginSocial.CompleteGoogleSignUpAsync(FoxLoginFrontend, string, string, CancellationToken)"/>
    public Task<SignInResult> CompleteGoogleSignUpAsync(string ticket, string country, CancellationToken cancellationToken = default) =>
        FoxLoginSocial.CompleteGoogleSignUpAsync(this, ticket, country, cancellationToken);

    /// <inheritdoc cref="FoxLoginSocial.CompleteGoogleSignUpAsync(FoxLoginFrontend, string, string?, IReadOnlyDictionary{string, object?}?, CancellationToken)"/>
    public Task<SignInResult> CompleteGoogleSignUpAsync(string ticket, string? country, IReadOnlyDictionary<string, object?>? profile, CancellationToken cancellationToken = default) =>
        FoxLoginSocial.CompleteGoogleSignUpAsync(this, ticket, country, profile, cancellationToken);

    // ---- magic link (FoxLogin.Frontend.MagicLink) ----

    /// <inheritdoc cref="FoxLoginMagicLink.SendMagicLinkAsync(FoxLoginFrontend, string, string, CancellationToken)"/>
    public Task<StatusResult> SendMagicLinkAsync(string email, string redirectUri, CancellationToken cancellationToken = default) =>
        FoxLoginMagicLink.SendMagicLinkAsync(this, email, redirectUri, cancellationToken);

    /// <inheritdoc cref="FoxLoginMagicLink.SendMagicLinkAsync(FoxLoginFrontend, string, string, string?, CancellationToken)"/>
    public Task<StatusResult> SendMagicLinkAsync(string email, string redirectUri, string? codeChallenge, CancellationToken cancellationToken = default) =>
        FoxLoginMagicLink.SendMagicLinkAsync(this, email, redirectUri, codeChallenge, cancellationToken);

    /// <inheritdoc cref="FoxLoginMagicLink.SignInWithMagicLinkAsync(FoxLoginFrontend, string, string?, CancellationToken)"/>
    public Task<SignInResult> SignInWithMagicLinkAsync(string token, string? region = null, CancellationToken cancellationToken = default) =>
        FoxLoginMagicLink.SignInWithMagicLinkAsync(this, token, region, cancellationToken);

    /// <inheritdoc cref="FoxLoginMagicLink.SignInWithMagicLinkAsync(FoxLoginFrontend, string, string?, string?, CancellationToken)"/>
    public Task<SignInResult> SignInWithMagicLinkAsync(string token, string? region, string? codeVerifier, CancellationToken cancellationToken = default) =>
        FoxLoginMagicLink.SignInWithMagicLinkAsync(this, token, region, codeVerifier, cancellationToken);

    /// <inheritdoc cref="FoxLoginMagicLink.SignInWithMagicLinkCodeAsync"/>
    public Task<SignInResult> SignInWithMagicLinkCodeAsync(string email, string code, string? codeVerifier = null, CancellationToken cancellationToken = default) =>
        FoxLoginMagicLink.SignInWithMagicLinkCodeAsync(this, email, code, codeVerifier, cancellationToken);

    /// <inheritdoc cref="FoxLoginMagicLink.HandleMagicLinkRedirectAsync(FoxLoginFrontend, string, CancellationToken)"/>
    public Task<SignInResult?> HandleMagicLinkRedirectAsync(string url, CancellationToken cancellationToken = default) =>
        FoxLoginMagicLink.HandleMagicLinkRedirectAsync(this, url, cancellationToken);

    /// <inheritdoc cref="FoxLoginMagicLink.HandleMagicLinkRedirectAsync(FoxLoginFrontend, string, string?, CancellationToken)"/>
    public Task<SignInResult?> HandleMagicLinkRedirectAsync(string url, string? codeVerifier, CancellationToken cancellationToken = default) =>
        FoxLoginMagicLink.HandleMagicLinkRedirectAsync(this, url, codeVerifier, cancellationToken);

    // ---- SMS sign-in (FoxLogin.Frontend.Sms) ----

    /// <inheritdoc cref="FoxLoginSms.SendSmsCodeAsync"/>
    public Task<StatusResult> SendSmsCodeAsync(string phone, CancellationToken cancellationToken = default) =>
        FoxLoginSms.SendSmsCodeAsync(this, phone, cancellationToken);

    /// <inheritdoc cref="FoxLoginSms.SignInWithSmsAsync"/>
    public Task<SignInResult> SignInWithSmsAsync(string phone, string code, CancellationToken cancellationToken = default) =>
        FoxLoginSms.SignInWithSmsAsync(this, phone, code, cancellationToken);

    // ---- two-factor and step-up (FoxLogin.Frontend.Mfa) ----

    /// <inheritdoc cref="FoxLoginMfa.SetupTotpAsync"/>
    public Task<TotpSetup> SetupTotpAsync(string? mfaToken = null, CancellationToken cancellationToken = default) =>
        FoxLoginMfa.SetupTotpAsync(this, mfaToken, cancellationToken);

    /// <inheritdoc cref="FoxLoginMfa.EnableTotpAsync"/>
    public Task<TotpEnableResult> EnableTotpAsync(string code, string? mfaToken = null, CancellationToken cancellationToken = default) =>
        FoxLoginMfa.EnableTotpAsync(this, code, mfaToken, cancellationToken);

    /// <inheritdoc cref="FoxLoginMfa.DisableTotpAsync"/>
    public Task DisableTotpAsync(string code, CancellationToken cancellationToken = default) =>
        FoxLoginMfa.DisableTotpAsync(this, code, cancellationToken);

    /// <inheritdoc cref="FoxLoginMfa.SendMfaSmsCodeAsync"/>
    public Task<StatusResult> SendMfaSmsCodeAsync(string mfaToken, CancellationToken cancellationToken = default) =>
        FoxLoginMfa.SendMfaSmsCodeAsync(this, mfaToken, cancellationToken);

    /// <inheritdoc cref="FoxLoginMfa.SetupSmsMfaAsync"/>
    public Task<StatusResult> SetupSmsMfaAsync(string phone, string? mfaToken = null, CancellationToken cancellationToken = default) =>
        FoxLoginMfa.SetupSmsMfaAsync(this, phone, mfaToken, cancellationToken);

    /// <inheritdoc cref="FoxLoginMfa.EnableSmsMfaAsync"/>
    public Task<SmsMfaEnableResult> EnableSmsMfaAsync(string code, string? mfaToken = null, CancellationToken cancellationToken = default) =>
        FoxLoginMfa.EnableSmsMfaAsync(this, code, mfaToken, cancellationToken);

    /// <inheritdoc cref="FoxLoginMfa.SendSmsMfaCodeAsync"/>
    public Task<StatusResult> SendSmsMfaCodeAsync(CancellationToken cancellationToken = default) =>
        FoxLoginMfa.SendSmsMfaCodeAsync(this, cancellationToken);

    /// <inheritdoc cref="FoxLoginMfa.RemoveSmsMfaAsync"/>
    public Task RemoveSmsMfaAsync(string code, CancellationToken cancellationToken = default) =>
        FoxLoginMfa.RemoveSmsMfaAsync(this, code, cancellationToken);

    /// <inheritdoc cref="FoxLoginMfa.StepUpAsync"/>
    public Task<StepUpResult> StepUpAsync(string? password = null, string? code = null, CancellationToken cancellationToken = default) =>
        FoxLoginMfa.StepUpAsync(this, password, code, cancellationToken);

    // ---- passkeys (FoxLogin.Frontend.Passkeys) ----

    /// <inheritdoc cref="FoxLoginPasskeys.StartPasskeyRegistrationAsync"/>
    public Task<PasskeyChallenge> StartPasskeyRegistrationAsync(CancellationToken cancellationToken = default) =>
        FoxLoginPasskeys.StartPasskeyRegistrationAsync(this, cancellationToken);

    /// <inheritdoc cref="FoxLoginPasskeys.FinishPasskeyRegistrationAsync"/>
    public Task<Passkey> FinishPasskeyRegistrationAsync(string passkeyToken, object credential, string? name = null, CancellationToken cancellationToken = default) =>
        FoxLoginPasskeys.FinishPasskeyRegistrationAsync(this, passkeyToken, credential, name, cancellationToken);

    /// <inheritdoc cref="FoxLoginPasskeys.ListPasskeysAsync"/>
    public Task<IReadOnlyList<Passkey>> ListPasskeysAsync(CancellationToken cancellationToken = default) =>
        FoxLoginPasskeys.ListPasskeysAsync(this, cancellationToken);

    /// <inheritdoc cref="FoxLoginPasskeys.RenamePasskeyAsync"/>
    public Task<Passkey> RenamePasskeyAsync(string id, string name, CancellationToken cancellationToken = default) =>
        FoxLoginPasskeys.RenamePasskeyAsync(this, id, name, cancellationToken);

    /// <inheritdoc cref="FoxLoginPasskeys.DeletePasskeyAsync"/>
    public Task DeletePasskeyAsync(string id, CancellationToken cancellationToken = default) =>
        FoxLoginPasskeys.DeletePasskeyAsync(this, id, cancellationToken);

    /// <inheritdoc cref="FoxLoginPasskeys.StartPasskeySignInAsync"/>
    public Task<PasskeyChallenge> StartPasskeySignInAsync(CancellationToken cancellationToken = default) =>
        FoxLoginPasskeys.StartPasskeySignInAsync(this, cancellationToken);

    /// <inheritdoc cref="FoxLoginPasskeys.FinishPasskeySignInAsync"/>
    public Task<SignInResult> FinishPasskeySignInAsync(string passkeyToken, object credential, CancellationToken cancellationToken = default) =>
        FoxLoginPasskeys.FinishPasskeySignInAsync(this, passkeyToken, credential, cancellationToken);

    /// <inheritdoc cref="FoxLoginPasskeys.StartPasskeyMfaAsync"/>
    public Task<PasskeyChallenge> StartPasskeyMfaAsync(string mfaToken, CancellationToken cancellationToken = default) =>
        FoxLoginPasskeys.StartPasskeyMfaAsync(this, mfaToken, cancellationToken);

    /// <inheritdoc cref="FoxLoginPasskeys.FinishPasskeyMfaAsync"/>
    public Task<User> FinishPasskeyMfaAsync(string mfaToken, string passkeyToken, object credential, CancellationToken cancellationToken = default) =>
        FoxLoginPasskeys.FinishPasskeyMfaAsync(this, mfaToken, passkeyToken, credential, cancellationToken);

    // ---- hosted pages (FoxLogin.Frontend.Hosted) ----

    /// <inheritdoc cref="FoxLoginHosted.CreatePkce"/>
    public static Pkce CreatePkce() => FoxLoginHosted.CreatePkce();

    /// <inheritdoc cref="FoxLoginHosted.HostedSignInUrl"/>
    public string HostedSignInUrl(string redirectUri, string state, string codeChallenge, string page = "sign-in", string? locale = null) =>
        FoxLoginHosted.HostedSignInUrl(this, redirectUri, state, codeChallenge, page, locale);

    /// <inheritdoc cref="FoxLoginHosted.ExchangeHostedCodeAsync"/>
    public Task<SignInResult> ExchangeHostedCodeAsync(string code, string codeVerifier, string redirectUri, string? region = null, CancellationToken cancellationToken = default) =>
        FoxLoginHosted.ExchangeHostedCodeAsync(this, code, codeVerifier, redirectUri, region, cancellationToken);

    /// <inheritdoc cref="FoxLoginHosted.HandleHostedRedirectAsync"/>
    public Task<SignInResult?> HandleHostedRedirectAsync(string url, string state, string codeVerifier, string redirectUri, CancellationToken cancellationToken = default) =>
        FoxLoginHosted.HandleHostedRedirectAsync(this, url, state, codeVerifier, redirectUri, cancellationToken);

    /// <inheritdoc cref="FoxLoginHosted.HostedSignOutUrlAsync"/>
    public Task<string?> HostedSignOutUrlAsync(string redirectUri, string? state = null, string? locale = null, CancellationToken cancellationToken = default) =>
        FoxLoginHosted.HostedSignOutUrlAsync(this, redirectUri, state, locale, cancellationToken);

    // ---- invitations (FoxLogin.Frontend.Invitations) ----

    /// <inheritdoc cref="FoxLoginInvitations.LookupInvitationAsync"/>
    public Task<InvitationInfo> LookupInvitationAsync(string token, CancellationToken cancellationToken = default) =>
        FoxLoginInvitations.LookupInvitationAsync(this, token, cancellationToken);

    /// <inheritdoc cref="FoxLoginInvitations.AcceptInvitationAsync"/>
    public Task<SignInResult> AcceptInvitationAsync(string token, string? password = null, string? name = null,
        IReadOnlyDictionary<string, object?>? profile = null, CancellationToken cancellationToken = default) =>
        FoxLoginInvitations.AcceptInvitationAsync(this, token, password, name, profile, cancellationToken);

    // ---- identifiers (FoxLogin.Frontend.Identifiers) ----

    /// <inheritdoc cref="FoxLoginIdentifiers.ListIdentifiersAsync"/>
    public Task<IdentifierList> ListIdentifiersAsync(string? requirementsToken = null, CancellationToken cancellationToken = default) =>
        FoxLoginIdentifiers.ListIdentifiersAsync(this, requirementsToken, cancellationToken);

    /// <inheritdoc cref="FoxLoginIdentifiers.StartIdentifierChangeAsync"/>
    public Task<IdentifierChange> StartIdentifierChangeAsync(IdentifierChangeRequest request, string? requirementsToken = null, CancellationToken cancellationToken = default) =>
        FoxLoginIdentifiers.StartIdentifierChangeAsync(this, request, requirementsToken, cancellationToken);

    /// <inheritdoc cref="FoxLoginIdentifiers.SubmitOldCodeAsync"/>
    [Obsolete("Only identifier changes started before 2026-12-15 carry an old_code step; new changes run factor then new_code.")]
    public Task<IdentifierChange?> SubmitOldCodeAsync(string changeId, string code, string? requirementsToken = null, CancellationToken cancellationToken = default) =>
        FoxLoginIdentifiers.SubmitOldCodeAsync(this, changeId, code, requirementsToken, cancellationToken);

    /// <inheritdoc cref="FoxLoginIdentifiers.PasskeyOptionsForChangeAsync"/>
    public Task<IdentifierPasskeyOptions> PasskeyOptionsForChangeAsync(string changeId, string? requirementsToken = null, CancellationToken cancellationToken = default) =>
        FoxLoginIdentifiers.PasskeyOptionsForChangeAsync(this, changeId, requirementsToken, cancellationToken);

    /// <inheritdoc cref="FoxLoginIdentifiers.SubmitFactorAsync"/>
    public Task<IdentifierChange?> SubmitFactorAsync(string changeId, StrongFactor factor, string? requirementsToken = null, CancellationToken cancellationToken = default) =>
        FoxLoginIdentifiers.SubmitFactorAsync(this, changeId, factor, requirementsToken, cancellationToken);

    /// <inheritdoc cref="FoxLoginIdentifiers.ConfirmIdentifierChangeAsync"/>
    public Task<IdentifierChangeResult> ConfirmIdentifierChangeAsync(string changeId, string? code = null, string? requirementsToken = null, CancellationToken cancellationToken = default) =>
        FoxLoginIdentifiers.ConfirmIdentifierChangeAsync(this, changeId, code, requirementsToken, cancellationToken);

    /// <inheritdoc cref="FoxLoginIdentifiers.ResendIdentifierChangeCodeAsync"/>
    public Task<IdentifierChange?> ResendIdentifierChangeCodeAsync(string changeId, string? requirementsToken = null, CancellationToken cancellationToken = default) =>
        FoxLoginIdentifiers.ResendIdentifierChangeCodeAsync(this, changeId, requirementsToken, cancellationToken);

    /// <inheritdoc cref="FoxLoginIdentifiers.CancelIdentifierChangeAsync"/>
    public Task CancelIdentifierChangeAsync(string changeId, string? requirementsToken = null, CancellationToken cancellationToken = default) =>
        FoxLoginIdentifiers.CancelIdentifierChangeAsync(this, changeId, requirementsToken, cancellationToken);

    /// <inheritdoc cref="FoxLoginIdentifiers.MakeIdentifierPrimaryAsync"/>
    public Task<IdentifierChangeResult> MakeIdentifierPrimaryAsync(string identifierId, CancellationToken cancellationToken = default) =>
        FoxLoginIdentifiers.MakeIdentifierPrimaryAsync(this, identifierId, cancellationToken);

    /// <inheritdoc cref="FoxLoginIdentifiers.DisputeIdentifierChangeAsync"/>
    public Task<JsonElement> DisputeIdentifierChangeAsync(string token, CancellationToken cancellationToken = default) =>
        FoxLoginIdentifiers.DisputeIdentifierChangeAsync(this, token, cancellationToken);

    /// <inheritdoc cref="FoxLoginIdentifiers.RestoreIdentifierDisputeAsync"/>
    public Task<IdentifierChangeResult> RestoreIdentifierDisputeAsync(string disputeId, StrongFactor factor, CancellationToken cancellationToken = default) =>
        FoxLoginIdentifiers.RestoreIdentifierDisputeAsync(this, disputeId, factor, cancellationToken);
}
