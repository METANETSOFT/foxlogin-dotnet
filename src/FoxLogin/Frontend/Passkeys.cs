using System.Collections.Generic;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using FoxLogin.Models;

namespace FoxLogin.Frontend.Passkeys;

/// <summary>
/// Feature unit <c>FoxLogin.Frontend.Passkeys</c>: passkeys (WebAuthn) for sign-in, as a
/// second factor and for the signed-in user to manage. Extension methods on
/// <see cref="FoxLoginFrontend"/>.
/// </summary>
/// <remarks>
/// .NET has no WebAuthn prompt of its own. Hand <see cref="PasskeyChallenge.Options"/> to the
/// platform's authenticator API (in a browser: <c>navigator.credentials.create</c> / <c>.get</c>
/// with its <c>publicKey</c>) and send the credential's JSON (<c>toJSON()</c>) back as
/// <c>credential</c>.
/// </remarks>
public static class FoxLoginPasskeys
{
    /// <summary>Step 1 of the signed-in user adding a passkey: the creation options.</summary>
    public static async Task<PasskeyChallenge> StartPasskeyRegistrationAsync(this FoxLoginFrontend fox, CancellationToken cancellationToken = default) =>
        await fox.AuthedAsync<PasskeyChallenge>("client.passkeys.register.start", null, null, cancellationToken).ConfigureAwait(false)
        ?? throw FoxLoginFrontend.EmptyResponse();

    /// <summary>Step 2: the authenticator's answer (<paramref name="credential"/>, any JSON-serialisable value such as a <see cref="JsonElement"/>). Returns the new passkey.</summary>
    public static async Task<Passkey> FinishPasskeyRegistrationAsync(this FoxLoginFrontend fox, string passkeyToken, object credential, string? name = null, CancellationToken cancellationToken = default)
    {
        var body = new Dictionary<string, object?> { ["passkey_token"] = passkeyToken, ["credential"] = credential };
        if (!string.IsNullOrEmpty(name)) body["name"] = name;
        return await fox.AuthedAsync<Passkey>("client.passkeys.register.finish", null, body, cancellationToken).ConfigureAwait(false)
            ?? throw FoxLoginFrontend.EmptyResponse();
    }

    /// <summary>The signed-in user's passkeys.</summary>
    public static async Task<IReadOnlyList<Passkey>> ListPasskeysAsync(this FoxLoginFrontend fox, CancellationToken cancellationToken = default)
    {
        var list = await fox.AuthedAsync<PasskeyList>("client.passkeys.list", null, null, cancellationToken).ConfigureAwait(false);
        return list?.Data ?? new List<Passkey>();
    }

    /// <summary>Renames one of the signed-in user's passkeys.</summary>
    public static async Task<Passkey> RenamePasskeyAsync(this FoxLoginFrontend fox, string id, string name, CancellationToken cancellationToken = default) =>
        await fox.AuthedAsync<Passkey>("client.passkeys.update", new Dictionary<string, string> { ["passkey_id"] = id }, new { name }, cancellationToken).ConfigureAwait(false)
        ?? throw FoxLoginFrontend.EmptyResponse();

    /// <summary>Removes one of the signed-in user's passkeys.</summary>
    public static async Task DeletePasskeyAsync(this FoxLoginFrontend fox, string id, CancellationToken cancellationToken = default) =>
        await fox.AuthedAsync<JsonElement>("client.passkeys.delete", new Dictionary<string, string> { ["passkey_id"] = id }, null, cancellationToken).ConfigureAwait(false);

    /// <summary>Starts a sign-in with a passkey, with no email typed: the request options.</summary>
    public static async Task<PasskeyChallenge> StartPasskeySignInAsync(this FoxLoginFrontend fox, CancellationToken cancellationToken = default) =>
        await fox.CallAsync<PasskeyChallenge>("client.sign_in.passkey", null, cancellationToken).ConfigureAwait(false)
        ?? throw FoxLoginFrontend.EmptyResponse();

    /// <summary>Sends the authenticator's answer and signs the user in.</summary>
    public static Task<SignInResult> FinishPasskeySignInAsync(this FoxLoginFrontend fox, string passkeyToken, object credential, CancellationToken cancellationToken = default) =>
        fox.CompleteSignInAsync("client.sign_in.passkey.verify", new { passkey_token = passkeyToken, credential }, cancellationToken);

    /// <summary>
    /// The request options for the user's passkey during a sign-in that returned
    /// <c>mfa_required</c> with <c>passkey</c> in <see cref="SignInResult.Factors"/>.
    /// </summary>
    public static async Task<PasskeyChallenge> StartPasskeyMfaAsync(this FoxLoginFrontend fox, string mfaToken, CancellationToken cancellationToken = default) =>
        await fox.CallAsync<PasskeyChallenge>("client.sign_in.mfa.passkey", new { mfa_token = mfaToken }, cancellationToken, fox.MfaHost(mfaToken)).ConfigureAwait(false)
        ?? throw FoxLoginFrontend.EmptyResponse();

    /// <summary>Uses the passkey as the second factor: finishes the sign-in, stores the session and returns the user.</summary>
    public static async Task<User> FinishPasskeyMfaAsync(this FoxLoginFrontend fox, string mfaToken, string passkeyToken, object credential, CancellationToken cancellationToken = default)
    {
        var host = fox.MfaHost(mfaToken);
        var session = await fox.CallAsync<Session>("client.sign_in.mfa.passkey.verify",
                new { mfa_token = mfaToken, passkey_token = passkeyToken, credential }, cancellationToken, host).ConfigureAwait(false)
            ?? throw FoxLoginFrontend.EmptyResponse();
        fox._mfaHosts.TryRemove(mfaToken, out _);
        await fox.SaveAsync(session.User, session.ToTokenPair(), cancellationToken, host).ConfigureAwait(false);
        return session.User;
    }
}
