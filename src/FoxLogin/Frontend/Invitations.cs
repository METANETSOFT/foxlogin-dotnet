using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using FoxLogin.Models;

namespace FoxLogin.Frontend.Invitations;

/// <summary>
/// Feature unit <c>FoxLogin.Frontend.Invitations</c>: invitation links (<c>fit_…</c> tokens).
/// Extension methods on <see cref="FoxLoginFrontend"/>.
/// </summary>
public static class FoxLoginInvitations
{
    /// <summary>
    /// What an invitation link (<c>fit_…</c> token) invites to: the application, the email, the
    /// country, the fields to fill in and whether a password is needed. Sent to the region the
    /// token names (following one <c>wrong_region</c> answer).
    /// </summary>
    public static async Task<InvitationInfo> LookupInvitationAsync(this FoxLoginFrontend fox, string token, CancellationToken cancellationToken = default)
    {
        var host = await fox.HostOfTokenAsync(token, "fit", cancellationToken).ConfigureAwait(false);
        var (info, _) = await fox.PostFollowingRegionAsync<InvitationInfo>(host, "client.invitations.lookup", new { token }, cancellationToken).ConfigureAwait(false);
        return info ?? throw FoxLoginFrontend.EmptyResponse();
    }

    /// <summary>
    /// Accepts an invitation: creates the account (the email is already verified) and signs in.
    /// <paramref name="password"/> when <see cref="InvitationInfo.Password"/> asks for one.
    /// </summary>
    public static async Task<SignInResult> AcceptInvitationAsync(this FoxLoginFrontend fox, string token, string? password = null, string? name = null,
        IReadOnlyDictionary<string, object?>? profile = null, CancellationToken cancellationToken = default)
    {
        FoxLoginFrontend.CheckProfilePhone(profile);
        var body = new Dictionary<string, object?> { ["token"] = token };
        if (password is not null) body["password"] = password;
        if (name is not null) body["name"] = name;
        if (profile is not null) body["profile"] = profile;
        var host = await fox.HostOfTokenAsync(token, "fit", cancellationToken).ConfigureAwait(false);
        try
        {
            return await fox.CompleteSignInAsync("client.invitations.accept", body, cancellationToken, host).ConfigureAwait(false);
        }
        catch (FoxLoginError e) when (fox.WrongRegionHost(e) is { } next)
        {
            return await fox.CompleteSignInAsync("client.invitations.accept", body, cancellationToken, next).ConfigureAwait(false);
        }
    }
}
