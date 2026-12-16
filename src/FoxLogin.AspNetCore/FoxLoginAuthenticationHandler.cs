using System.Security.Claims;
using System.Text.Encodings.Web;
using System.Text.RegularExpressions;
using FoxLogin.Models;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace FoxLogin.AspNetCore;

/// <summary>
/// Verifies the Fox Login access token of a request (<c>Authorization: Bearer</c>, else the
/// <c>foxlogin_token</c> cookie) and signs the user in with its claims. A challenge answers
/// <c>401 {"error": {"code", "message"}}</c> (<c>403 requirements_pending</c> for a restricted
/// token), a forbid <c>403</c>, like the TypeScript SDK's server adapters.
/// </summary>
public sealed partial class FoxLoginAuthenticationHandler : AuthenticationHandler<FoxLoginAuthenticationOptions>
{
    public FoxLoginAuthenticationHandler(IOptionsMonitor<FoxLoginAuthenticationOptions> options, ILoggerFactory logger, UrlEncoder encoder)
        : base(options, logger, encoder)
    {
    }

    [GeneratedRegex(@"^Bearer[ \t]+([A-Za-z0-9._~+/-]+=*)[ \t]*$", RegexOptions.IgnoreCase)]
    private static partial Regex BearerRegex();

    /// <summary>The token of <c>Authorization: Bearer &lt;token&gt;</c>, or null.</summary>
    public static string? BearerOf(string? header)
    {
        if (string.IsNullOrEmpty(header)) return null;
        var m = BearerRegex().Match(header);
        return m.Success ? m.Groups[1].Value : null;
    }

    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        var token = BearerOf(Request.Headers.Authorization.ToString());
        if (token is null && !string.IsNullOrEmpty(Options.CookieName)
            && Request.Cookies.TryGetValue(Options.CookieName, out var cookie) && !string.IsNullOrEmpty(cookie))
        {
            token = cookie;
        }
        if (token is null)
        {
            Context.Items[FoxLoginDefaults.ErrorItem] = FoxLoginHttp.SignedOut();
            return AuthenticateResult.NoResult();
        }

        SessionClaims claims;
        try
        {
            claims = await FoxLoginTokenVerifier.VerifyTokenAsync(token, Options.ToVerifyOptions(), Context.RequestAborted).ConfigureAwait(false);
        }
        catch (FoxLoginError e)
        {
            var error = e.Status is 401 or 403 ? e : new FoxLoginError(401, "invalid_token", "Invalid token.");
            Context.Items[FoxLoginDefaults.ErrorItem] = error;
            return AuthenticateResult.Fail(error);
        }

        Context.Items[FoxLoginDefaults.ClaimsItem] = claims;
        Context.Items.Remove(FoxLoginDefaults.ErrorItem);
        var identity = new ClaimsIdentity(ToClaims(claims, Options.RoleLabel), Scheme.Name, ClaimTypes.NameIdentifier, ClaimTypes.Role);
        return AuthenticateResult.Success(new AuthenticationTicket(new ClaimsPrincipal(identity), Scheme.Name));
    }

    internal static IEnumerable<Claim> ToClaims(SessionClaims c, string? roleLabel)
    {
        yield return new Claim(ClaimTypes.NameIdentifier, c.Sub);
        yield return new Claim("sub", c.Sub);
        if (!string.IsNullOrEmpty(c.Sid)) yield return new Claim("sid", c.Sid);
        if (!string.IsNullOrEmpty(c.App)) yield return new Claim("app", c.App);
        if (!string.IsNullOrEmpty(c.Rgn)) yield return new Claim("rgn", c.Rgn);
        if (c.Email is not null) yield return new Claim(ClaimTypes.Email, c.Email);
        if (c.PhoneNumber is not null) yield return new Claim(ClaimTypes.MobilePhone, c.PhoneNumber);
        if (c.PreferredUsername is not null) yield return new Claim(ClaimTypes.Name, c.PreferredUsername);
        foreach (var amr in c.Amr) yield return new Claim("amr", amr);
        foreach (var (name, value) in c.Labels)
        {
            foreach (var v in value.Values)
            {
                yield return new Claim(FoxLoginDefaults.LabelClaimPrefix + name, v);
                if (roleLabel is not null && name == roleLabel) yield return new Claim(ClaimTypes.Role, v);
            }
        }
    }

    protected override Task HandleChallengeAsync(AuthenticationProperties properties)
    {
        var error = Context.Items[FoxLoginDefaults.ErrorItem] as FoxLoginError ?? FoxLoginHttp.SignedOut();
        return FoxLoginHttp.WriteErrorAsync(Response, error);
    }

    protected override Task HandleForbiddenAsync(AuthenticationProperties properties)
    {
        var error = Context.Items[FoxLoginDefaults.ErrorItem] as FoxLoginError is { Status: 403 } e
            ? e
            : FoxLoginHttp.Forbidden();
        return FoxLoginHttp.WriteErrorAsync(Response, error);
    }
}
