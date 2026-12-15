using FoxLogin.Models;
using Microsoft.AspNetCore.Http;

namespace FoxLogin.AspNetCore;

/// <summary>The Fox Login user of a request and the standard error answers.</summary>
public static class FoxLoginHttp
{
    /// <summary>The verified claims of the request (after Fox Login authentication ran), or null.</summary>
    public static SessionClaims? GetFoxUser(this HttpContext context) =>
        context.Items.TryGetValue(FoxLoginDefaults.ClaimsItem, out var c) ? c as SessionClaims : null;

    /// <summary>Why the request has no Fox Login user (<c>signed_out</c>, <c>invalid_token</c>, ...), or null.</summary>
    public static FoxLoginError? GetFoxLoginError(this HttpContext context) =>
        context.Items.TryGetValue(FoxLoginDefaults.ErrorItem, out var e) ? e as FoxLoginError : null;

    /// <summary><c>401 signed_out</c>: the request has no token.</summary>
    public static FoxLoginError SignedOut() => new(401, "signed_out", "Sign in first.");

    /// <summary><c>403 forbidden</c>: signed in, but not allowed.</summary>
    public static FoxLoginError Forbidden(string message = "You do not have access to this.") => new(403, "forbidden", message);

    /// <summary>Writes <c>{"error": {"code", "message"}}</c> with the error's status.</summary>
    public static Task WriteErrorAsync(HttpResponse response, FoxLoginError error)
    {
        var status = error.Status > 0 ? error.Status : StatusCodes.Status401Unauthorized;
        response.StatusCode = status;
        if (status == StatusCodes.Status401Unauthorized)
        {
            response.Headers.WWWAuthenticate = "Bearer";
        }
        return response.WriteAsJsonAsync(new { error = new { code = error.Code, message = error.Message } });
    }
}
