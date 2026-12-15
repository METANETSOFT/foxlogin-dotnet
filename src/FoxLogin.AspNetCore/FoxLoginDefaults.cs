namespace FoxLogin.AspNetCore;

/// <summary>Names used by the Fox Login authentication handler.</summary>
public static class FoxLoginDefaults
{
    /// <summary>The default authentication scheme: <c>FoxLogin</c>.</summary>
    public const string AuthenticationScheme = "FoxLogin";

    /// <summary>The cookie the access token is read from when there is no <c>Authorization: Bearer</c> header.</summary>
    public const string Cookie = "foxlogin_token";

    /// <summary>The claim type of each label value: <c>foxlogin:label:&lt;name&gt;</c>.</summary>
    public const string LabelClaimPrefix = "foxlogin:label:";

    internal const string ClaimsItem = "FoxLogin.SessionClaims";
    internal const string ErrorItem = "FoxLogin.Error";
}
