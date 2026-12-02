using System.Net.Http;

namespace FoxLogin;

public sealed class FoxLoginAdminClientOptions
{
    /// <summary>
    /// A secret key (<c>sk_live_…</c>) for one application, or an organization API key
    /// (<c>fk_live_…</c>) for all applications. Creating applications needs an organization key.
    /// Keep it on the server.
    /// </summary>
    public string? ApiKey { get; init; }

    /// <summary>
    /// Same as <see cref="ApiKey"/>; reads well with <c>FOXLOGIN_SECRET_KEY</c>. When both are
    /// set, <see cref="SecretKey"/> wins.
    /// </summary>
    public string? SecretKey { get; init; }

    public string? BaseUrl { get; init; }

    public HttpClient? HttpClient { get; init; }
}
