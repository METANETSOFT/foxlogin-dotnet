using System.Net.Http;

namespace FoxLogin;

public sealed class FoxLoginAdminClientOptions
{
    /// <summary>Tenant API key <c>fk_live_...</c>. Keep it on the server.</summary>
    public required string ApiKey { get; init; }

    public string? BaseUrl { get; init; }

    public HttpClient? HttpClient { get; init; }
}
