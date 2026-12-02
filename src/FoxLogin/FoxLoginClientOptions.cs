using System.Net.Http;

namespace FoxLogin;

public sealed class FoxLoginClientOptions
{
    /// <summary><c>pk_live_&lt;region&gt;_...</c> from the dashboard. The region is read from it.</summary>
    public required string PublishableKey { get; init; }

    /// <summary>Override the region host (tests, self-hosting).</summary>
    public string? BaseUrl { get; init; }

    public ISessionStore? SessionStore { get; init; }

    /// <summary>Inject an <see cref="HttpClient"/> (tests, custom handlers). A default one is created otherwise.</summary>
    public HttpClient? HttpClient { get; init; }
}
