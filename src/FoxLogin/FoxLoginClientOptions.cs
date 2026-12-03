using System.Collections.Generic;
using System.Net.Http;

namespace FoxLogin;

public sealed class FoxLoginClientOptions
{
    /// <summary><c>pk_live_&lt;region&gt;_...</c> from the dashboard. The region is read from it.</summary>
    public required string PublishableKey { get; init; }

    /// <summary>Override the entry region host (tests, self-hosting).</summary>
    public string? BaseUrl { get; init; }

    /// <summary>
    /// Override region hosts (tests, self-hosting), e.g.
    /// <c>{ ["EU"] = "http://localhost:8081", ["TR"] = "http://localhost:8082" }</c>. They win over
    /// the hosts the server reports.
    /// </summary>
    public IReadOnlyDictionary<string, string>? RegionHosts { get; init; }

    public ISessionStore? SessionStore { get; init; }

    /// <summary>Inject an <see cref="HttpClient"/> (tests, custom handlers). A default one is created otherwise.</summary>
    public HttpClient? HttpClient { get; init; }
}
