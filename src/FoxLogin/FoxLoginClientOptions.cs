using System;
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


    /// <summary>
    /// Where the discovery document is read (<c>/.well-known/foxlogin-configuration</c>): a full
    /// URL, or a base host the path is added to. Default: <see cref="BaseUrl"/>, else the <c>FOXLOGIN_BASE_URL</c> environment variable (the deployment root, e.g. <c>https://api-staging.foxlogin.app</c>; region hosts then come from the document), else the host of the publishable key's region. Its host is trusted
    /// for the host check.
    /// </summary>
    public string? DiscoveryUrl { get; init; }

    /// <summary>
    /// Hosts a discovery document may name besides <c>foxlogin.app</c> (self-hosting, tests): a host
    /// (<c>auth.example.com</c>, https, names under it too) or an origin (<c>http://localhost</c>).
    /// Plain http is accepted only for <c>localhost</c> and <c>127.0.0.1</c>. A document naming any
    /// other host is not used.
    /// </summary>
    public IReadOnlyList<string>? AllowedHosts { get; init; }

    /// <summary>The clock of the discovery cache (tests).</summary>
    internal Func<DateTimeOffset>? Clock { get; init; }

    /// <summary>Reads an environment variable (tests); default <see cref="Environment.GetEnvironmentVariable(string)"/>.</summary>
    internal Func<string, string?>? GetEnvironmentVariable { get; init; }

    /// <summary>Where the session (and the discovery document) is kept. Memory by default.</summary>
    public ISessionStore? SessionStore { get; init; }

    /// <summary>Inject an <see cref="HttpClient"/> (tests, custom handlers). A default one is created otherwise.</summary>
    public HttpClient? HttpClient { get; init; }
}
