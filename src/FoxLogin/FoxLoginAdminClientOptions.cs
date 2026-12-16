using System;
using System.Collections.Generic;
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

    /// <summary>The Management API host before the discovery document is read (tests, self-hosting); trusted for the host check. Default: the <c>FOXLOGIN_BASE_URL</c> environment variable when set (and no <see cref="DiscoveryUrl"/>), else <c>https://api.foxlogin.app</c>.</summary>
    public string? BaseUrl { get; init; }

    /// <summary>
    /// Where the discovery document is read (<c>/.well-known/foxlogin-configuration</c>): a full
    /// URL, or a base host the path is added to. Default: <see cref="BaseUrl"/>. Its host is trusted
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

    public HttpClient? HttpClient { get; init; }
}
