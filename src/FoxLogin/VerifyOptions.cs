using System.Collections.Generic;
using System.Net.Http;
using NSec.Cryptography;

namespace FoxLogin;

public sealed class VerifyOptions
{
    /// <summary>Default <c>https://api.foxlogin.app/.well-known/jwks.json</c>.</summary>
    public string? JwksUrl { get; init; }

    /// <summary>Reject tokens of other applications.</summary>
    public string? ApplicationId { get; init; }

    /// <summary>Inject a key set (tests, offline): kid -&gt; Ed25519 public key.</summary>
    public IReadOnlyDictionary<string, PublicKey>? Keys { get; init; }

    /// <summary>Inject an <see cref="HttpClient"/> used to fetch the JWKS (tests, custom handlers).</summary>
    public HttpClient? HttpClient { get; init; }
}
