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

    /// <summary>
    /// The algorithm your application signs its tokens with (its <c>token_alg</c>, see
    /// <see cref="Models.Application.TokenAlg"/>): <see cref="TokenAlgorithms.EdDsa"/> or
    /// <see cref="TokenAlgorithms.MlDsa44"/>. When set, a token signed with the other algorithm
    /// is refused even if its key is published. Null accepts both.
    /// </summary>
    public string? Algorithm { get; init; }

    /// <summary>Inject a key set (tests, offline): kid -&gt; Ed25519 public key.</summary>
    public IReadOnlyDictionary<string, PublicKey>? Keys { get; init; }

    /// <summary>
    /// Inject a key set with both key types (tests, offline): kid -&gt; key. Build one with
    /// <see cref="VerificationKey.Ed25519"/>, <see cref="VerificationKey.MlDsa44"/> or
    /// <see cref="FoxLoginTokenVerifier.ParseJwksKeys(string)"/>. Combined with <see cref="Keys"/>.
    /// </summary>
    public IReadOnlyDictionary<string, VerificationKey>? VerificationKeys { get; init; }

    /// <summary>Inject an <see cref="HttpClient"/> used to fetch the JWKS (tests, custom handlers).</summary>
    public HttpClient? HttpClient { get; init; }
}
