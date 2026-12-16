using System;
using System.Collections.Generic;
using System.Net.Http;
using NSec.Cryptography;

namespace FoxLogin;

public sealed class VerifyOptions
{
    /// <summary>
    /// One key set to verify with, instead of the <c>jwks_uris</c> of the discovery document. Set,
    /// the discovery document is not read: the issuer is then <see cref="Issuer"/> or
    /// <c>https://api.foxlogin.app</c>.
    /// </summary>
    public string? JwksUrl { get; init; }

    /// <summary>The expected <c>iss</c>. Default: the <c>issuer</c> of the discovery document, else <c>https://api.foxlogin.app</c>.</summary>
    public string? Issuer { get; init; }

    /// <summary>
    /// Where the discovery document is read (<c>/.well-known/foxlogin-configuration</c>): a full
    /// URL, or a base host the path is added to. Default: the <c>FOXLOGIN_BASE_URL</c> environment variable, else <c>https://api.foxlogin.app</c>. Its host is trusted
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

    /// <summary>
    /// Required by default (fox-operations#3960): every application in a region signs with the
    /// same region key, so a valid signature alone never says which application issued a token.
    /// The token's audience (<c>aud</c>, falling back to the older <c>app</c> claim) must equal
    /// this, or verification fails with <c>401 wrong_application</c>. Leave it null and set
    /// <see cref="MultiApp"/> instead for a backend that deliberately serves more than one of your
    /// own applications and compares <see cref="Models.SessionClaims.AudienceOrApp"/> itself.
    /// With neither, verification fails with <c>401 missing_application_id</c>.
    /// </summary>
    public string? ApplicationId { get; init; }

    /// <summary>
    /// Explicitly opts out of the <see cref="ApplicationId"/> requirement, for a backend that
    /// serves more than one of its own applications and checks the audience itself. The token is
    /// still verified; comparing its audience is then the caller's job.
    /// </summary>
    public bool MultiApp { get; init; }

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
