using System;

namespace FoxLogin;

/// <summary>The token signature algorithms Fox Login issues (the JOSE <c>alg</c> values).</summary>
public static class TokenAlgorithms
{
    /// <summary>EdDSA with Ed25519 (JWK <c>OKP</c> / <c>Ed25519</c>).</summary>
    public const string EdDsa = "EdDSA";

    /// <summary>ML-DSA-44 (FIPS 204), JOSE per RFC 9964 (JWK <c>AKP</c>).</summary>
    public const string MlDsa44 = "ML-DSA-44";
}

/// <summary>
/// One published signing key. A token is checked only with the algorithm of the key its
/// <c>kid</c> names.
/// </summary>
public sealed class VerificationKey
{
    /// <summary>ML-DSA-44 public key length in bytes (FIPS 204).</summary>
    public const int MlDsa44PublicKeyLength = 1312;

    /// <summary><see cref="TokenAlgorithms.EdDsa"/> or <see cref="TokenAlgorithms.MlDsa44"/>.</summary>
    public string Algorithm { get; }

    /// <summary>The raw public key: 32 bytes (Ed25519) or 1,312 bytes (ML-DSA-44).</summary>
    public ReadOnlyMemory<byte> PublicKey { get; }

    private VerificationKey(string algorithm, byte[] publicKey)
    {
        Algorithm = algorithm;
        PublicKey = publicKey;
    }

    /// <summary>An Ed25519 key from its 32 raw bytes (the JWK's <c>x</c>, decoded).</summary>
    public static VerificationKey Ed25519(byte[] rawPublicKey)
    {
        if (rawPublicKey is null || rawPublicKey.Length != 32)
        {
            throw new ArgumentException("An Ed25519 public key has 32 bytes.", nameof(rawPublicKey));
        }
        return new VerificationKey(TokenAlgorithms.EdDsa, (byte[])rawPublicKey.Clone());
    }

    /// <summary>An ML-DSA-44 key from its 1,312 raw bytes (the JWK's <c>pub</c>, decoded).</summary>
    public static VerificationKey MlDsa44(byte[] rawPublicKey)
    {
        if (rawPublicKey is null || rawPublicKey.Length != MlDsa44PublicKeyLength)
        {
            throw new ArgumentException("An ML-DSA-44 public key has 1312 bytes.", nameof(rawPublicKey));
        }
        return new VerificationKey(TokenAlgorithms.MlDsa44, (byte[])rawPublicKey.Clone());
    }
}

/// <summary>
/// How recently and how strongly the user must have authenticated, for
/// <see cref="FoxLoginTokenVerifier.RequireFreshAuth"/>.
/// </summary>
public sealed record FreshAuthOptions
{
    /// <summary>The user must have authenticated (sign-in or step-up) within this time.</summary>
    public TimeSpan? MaxAge { get; init; }

    /// <summary>A second factor must have been passed in this session.</summary>
    public bool Mfa { get; init; }

    /// <summary>The second factor must have been passed within this time (implies <see cref="Mfa"/>).</summary>
    public TimeSpan? MfaMaxAge { get; init; }
}
