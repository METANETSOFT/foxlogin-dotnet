using System.Collections.Generic;
using System.Text.Json.Serialization;

namespace FoxLogin.Models;

public sealed record Jwk
{
    [JsonPropertyName("kty")]
    public string Kty { get; init; } = "";

    [JsonPropertyName("crv")]
    public string? Crv { get; init; }

    [JsonPropertyName("kid")]
    public string Kid { get; init; } = "";

    [JsonPropertyName("alg")]
    public string? Alg { get; init; }

    [JsonPropertyName("use")]
    public string? Use { get; init; }

    /// <summary>The Ed25519 public key (<c>kty</c> <c>OKP</c>).</summary>
    [JsonPropertyName("x")]
    public string X { get; init; } = "";

    /// <summary>The ML-DSA-44 public key (<c>kty</c> <c>AKP</c>, RFC 9964).</summary>
    [JsonPropertyName("pub")]
    public string? Pub { get; init; }
}

public sealed record JwksDocument
{
    [JsonPropertyName("keys")]
    public List<Jwk> Keys { get; init; } = new();
}
