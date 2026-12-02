using System.Collections.Generic;
using System.Text.Json.Serialization;

namespace FoxLogin.Models;

/// <summary>The decoded, verified claims of a Fox Login session token.</summary>
public sealed record SessionClaims
{
    [JsonPropertyName("iss")]
    public string Iss { get; init; } = "";

    [JsonPropertyName("sub")]
    public string Sub { get; init; } = "";

    [JsonPropertyName("rgn")]
    public string Rgn { get; init; } = "";

    [JsonPropertyName("app")]
    public string App { get; init; } = "";

    [JsonPropertyName("sid")]
    public string Sid { get; init; } = "";

    [JsonPropertyName("labels")]
    public Dictionary<string, string> Labels { get; init; } = new();

    [JsonPropertyName("iat")]
    public long Iat { get; init; }

    [JsonPropertyName("exp")]
    public long Exp { get; init; }
}
