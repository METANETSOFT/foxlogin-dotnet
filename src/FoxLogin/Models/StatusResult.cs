using System.Text.Json.Serialization;

namespace FoxLogin.Models;

public sealed record StatusResult
{
    [JsonPropertyName("status")]
    public string Status { get; init; } = "";
}
