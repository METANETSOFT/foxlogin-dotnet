using System.Text.Json.Serialization;

namespace FoxLogin.Internal;

/// <summary>Answer of <c>POST /v1/client/locate</c> (and the <c>wrong_region</c> details): a region and its host.</summary>
internal sealed record LocateResponse
{
    [JsonPropertyName("region")]
    public string Region { get; init; } = "";

    [JsonPropertyName("host")]
    public string Host { get; init; } = "";
}
