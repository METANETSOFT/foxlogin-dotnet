using System.Text.Json.Serialization;

namespace FoxLogin.Models;

/// <summary>
/// Answer of <see cref="FoxLogin.Frontend.FoxLoginFrontend.CheckAvailabilityAsync"/>: <see cref="Value"/> is the
/// normalised value (e.g. the E.164 phone number) and <see cref="Available"/> whether it is free.
/// </summary>
public sealed record AvailabilityResult
{
    [JsonPropertyName("field")]
    public string Field { get; init; } = "";

    [JsonPropertyName("value")]
    public string Value { get; init; } = "";

    [JsonPropertyName("available")]
    public bool Available { get; init; }
}
