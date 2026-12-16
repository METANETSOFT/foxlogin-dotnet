using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace FoxLogin.Models;

/// <summary>
/// The value of one label: a string, or a list of strings (a label group with
/// <c>selection: multiple</c> holds a list). In JSON it is a string or an array of strings.
/// A <see cref="string"/>, a <c>string[]</c> and a <c>List&lt;string&gt;</c> convert to it implicitly.
/// </summary>
[JsonConverter(typeof(LabelValueJsonConverter))]
public readonly struct LabelValue : IEquatable<LabelValue>
{
    private readonly string? _value;
    private readonly string[]? _values;

    /// <summary>A label with one value.</summary>
    public LabelValue(string value)
    {
        _value = value ?? throw new ArgumentNullException(nameof(value));
        _values = null;
    }

    /// <summary>A label with a list of values; the list may be empty.</summary>
    public LabelValue(IEnumerable<string> values)
    {
        _value = null;
        _values = (values ?? throw new ArgumentNullException(nameof(values))).ToArray();
        if (Array.IndexOf(_values, null) >= 0) throw new ArgumentException("A label value cannot be null.", nameof(values));
    }

    /// <summary>Whether the label is a list of values.</summary>
    public bool IsList => _values is not null;

    /// <summary>The value when it is a single string; <c>null</c> for a list.</summary>
    public string? Value => _values is null ? _value ?? "" : null;

    /// <summary>Every value: one element for a single value, the elements of a list.</summary>
    public IReadOnlyList<string> Values => _values ?? new[] { _value ?? "" };

    /// <summary>Whether the label is <paramref name="value"/> or its list has <paramref name="value"/>.</summary>
    public bool Contains(string value) => Values.Contains(value, StringComparer.Ordinal);

    public static implicit operator LabelValue(string value) => new(value);

    public static implicit operator LabelValue(string[] values) => new(values);

    public static implicit operator LabelValue(List<string> values) => new(values);

    public bool Equals(LabelValue other) =>
        IsList == other.IsList && Values.SequenceEqual(other.Values, StringComparer.Ordinal);

    public override bool Equals(object? obj) => obj is LabelValue other && Equals(other);

    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(IsList);
        foreach (var value in Values) hash.Add(value, StringComparer.Ordinal);
        return hash.ToHashCode();
    }

    public static bool operator ==(LabelValue left, LabelValue right) => left.Equals(right);

    public static bool operator !=(LabelValue left, LabelValue right) => !left.Equals(right);

    /// <summary>The single value, or the values of a list joined with ", ".</summary>
    public override string ToString() => Value ?? string.Join(", ", Values);
}

/// <summary>
/// Labels of a user, an invitation or a session token, by label key. Each value is a string or a
/// list of strings:
/// <code>new Labels { ["store"] = "kadikoy", ["roles"] = new[] { "owner", "staff" } }</code>
/// A <c>Dictionary&lt;string, string&gt;</c> converts to it implicitly.
/// </summary>
public sealed class Labels : Dictionary<string, LabelValue>
{
    public Labels() : base(StringComparer.Ordinal)
    {
    }

    public Labels(IEnumerable<KeyValuePair<string, LabelValue>> labels) : base(labels, StringComparer.Ordinal)
    {
    }

    public Labels(IEnumerable<KeyValuePair<string, string>> labels) : base(StringComparer.Ordinal)
    {
        foreach (var (key, value) in labels ?? throw new ArgumentNullException(nameof(labels))) this[key] = value;
    }

    public static implicit operator Labels(Dictionary<string, string> labels) => new(labels);
}

/// <summary>Reads and writes a <see cref="LabelValue"/> as a JSON string or a JSON array of strings.</summary>
internal sealed class LabelValueJsonConverter : JsonConverter<LabelValue>
{
    private const string Message = "A label is a string or a list of strings.";

    public override LabelValue Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        if (reader.TokenType == JsonTokenType.String) return new LabelValue(reader.GetString()!);
        if (reader.TokenType != JsonTokenType.StartArray) throw new JsonException(Message);
        var values = new List<string>();
        while (reader.Read() && reader.TokenType != JsonTokenType.EndArray)
        {
            if (reader.TokenType != JsonTokenType.String) throw new JsonException(Message);
            values.Add(reader.GetString()!);
        }
        return new LabelValue(values);
    }

    public override void Write(Utf8JsonWriter writer, LabelValue value, JsonSerializerOptions options)
    {
        if (!value.IsList)
        {
            writer.WriteStringValue(value.Value);
            return;
        }
        writer.WriteStartArray();
        foreach (var item in value.Values) writer.WriteStringValue(item);
        writer.WriteEndArray();
    }
}
