using System.Collections.Generic;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace FoxLogin.Models;

/// <summary>
/// A sign-in identifier of a user: an email, a phone number (E.164) or a username. Only an
/// <c>active</c> identifier that is verified (or a username) signs in.
/// </summary>
public sealed record Identifier
{
    public const string EmailKind = "email";
    public const string PhoneKind = "phone";
    public const string UsernameKind = "username";

    [JsonPropertyName("id")]
    public string Id { get; init; } = "";

    /// <summary><c>email</c>, <c>phone</c> or <c>username</c>.</summary>
    [JsonPropertyName("kind")]
    public string Kind { get; init; } = "";

    [JsonPropertyName("value")]
    public string Value { get; init; } = "";

    [JsonPropertyName("verified")]
    public bool Verified { get; init; }

    /// <summary>RFC 3339, or null when not verified.</summary>
    [JsonPropertyName("verified_at")]
    public string? VerifiedAt { get; init; }

    [JsonPropertyName("primary")]
    public bool Primary { get; init; }

    /// <summary><c>user</c>, <c>owner</c>, <c>social</c>, <c>import</c> or <c>guest</c>.</summary>
    [JsonPropertyName("source")]
    public string Source { get; init; } = "";

    /// <summary><c>active</c>, <c>pending</c> (given at sign-up, unverified, held 24 hours) or <c>quarantined</c>.</summary>
    [JsonPropertyName("state")]
    public string State { get; init; } = "active";

    [JsonPropertyName("created_at")]
    public string? CreatedAt { get; init; }
}

/// <summary>The strong factors the signed-in user has enrolled (an identifier change needs one).</summary>
public sealed record IdentifierFactors
{
    [JsonPropertyName("totp")]
    public bool Totp { get; init; }

    [JsonPropertyName("passkey")]
    public bool Passkey { get; init; }

    [JsonPropertyName("recovery_codes")]
    public bool RecoveryCodes { get; init; }
}

/// <summary>Answer of <c>GET /v1/client/identifiers</c>.</summary>
public sealed record IdentifierList
{
    [JsonPropertyName("identifiers")]
    public List<Identifier> Identifiers { get; init; } = new();

    [JsonPropertyName("factors")]
    public IdentifierFactors Factors { get; init; } = new();

    /// <summary>Changes are frozen after a dispute (<c>423 identifiers_frozen</c>).</summary>
    [JsonPropertyName("frozen")]
    public bool Frozen { get; init; }
}

/// <summary>
/// One step of an identifier change: <c>factor</c> or <c>new_code</c>. A legacy change started
/// before 2026-12-15 may also carry <c>old_code</c> (a code sent to the old value); the server no
/// longer creates that step.
/// </summary>
public sealed record IdentifierChangeStep
{
    [JsonPropertyName("step")]
    public string Step { get; init; } = "";

    [JsonPropertyName("done")]
    public bool Done { get; init; }
}

/// <summary>An identifier change in progress (<c>POST /v1/client/identifiers/changes</c>).</summary>
public sealed record IdentifierChange
{
    [JsonPropertyName("id")]
    public string Id { get; init; } = "";

    /// <summary><c>add</c>, <c>change</c> or <c>delete</c>.</summary>
    [JsonPropertyName("action")]
    public string Action { get; init; } = "";

    [JsonPropertyName("kind")]
    public string Kind { get; init; } = "";

    [JsonPropertyName("steps")]
    public List<IdentifierChangeStep> Steps { get; init; } = new();

    /// <summary>The strong factors the <c>factor</c> step accepts (<c>totp</c>, <c>passkey</c>, <c>recovery_code</c>).</summary>
    [JsonPropertyName("factors")]
    public List<string> Factors { get; init; } = new();

    [JsonPropertyName("expires_at")]
    public string? ExpiresAt { get; init; }
}

/// <summary>What starts an identifier change. <see cref="Action"/>: <c>add</c>, <c>change</c> or <c>delete</c>.</summary>
public sealed record IdentifierChangeRequest
{
    public required string Action { get; init; }

    /// <summary><c>email</c>, <c>phone</c> or <c>username</c>.</summary>
    public required string Kind { get; init; }

    /// <summary>The identifier changed or deleted (not for <c>add</c>).</summary>
    public string? IdentifierId { get; init; }

    /// <summary>The new value (<c>add</c>, <c>change</c>).</summary>
    public string? Value { get; init; }
}

/// <summary>
/// A strong factor for the <c>factor</c> step of an identifier change or a dispute restore:
/// one of <see cref="Totp"/>, <see cref="RecoveryCode"/>, or <see cref="PasskeyToken"/> with
/// <see cref="Credential"/> (from <c>PasskeyOptionsForChangeAsync</c>). SMS and email codes never satisfy it.
/// </summary>
public sealed record StrongFactor
{
    public string? Totp { get; init; }
    public string? RecoveryCode { get; init; }
    public string? PasskeyToken { get; init; }

    /// <summary>The WebAuthn assertion (JSON object) from the platform.</summary>
    public object? Credential { get; init; }

    internal Dictionary<string, object?> ToBody()
    {
        var body = new Dictionary<string, object?>();
        if (Totp is not null) body["totp"] = Totp;
        if (RecoveryCode is not null) body["recovery_code"] = RecoveryCode;
        if (PasskeyToken is not null) body["passkey_token"] = PasskeyToken;
        if (Credential is not null) body["credential"] = Credential;
        return body;
    }
}

/// <summary>Answer of <c>POST /v1/client/identifiers/changes/{id}/passkey/options</c>.</summary>
public sealed record IdentifierPasskeyOptions
{
    [JsonPropertyName("passkey_token")]
    public string PasskeyToken { get; init; } = "";

    /// <summary>WebAuthn request options for the platform's passkey API.</summary>
    [JsonPropertyName("options")]
    public JsonElement Options { get; init; }
}

/// <summary>Answer of a confirmed identifier change: the user as it is now and their identifiers.</summary>
public sealed record IdentifierChangeResult
{
    [JsonPropertyName("user")]
    public User? User { get; init; }

    [JsonPropertyName("identifiers")]
    public List<Identifier> Identifiers { get; init; } = new();
}
