using System.Collections.Generic;
using System.Text.Json.Serialization;

namespace FoxLogin.Models;

/// <summary>
/// Public configuration of an application (<c>GET /v1/client/app</c>): which sign-in methods are
/// on, the providers, and the user fields the sign-up form should show.
/// </summary>
public sealed record AppConfig
{
    [JsonPropertyName("id")]
    public string Id { get; init; } = "";

    [JsonPropertyName("name")]
    public string Name { get; init; } = "";

    [JsonPropertyName("region")]
    public string Region { get; init; } = "";

    [JsonPropertyName("sign_in")]
    public SignInMethods SignIn { get; init; } = new();

    [JsonPropertyName("providers")]
    public AppProviders Providers { get; init; } = new();

    [JsonPropertyName("user_fields")]
    public UserFields UserFields { get; init; } = new();

    [JsonPropertyName("country_restriction")]
    public CountryRestriction CountryRestriction { get; init; } = new();

    /// <summary>Users live in their country's region: hosts per region and the country → region map. Null on older servers.</summary>
    [JsonPropertyName("regions")]
    public RegionMap? Regions { get; init; }

    /// <summary>How people join: <c>public</c> or <c>invitation_only</c> (hide the sign-up form; people join with <see cref="FoxLoginClient.AcceptInvitationAsync"/>). Null on older servers.</summary>
    [JsonPropertyName("sign_up")]
    public SignUpSettings? SignUp { get; init; }

    /// <summary>How a password reset works: <c>code</c> or <c>link</c> (the email links to your page). Null on older servers.</summary>
    [JsonPropertyName("password_reset")]
    public PasswordResetSettings? PasswordReset { get; init; }

    /// <summary>
    /// Which identifiers sign-up takes (email / phone / username: off, optional or required),
    /// whether guest accounts are on, and the calling code the sign-in box adds to a national
    /// number. Null on older servers (email only).
    /// </summary>
    [JsonPropertyName("identifiers")]
    public IdentifierSettings? Identifiers { get; init; }

    /// <summary>Whether passkeys are on. Null on older servers.</summary>
    [JsonPropertyName("passkeys")]
    public PasskeySettings? Passkeys { get; init; }
}

/// <summary>
/// The <c>identifiers</c> object of <c>GET /v1/client/app</c>. Each mode is <c>off</c>,
/// <c>optional</c> or <c>required</c>; a user gives at least one enabled identifier (unless a guest).
/// </summary>
public sealed record IdentifierSettings
{
    [JsonPropertyName("email")]
    public string Email { get; init; } = "required";

    [JsonPropertyName("phone")]
    public string Phone { get; init; } = "off";

    [JsonPropertyName("username")]
    public string Username { get; init; } = "off";

    /// <summary>Guest accounts (<see cref="FoxLogin.Frontend.FoxLoginFrontend.SignUpAsGuestAsync"/>) are on.</summary>
    [JsonPropertyName("guest")]
    public bool Guest { get; init; }

    /// <summary>Digits (e.g. <c>90</c>) the sign-in box adds to a national number, or null.</summary>
    [JsonPropertyName("default_calling_code")]
    public string? DefaultCallingCode { get; init; }
}

public sealed record SignUpSettings
{
    /// <summary><c>public</c> or <c>invitation_only</c>.</summary>
    [JsonPropertyName("mode")]
    public string Mode { get; init; } = "public";
}

public sealed record PasswordResetSettings
{
    /// <summary><c>code</c> or <c>link</c>.</summary>
    [JsonPropertyName("method")]
    public string Method { get; init; } = "code";
}

public sealed record PasskeySettings
{
    [JsonPropertyName("enabled")]
    public bool Enabled { get; init; }

    /// <summary>The WebAuthn relying party id.</summary>
    [JsonPropertyName("rp_id")]
    public string? RpId { get; init; }
}

/// <summary>
/// Where the application's users are stored: <see cref="Hosts"/> maps a region (<c>EU</c>,
/// <c>TR</c>) to its host, <see cref="Countries"/> maps a country to a region, and every other
/// country goes to <see cref="Default"/>.
/// </summary>
public sealed record RegionMap
{
    [JsonPropertyName("hosts")]
    public Dictionary<string, string> Hosts { get; init; } = new();

    [JsonPropertyName("countries")]
    public Dictionary<string, string> Countries { get; init; } = new();

    [JsonPropertyName("default")]
    public string Default { get; init; } = "EU";
}

/// <summary>Which sign-in methods are on.</summary>
public sealed record SignInMethods
{
    [JsonPropertyName("password")]
    public bool Password { get; init; }

    [JsonPropertyName("email_code")]
    public bool EmailCode { get; init; }

    /// <summary>Magic links are on (false on older servers).</summary>
    [JsonPropertyName("magic_link")]
    public bool MagicLink { get; init; }

    /// <summary>
    /// People may sign in with their username instead of their email (pass it to
    /// <see cref="FoxLogin.Frontend.FoxLoginFrontend.SignInWithIdentifierAsync"/>). False on older servers.
    /// </summary>
    [JsonPropertyName("username")]
    public bool Username { get; init; }

    /// <summary>Sign-in with an SMS code (phone identifiers) is on. False on older servers.</summary>
    [JsonPropertyName("sms")]
    public bool Sms { get; init; }
}

public sealed record AppProviders
{
    [JsonPropertyName("google")]
    public ProviderState Google { get; init; } = new();

    /// <summary>Null on older servers.</summary>
    [JsonPropertyName("microsoft")]
    public ProviderState? Microsoft { get; init; }

    /// <summary>Null on older servers.</summary>
    [JsonPropertyName("github")]
    public ProviderState? Github { get; init; }

    /// <summary>Null on older servers.</summary>
    [JsonPropertyName("apple")]
    public ProviderState? Apple { get; init; }
}

public sealed record ProviderState
{
    [JsonPropertyName("enabled")]
    public bool Enabled { get; init; }
}

/// <summary>Built-in fields keyed by name, and the application's custom fields.</summary>
public sealed record UserFields
{
    [JsonPropertyName("fields")]
    public Dictionary<string, FieldRule> Fields { get; init; } = new();

    [JsonPropertyName("custom")]
    public List<CustomField> Custom { get; init; } = new();
}

/// <summary>
/// <see cref="Mode"/> is <c>off</c>, <c>optional</c> or <c>required</c> (<c>on</c> is read as
/// <c>optional</c>: see <see cref="Normalized"/>). <c>email</c> is a field key too: its mode
/// says whether sign-up asks for an email.
/// </summary>
public sealed record FieldRule
{
    [JsonPropertyName("mode")]
    public string Mode { get; init; } = "off";

    [JsonPropertyName("editable")]
    public bool Editable { get; init; }

    /// <summary><see cref="Mode"/> with the <c>on</c> alias read as <c>optional</c>.</summary>
    [JsonIgnore]
    public string Normalized => Mode == "on" ? "optional" : Mode;
}

/// <summary>
/// An application-defined field. <see cref="Type"/> is <c>text</c>, <c>number</c>, <c>date</c>,
/// <c>boolean</c>, <c>select</c> or <c>url</c>; <see cref="Options"/> is set for <c>select</c>.
/// </summary>
public sealed record CustomField
{
    [JsonPropertyName("key")]
    public string Key { get; init; } = "";

    [JsonPropertyName("label")]
    public string Label { get; init; } = "";

    [JsonPropertyName("type")]
    public string Type { get; init; } = "text";

    [JsonPropertyName("mode")]
    public string Mode { get; init; } = "off";

    [JsonPropertyName("editable")]
    public bool Editable { get; init; }

    [JsonPropertyName("options")]
    public List<string>? Options { get; init; }

    /// <summary>When the field was turned off (RFC 3339), or null. It can be deleted 30 days later (<c>422 custom_field_not_deletable</c> before).</summary>
    [JsonPropertyName("off_since")]
    public string? OffSince { get; init; }
}
