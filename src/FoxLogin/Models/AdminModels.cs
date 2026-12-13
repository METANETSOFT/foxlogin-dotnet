using System.Collections.Generic;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace FoxLogin.Models;

/// <summary>The answer of <see cref="FoxLogin.Server.FoxLoginServer.BatchUsersAsync"/>.</summary>
public sealed record UserBatch
{
    [JsonPropertyName("data")]
    public List<User> Data { get; init; } = new();

    /// <summary>Ids that belong to no user of the application.</summary>
    [JsonPropertyName("not_found")]
    public List<string> NotFound { get; init; } = new();

    /// <summary>Regions that could not be asked; <see cref="Partial"/> is true then.</summary>
    [JsonPropertyName("regions_unavailable")]
    public List<string> RegionsUnavailable { get; init; } = new();

    [JsonPropertyName("partial")]
    public bool Partial { get; init; }
}

/// <summary>An invitation for a person to become a user of an application.</summary>
public sealed record UserInvitation
{
    [JsonPropertyName("id")]
    public string Id { get; init; } = "";

    [JsonPropertyName("region")]
    public string Region { get; init; } = "";

    [JsonPropertyName("email")]
    public string Email { get; init; } = "";

    [JsonPropertyName("country")]
    public string Country { get; init; } = "";

    [JsonPropertyName("name")]
    public string? Name { get; init; }

    /// <summary>Each value is a string or a list of strings.</summary>
    [JsonPropertyName("labels")]
    public Labels Labels { get; init; } = new();

    [JsonPropertyName("profile")]
    public Dictionary<string, JsonElement>? Profile { get; init; }

    [JsonPropertyName("redirect_url")]
    public string? RedirectUrl { get; init; }

    [JsonPropertyName("inviter_name")]
    public string? InviterName { get; init; }

    [JsonPropertyName("invited_by")]
    public string? InvitedBy { get; init; }

    /// <summary><c>pending</c>, <c>accepted</c>, <c>revoked</c> or <c>expired</c>.</summary>
    [JsonPropertyName("status")]
    public string Status { get; init; } = "";

    [JsonPropertyName("created_at")]
    public string CreatedAt { get; init; } = "";

    [JsonPropertyName("expires_at")]
    public string ExpiresAt { get; init; } = "";

    [JsonPropertyName("sent_at")]
    public string? SentAt { get; init; }

    [JsonPropertyName("send_count")]
    public int SendCount { get; init; }

    [JsonPropertyName("accepted_at")]
    public string? AcceptedAt { get; init; }

    [JsonPropertyName("revoked_at")]
    public string? RevokedAt { get; init; }

    [JsonPropertyName("user_id")]
    public string? UserId { get; init; }
}

/// <summary>One address of <see cref="FoxLogin.Server.FoxLoginServer.BulkInvitationsAsync"/>.</summary>
public sealed record BulkInvitationItem
{
    [JsonPropertyName("email")]
    public string Email { get; init; } = "";

    /// <summary><c>created</c> or <c>failed</c>.</summary>
    [JsonPropertyName("status")]
    public string Status { get; init; } = "";

    [JsonPropertyName("invitation")]
    public UserInvitation? Invitation { get; init; }

    [JsonPropertyName("error")]
    public BulkInvitationError? Error { get; init; }
}

public sealed record BulkInvitationError
{
    [JsonPropertyName("code")]
    public string Code { get; init; } = "";

    [JsonPropertyName("message")]
    public string Message { get; init; } = "";

    [JsonPropertyName("details")]
    public Dictionary<string, JsonElement>? Details { get; init; }
}

public sealed record BulkInvitationsResult
{
    [JsonPropertyName("data")]
    public List<BulkInvitationItem> Data { get; init; } = new();

    [JsonPropertyName("created")]
    public int Created { get; init; }

    [JsonPropertyName("failed")]
    public int Failed { get; init; }
}

/// <summary>A page of <see cref="FoxLogin.Server.FoxLoginServer.ListInvitationsAsync"/>, newest first.</summary>
public sealed record InvitationList
{
    [JsonPropertyName("data")]
    public List<UserInvitation> Data { get; init; } = new();

    /// <summary>Pass it as the cursor for the next page; null on the last page.</summary>
    [JsonPropertyName("next_cursor")]
    public string? NextCursor { get; init; }

    [JsonPropertyName("partial")]
    public bool Partial { get; init; }

    [JsonPropertyName("regions_unavailable")]
    public List<string> RegionsUnavailable { get; init; } = new();

    /// <summary>The number of invitations per status.</summary>
    [JsonPropertyName("counts")]
    public Dictionary<string, int> Counts { get; init; } = new();
}

/// <summary>A social login provider of an application. Secrets are never returned.</summary>
public sealed record SocialProvider
{
    /// <summary><c>google</c>, <c>microsoft</c>, <c>github</c> or <c>apple</c>.</summary>
    [JsonPropertyName("provider")]
    public string Provider { get; init; } = "";

    [JsonPropertyName("enabled")]
    public bool Enabled { get; init; }

    /// <summary><c>platform</c> (Fox Login's own app) or <c>custom</c> (yours).</summary>
    [JsonPropertyName("mode")]
    public string Mode { get; init; } = "";

    [JsonPropertyName("client_id")]
    public string? ClientId { get; init; }

    /// <summary>A client secret or private key is stored.</summary>
    [JsonPropertyName("secret_set")]
    public bool SecretSet { get; init; }

    [JsonPropertyName("team_id")]
    public string? TeamId { get; init; }

    [JsonPropertyName("key_id")]
    public string? KeyId { get; init; }

    /// <summary><c>ready</c> or <c>not_configured</c>.</summary>
    [JsonPropertyName("status")]
    public string Status { get; init; } = "";

    /// <summary>The redirect URL to register at the provider (mode <c>custom</c>).</summary>
    [JsonPropertyName("redirect_url")]
    public string? RedirectUrl { get; init; }

    [JsonPropertyName("shown_name")]
    public string? ShownName { get; init; }
}

internal sealed record SocialProviderList
{
    [JsonPropertyName("data")]
    public List<SocialProvider> Data { get; init; } = new();
}

/// <summary>A page of <see cref="FoxLogin.Server.FoxLoginServer.ListUsersAsync"/>.</summary>
public sealed record UserPage
{
    [JsonPropertyName("data")]
    public List<User> Data { get; init; } = new();

    [JsonPropertyName("has_more")]
    public bool HasMore { get; init; }

    /// <summary>Pass as <see cref="FoxLogin.ListUsersQuery.Cursor"/> for the next page; null on the last.</summary>
    [JsonPropertyName("next_cursor")]
    public string? NextCursor { get; init; }

    /// <summary>The number of matches, when counted.</summary>
    [JsonPropertyName("total")]
    public long? Total { get; init; }
}

/// <summary>
/// The answer of an owner identifier call. A Support-role member's call is not applied but
/// becomes an approval request: <see cref="Status"/> <c>approval_requested</c>
/// (<see cref="IsApprovalRequested"/>) with <see cref="Request"/>. Otherwise the fields the
/// server sends (<see cref="Identifier"/>, <see cref="User"/>, <see cref="Identifiers"/>) are set.
/// </summary>
public sealed record IdentifierWriteResult
{
    [JsonPropertyName("status")]
    public string? Status { get; init; }

    /// <summary>The approval request (its shape is the server's).</summary>
    [JsonPropertyName("request")]
    public JsonElement? Request { get; init; }

    [JsonPropertyName("identifier")]
    public Identifier? Identifier { get; init; }

    [JsonPropertyName("user")]
    public User? User { get; init; }

    [JsonPropertyName("identifiers")]
    public List<Identifier>? Identifiers { get; init; }

    public bool IsApprovalRequested => Status == "approval_requested";
}

/// <summary>The answer of <see cref="FoxLogin.Server.FoxLoginServer.VerifyLinkAsync"/> for a link that still holds (a stale one throws <c>410 link_stale</c>).</summary>
public sealed record LinkVerification
{
    [JsonPropertyName("valid")]
    public bool Valid { get; init; }

    [JsonPropertyName("user_id")]
    public string? UserId { get; init; }

    /// <summary>The identifier the link was sent to, as the server sends it.</summary>
    [JsonPropertyName("identifier")]
    public JsonElement? Identifier { get; init; }
}
