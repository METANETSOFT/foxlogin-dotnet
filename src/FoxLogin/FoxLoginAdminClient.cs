using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net.Http;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using FoxLogin.Internal;
using FoxLogin.Models;

namespace FoxLogin;

public sealed record CreateApplicationRequest
{
    public required string Name { get; init; }
    public required string Region { get; init; }
    public string? Sector { get; init; }
    public List<string>? UserCountries { get; init; }
    public CountryRestriction? CountryRestriction { get; init; }

    /// <summary>The signature algorithm of the application's session tokens: <c>EdDSA</c> (the server's default when null) or <c>ML-DSA-44</c>.</summary>
    public string? TokenAlg { get; init; }
}

/// <summary>The payload of <see cref="FoxLogin.Server.FoxLoginServer.UpdateApplicationAsync"/>. Null leaves a value as it is.</summary>
public sealed record UpdateApplicationRequest
{
    public string? Name { get; init; }

    /// <summary>Sign-in settings to change.</summary>
    public UpdateSignInSettings? SignIn { get; init; }
}

/// <summary>The <c>sign_in</c> settings of <see cref="UpdateApplicationRequest"/>. Null leaves a value as it is.</summary>
public sealed record UpdateSignInSettings
{
    /// <summary>
    /// Lets people sign in with their username instead of their email. Needs the <c>username</c>
    /// user field on (<c>400 username_field_off</c> otherwise).
    /// </summary>
    public bool? Username { get; init; }
}

public sealed record CreateUserRequest
{
    public required string Email { get; init; }
    public required string Country { get; init; }
    public string? Name { get; init; }
    /// <summary>Each value is a string or a list of strings; a <c>Dictionary&lt;string, string&gt;</c> converts implicitly.</summary>
    public Labels? Labels { get; init; }
    public string? Password { get; init; }
    public bool EmailVerified { get; init; }
}

/// <summary>The payload of <see cref="FoxLogin.Server.FoxLoginServer.CreateInvitationAsync"/>. Only <see cref="Email"/> and <see cref="Country"/> are required.</summary>
public sealed record CreateInvitationRequest
{
    public required string Email { get; init; }

    /// <summary>ISO 3166-1 alpha-2. Decides the region that stores the invitation and the account.</summary>
    public required string Country { get; init; }

    public string? Name { get; init; }
    public IReadOnlyDictionary<string, object?>? Profile { get; init; }
    /// <summary>Each value is a string or a list of strings; a <c>Dictionary&lt;string, string&gt;</c> converts implicitly.</summary>
    public Labels? Labels { get; init; }

    /// <summary>One of the application's redirect URLs; the email links to it with the <c>fit_…</c> token.</summary>
    public string? RedirectUrl { get; init; }

    /// <summary>1-30, default 7.</summary>
    public int? ExpiresInDays { get; init; }

    public string? InviterName { get; init; }
}

/// <summary>The payload of <see cref="FoxLogin.Server.FoxLoginServer.BulkInvitationsAsync"/>: the same settings for many addresses.</summary>
public sealed record BulkInvitationsRequest
{
    public required IReadOnlyList<string> Emails { get; init; }
    public required string Country { get; init; }
    /// <summary>Each value is a string or a list of strings; a <c>Dictionary&lt;string, string&gt;</c> converts implicitly.</summary>
    public Labels? Labels { get; init; }
    public string? RedirectUrl { get; init; }
    public int? ExpiresInDays { get; init; }
    public string? InviterName { get; init; }
}

/// <summary>
/// The credentials of your own app at a provider (mode <c>custom</c>). Write-only. Apple uses
/// <see cref="ServicesId"/>, <see cref="TeamId"/>, <see cref="KeyId"/> and
/// <see cref="PrivateKey"/> (the text of the <c>.p8</c> file); the others <see cref="ClientId"/>
/// and <see cref="ClientSecret"/>.
/// </summary>
public sealed record ProviderCredentials
{
    public string? ClientId { get; init; }
    public string? ClientSecret { get; init; }
    public string? ServicesId { get; init; }
    public string? TeamId { get; init; }
    public string? KeyId { get; init; }
    public string? PrivateKey { get; init; }
}

/// <summary>The payload of <see cref="FoxLogin.Server.FoxLoginServer.UpdateProviderAsync"/>. Null leaves a value as it is.</summary>
public sealed record UpdateProviderRequest
{
    public bool? Enabled { get; init; }

    /// <summary><c>platform</c> or <c>custom</c>.</summary>
    public string? Mode { get; init; }

    public ProviderCredentials? Credentials { get; init; }
}

/// <summary>
/// The Management API client under its name of earlier versions: the same as
/// <see cref="FoxLogin.Server.FoxLoginServer"/> (<c>using FoxLogin.Server;</c>), which new code should use.
/// </summary>
public sealed class FoxLoginAdminClient : FoxLogin.Server.FoxLoginServer
{
    /// <inheritdoc cref="FoxLogin.Server.FoxLoginServer(FoxLoginAdminClientOptions)"/>
    public FoxLoginAdminClient(FoxLoginAdminClientOptions options) : base(options)
    {
    }
}
