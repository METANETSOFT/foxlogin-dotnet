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

/// <summary>
/// The payload of <see cref="FoxLogin.Server.FoxLoginServer.UpdateApplicationAsync"/>
/// (<c>ApplicationUpdateInput</c> of the API). Null leaves a value as it is and is not sent. The
/// dictionary properties are sent as given, under the API's names (see the API reference for
/// their keys).
/// </summary>
public sealed record UpdateApplicationRequest
{
    public string? Name { get; init; }

    /// <summary>Shown on the application's card; an empty string removes it.</summary>
    public string? Description { get; init; }

    /// <summary>Must equal the application's entry region (<c>422 region_immutable</c>).</summary>
    public string? Region { get; init; }

    public string? Sector { get; init; }

    /// <summary><c>EdDSA</c> or <c>ML-DSA-44</c>.</summary>
    public string? TokenAlg { get; init; }

    /// <summary><c>user_fields</c> (<c>fields</c>, <c>custom</c>); replaces the stored value.</summary>
    public IReadOnlyDictionary<string, object?>? UserFields { get; init; }

    public UpdateIdentifierSettings? Identifiers { get; init; }

    /// <summary>Sign-in settings to change.</summary>
    public UpdateSignInSettings? SignIn { get; init; }

    /// <summary>The password policy.</summary>
    public UpdatePasswordRules? Password { get; init; }

    /// <summary>The automatic lock of password sign-in.</summary>
    public UpdateLockout? Lockout { get; init; }

    /// <summary>How long sessions last.</summary>
    public UpdateSessionRules? Session { get; init; }

    /// <summary>Refuse addresses of disposable e-mail services (<c>400 disposable_email</c>).</summary>
    public bool? BlockDisposableEmail { get; init; }

    public UpdatePasswordReset? PasswordReset { get; init; }

    /// <summary><c>sign_in_redirects</c> (<c>default</c>, <c>providers</c>); null or "" clears an address.</summary>
    public IReadOnlyDictionary<string, object?>? SignInRedirects { get; init; }

    public UpdateSignUp? SignUp { get; init; }

    public UpdateMfaSettings? Mfa { get; init; }

    /// <summary>Replaces the whole list (at most 20); an empty list is sent as <c>[]</c>.</summary>
    public IReadOnlyList<string>? RedirectUrls { get; init; }

    /// <summary>
    /// Browser origins allowed to use the publishable key (at most 20). Replaces the list; an
    /// empty list allows every origin.
    /// </summary>
    public IReadOnlyList<string>? AllowedOrigins { get; init; }

    /// <summary><c>sms</c> (<c>AppSmsSettings</c>), merged.</summary>
    public IReadOnlyDictionary<string, object?>? Sms { get; init; }

    /// <summary><c>hosted</c>: the look of the hosted sign-in pages, merged.</summary>
    public IReadOnlyDictionary<string, object?>? Hosted { get; init; }

    /// <summary><c>country_restriction</c> (<c>mode</c>, <c>countries</c>, <c>ip_check</c>); replaces the stored value.</summary>
    public IReadOnlyDictionary<string, object?>? CountryRestriction { get; init; }

    /// <summary><c>providers</c> (<c>google</c>: <c>enabled</c>, <c>mode</c>, <c>client_id</c>, <c>client_secret</c>).</summary>
    public IReadOnlyDictionary<string, object?>? Providers { get; init; }

    /// <summary><c>captcha</c> (<c>CaptchaInput</c>), merged.</summary>
    public IReadOnlyDictionary<string, object?>? Captcha { get; init; }

    /// <summary><c>passkeys</c>, merged.</summary>
    public IReadOnlyDictionary<string, object?>? Passkeys { get; init; }

    internal Dictionary<string, object?> ToBody()
    {
        var body = new Dictionary<string, object?>();
        void Set(Dictionary<string, object?> d, string key, object? value) { if (value is not null) d[key] = value; }
        Set(body, "name", Name);
        Set(body, "description", Description);
        Set(body, "region", Region);
        Set(body, "sector", Sector);
        Set(body, "token_alg", TokenAlg);
        Set(body, "user_fields", UserFields);
        if (Identifiers is { } i)
        {
            var d = new Dictionary<string, object?>();
            Set(d, "multi_email", i.MultiEmail);
            Set(d, "multi_phone", i.MultiPhone);
            Set(d, "multi_username", i.MultiUsername);
            if (i.DefaultCallingCode is not null) d["default_calling_code"] = i.DefaultCallingCode.Length == 0 ? null : i.DefaultCallingCode;
            Set(d, "recovery_optional", i.RecoveryOptional);
            body["identifiers"] = d;
        }
        if (SignIn is { } s)
        {
            var d = new Dictionary<string, object?>();
            Set(d, "password", s.Password);
            Set(d, "email_code", s.EmailCode);
            Set(d, "magic_link", s.MagicLink);
            Set(d, "username", s.Username);
            Set(d, "merge_same_email", s.MergeSameEmail);
            Set(d, "email_delivery", s.EmailDelivery);
            Set(d, "sms", s.Sms);
            Set(d, "sms_delivery", s.SmsDelivery);
            body["sign_in"] = d;
        }
        if (Password is { } p)
        {
            var d = new Dictionary<string, object?>();
            Set(d, "min_length", p.MinLength);
            Set(d, "require_digit", p.RequireDigit);
            Set(d, "require_mixed_case", p.RequireMixedCase);
            Set(d, "require_symbol", p.RequireSymbol);
            Set(d, "leaked_check", p.LeakedCheck);
            body["password"] = d;
        }
        if (Lockout is { } l)
        {
            var d = new Dictionary<string, object?>();
            Set(d, "enabled", l.Enabled);
            Set(d, "max_attempts", l.MaxAttempts);
            Set(d, "window_minutes", l.WindowMinutes);
            Set(d, "lock_minutes", l.LockMinutes);
            body["lockout"] = d;
        }
        if (Session is { } se)
        {
            var d = new Dictionary<string, object?>();
            Set(d, "lifetime_minutes", se.LifetimeMinutes);
            if (se.IdleTimeoutMinutes is { } idle) d["idle_timeout_minutes"] = idle == 0 ? null : idle;
            body["session"] = d;
        }
        Set(body, "block_disposable_email", BlockDisposableEmail);
        if (PasswordReset is { } r)
        {
            var d = new Dictionary<string, object?>();
            Set(d, "method", r.Method);
            if (r.RedirectUrl is not null) d["redirect_url"] = r.RedirectUrl.Length == 0 ? null : r.RedirectUrl;
            body["password_reset"] = d;
        }
        Set(body, "sign_in_redirects", SignInRedirects);
        if (SignUp is { } u)
        {
            var d = new Dictionary<string, object?>();
            Set(d, "mode", u.Mode);
            body["sign_up"] = d;
        }
        if (Mfa is { } m)
        {
            var d = new Dictionary<string, object?>();
            Set(d, "policy", m.Policy);
            Set(d, "recovery_codes", m.RecoveryCodes);
            Set(d, "sms", m.Sms);
            Set(d, "email", m.Email);
            body["mfa"] = d;
        }
        Set(body, "redirect_urls", RedirectUrls);
        Set(body, "allowed_origins", AllowedOrigins);
        Set(body, "sms", Sms);
        Set(body, "hosted", Hosted);
        Set(body, "country_restriction", CountryRestriction);
        Set(body, "providers", Providers);
        Set(body, "captcha", Captcha);
        Set(body, "passkeys", Passkeys);
        return body;
    }
}

/// <summary>
/// The <c>sign_in</c> settings of <see cref="UpdateApplicationRequest"/>, merged into the stored
/// value. Null leaves a value as it is. At least one way to sign in must stay on
/// (<c>422 no_sign_in_method</c>).
/// </summary>
public sealed record UpdateSignInSettings
{
    public bool? Password { get; init; }
    public bool? EmailCode { get; init; }
    public bool? MagicLink { get; init; }

    /// <summary>
    /// Lets people sign in with their username instead of their email. Needs the <c>username</c>
    /// user field on (<c>400 username_field_off</c> otherwise).
    /// </summary>
    public bool? Username { get; init; }

    /// <summary>Chosen when the application is created; another value is <c>400 immutable_setting</c>.</summary>
    public bool? MergeSameEmail { get; init; }

    /// <summary><c>foxlogin</c> or <c>api</c>.</summary>
    public string? EmailDelivery { get; init; }

    public bool? Sms { get; init; }

    /// <summary><c>foxlogin</c> or <c>api</c>.</summary>
    public string? SmsDelivery { get; init; }
}

/// <summary>The <c>identifiers</c> settings of <see cref="UpdateApplicationRequest"/>. The <c>multi_*</c> options need Pro or higher.</summary>
public sealed record UpdateIdentifierSettings
{
    public bool? MultiEmail { get; init; }
    public bool? MultiPhone { get; init; }
    public bool? MultiUsername { get; init; }

    /// <summary>Country calling code (digits, e.g. <c>90</c>); an empty string sends null and removes it.</summary>
    public string? DefaultCallingCode { get; init; }

    public bool? RecoveryOptional { get; init; }
}

/// <summary>The password policy (<c>password</c>) of <see cref="UpdateApplicationRequest"/>.</summary>
public sealed record UpdatePasswordRules
{
    /// <summary>8 to 128.</summary>
    public int? MinLength { get; init; }
    public bool? RequireDigit { get; init; }
    public bool? RequireMixedCase { get; init; }
    public bool? RequireSymbol { get; init; }

    /// <summary>Refuse passwords that appeared in a known data breach.</summary>
    public bool? LeakedCheck { get; init; }
}

/// <summary>The automatic lock of password sign-in (<c>lockout</c>) of <see cref="UpdateApplicationRequest"/>.</summary>
public sealed record UpdateLockout
{
    public bool? Enabled { get; init; }

    /// <summary>3 to 20.</summary>
    public int? MaxAttempts { get; init; }

    /// <summary>1 to 1440.</summary>
    public int? WindowMinutes { get; init; }

    /// <summary>1 to 1440.</summary>
    public int? LockMinutes { get; init; }
}

/// <summary>How long sessions last (<c>session</c>) of <see cref="UpdateApplicationRequest"/>.</summary>
public sealed record UpdateSessionRules
{
    /// <summary>60 to 129600.</summary>
    public int? LifetimeMinutes { get; init; }

    /// <summary>5 to 43200; 0 sends null: no idle timeout.</summary>
    public int? IdleTimeoutMinutes { get; init; }
}

/// <summary>The <c>password_reset</c> settings of <see cref="UpdateApplicationRequest"/>.</summary>
public sealed record UpdatePasswordReset
{
    /// <summary><c>code</c> or <c>link</c>.</summary>
    public string? Method { get; init; }

    /// <summary>One of <c>redirect_urls</c>; an empty string sends null and removes it.</summary>
    public string? RedirectUrl { get; init; }
}

/// <summary>The <c>sign_up</c> settings of <see cref="UpdateApplicationRequest"/>.</summary>
public sealed record UpdateSignUp
{
    /// <summary><c>public</c> or <c>invitation_only</c>.</summary>
    public string? Mode { get; init; }
}

/// <summary>The <c>mfa</c> settings of <see cref="UpdateApplicationRequest"/>, merged into the stored value.</summary>
public sealed record UpdateMfaSettings
{
    /// <summary><c>off</c>, <c>optional</c> or <c>required</c>.</summary>
    public string? Policy { get; init; }
    public bool? RecoveryCodes { get; init; }
    public bool? Sms { get; init; }
    public bool? Email { get; init; }
}

/// <summary>
/// The payload of <see cref="FoxLogin.Server.FoxLoginServer.CreateUserAsync"/>: at least one of
/// <see cref="Email"/>, <see cref="Phone"/>, <see cref="Username"/> (<c>400 missing_identifier</c>
/// otherwise). Null values are not sent.
/// </summary>
public sealed record CreateUserRequest
{
    public string? Email { get; init; }

    /// <summary>International format (<c>+905321234567</c>).</summary>
    public string? Phone { get; init; }

    public string? Username { get; init; }
    public required string Country { get; init; }
    public string? Name { get; init; }
    /// <summary>Each value is a string or a list of strings; a <c>Dictionary&lt;string, string&gt;</c> converts implicitly.</summary>
    public Labels? Labels { get; init; }
    public string? Password { get; init; }
    public bool EmailVerified { get; init; }

    /// <summary>The phone is already proven (sent only when set).</summary>
    public bool? PhoneVerified { get; init; }

    /// <summary>The values of the application's user fields.</summary>
    public IReadOnlyDictionary<string, object?>? Profile { get; init; }
}

/// <summary>
/// Filters of <see cref="FoxLogin.Server.FoxLoginServer.ListUsersAsync"/>
/// (<c>GET /v1/applications/{appId}/users</c>). Null filters are not sent.
/// </summary>
public sealed record ListUsersQuery
{
    /// <summary>Free text: part of an email or a name, or a user id.</summary>
    public string? Q { get; init; }

    /// <summary>Exact email.</summary>
    public string? Email { get; init; }

    /// <summary><c>key:value</c> label filters (all must match).</summary>
    public IReadOnlyList<string>? Labels { get; init; }

    /// <summary><c>false</c>: users whose email is not verified (<c>email_verified=false</c>).</summary>
    public bool? EmailVerified { get; init; }

    /// <summary><c>false</c>: users whose phone is not verified (<c>phone_verified=false</c>).</summary>
    public bool? PhoneVerified { get; init; }

    /// <summary>E.g. <c>-created_at</c> (the default).</summary>
    public string? Sort { get; init; }

    /// <summary>1-200, default 50.</summary>
    public int? Limit { get; init; }

    public string? Cursor { get; init; }

    /// <summary>Count the matches (first page).</summary>
    public bool Count { get; init; }
}

/// <summary>
/// An identifier an owner adds (<see cref="FoxLogin.Server.FoxLoginServer.AddUserIdentifierAsync"/>).
/// Owner-set values start unverified unless <see cref="Verified"/> is set; the user's existing
/// channels are notified first.
/// </summary>
public sealed record AddIdentifierRequest
{
    /// <summary><c>email</c>, <c>phone</c> or <c>username</c>.</summary>
    public required string Kind { get; init; }
    public required string Value { get; init; }
    public bool? Verified { get; init; }
    public bool? Primary { get; init; }
}

/// <summary>Changes to an identifier (<see cref="FoxLogin.Server.FoxLoginServer.UpdateUserIdentifierAsync"/>). Null leaves a value as it is.</summary>
public sealed record UpdateIdentifierRequest
{
    public string? Value { get; init; }
    public bool? Verified { get; init; }
    public bool? Primary { get; init; }
}

/// <summary>Expectations of <see cref="FoxLogin.Server.FoxLoginServer.VerifyLinkAsync"/>: the link must still belong to this email / user.</summary>
public sealed record LinkExpectations
{
    public string? ExpectEmail { get; init; }
    public string? ExpectUserId { get; init; }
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
