# FoxLogin for .NET

Official .NET SDK for [Fox Login](https://foxlogin.app): client (sign-up, sign-in, sessions) and
server-side token verification + management API.

## Install

```bash
dotnet add package FoxLogin
```

Targets `net8.0`. Ed25519 verification is provided by `NSec.Cryptography` (bundles libsodium
natively, no system package required).

## Client quick start (end users — publishable key)

```csharp
using FoxLogin;

var fox = new FoxLoginClient(new FoxLoginClientOptions { PublishableKey = "pk_live_eu_..." });

await fox.SignUpAsync("a@b.com", "secret", "DE");
// -> { Status = "verification_sent" }, sent by email
var result = await fox.VerifySignUpAsync("a@b.com", "123456");

User user;
if (result.IsMfaRequired)
{
    // ask the user for their TOTP/recovery code, then:
    user = await fox.VerifyMfaAsync(result.MfaToken!, "123456"); // stores the session
}
else
{
    user = result.User!; // session is already stored
}

result = await fox.SignInAsync("a@b.com", "secret"); // same SignInResult shape
var token = await fox.GetTokenAsync(); // refreshes automatically when near expiry; send as Bearer <token>

fox.OnChange(state =>
{
    // state.Status is AuthStatus.SignedIn (with state.User) or AuthStatus.SignedOut
});

await fox.SignOutAsync();
```

`SignInAsync`, `VerifySignUpAsync`, `SignInWithCodeAsync` and `ConfirmPasswordResetAsync` all
return this `SignInResult`: `IsMfaRequired == false` (with `User` set) when no second factor is
configured, or `IsMfaRequired == true` (with `MfaToken` set) when the user has TOTP on — nothing
is stored until `VerifyMfaAsync` succeeds.

Passwordless sign-in and password reset are also available:

```csharp
await fox.SendSignInCodeAsync("a@b.com");
var codeResult = await fox.SignInWithCodeAsync("a@b.com", "123456"); // SignInResult — may require MFA

await fox.StartPasswordResetAsync("a@b.com");
var resetResult = await fox.ConfirmPasswordResetAsync("a@b.com", "654321", "new-secret"); // ends every other session
```

`GetTokenAsync()` is safe to call concurrently: overlapping callers share one in-flight HTTP
refresh (guarded by a `SemaphoreSlim`), since refresh tokens rotate and a second parallel refresh
would be treated as reuse and end the session.

### Session storage

The session (refresh token, access token, user) is kept via `FoxLogin.ISessionStore`.
`MemorySessionStore` (the default) keeps it only for the process's lifetime. Implement
`ISessionStore` to store it anywhere else — ASP.NET Core's `IDistributedCache`, a database, an
encrypted cookie, Keychain/Keystore on mobile via MAUI, etc.

### Where users are stored

You never pick a region. Each user is stored in the region of the country they choose at
sign-up (Türkiye → TR, every other country → EU), and the SDK sends every call to the right
place: sign-up to the country's region, sign-in, codes and password reset to the region that has
the address (it asks `/v1/client/locate` once per address), session calls (refresh, sign-out,
two-factor, profile) to the user's region. Your code is the same for every user.

```csharp
var region = await fox.RegionForCountryAsync("TR"); // "TR"

// Tests or self-hosting: point regions at your own hosts.
var local = new FoxLoginClient(new FoxLoginClientOptions
{
    PublishableKey = "pk_live_eu_...",
    RegionHosts = new Dictionary<string, string> { ["EU"] = "http://localhost:8081", ["TR"] = "http://localhost:8082" },
});
```

### Check input before sending

```csharp
FoxLoginValidators.IsValidEmail("ayse@anka.com.tr");     // true
FoxLoginValidators.NormalizePhone("+90 532 123 45 67");  // "+905321234567" (the country code is required)
FoxLoginValidators.IsValidPhone("0532 123 45 67");       // false
FoxLoginValidators.IsValidUsername("ece_k");             // true
var check = await fox.CheckAvailabilityAsync("username", "ece"); // check.Available, check.Value (normalised)
```

`CheckAvailabilityAsync` works for usernames and phone numbers (unique in the application across
all regions). Email addresses are never checked this way, so nobody can find out which
addresses have accounts. `SignUpAsync` throws `invalid_email` or `invalid_field`
(`Details["field"] == "phone"`) with `Status == 0` before sending a malformed email or phone.

### Sign in with Google

```csharp
// Sign-in page: redirect the browser (the redirect URI must be listed under Redirect URLs).
var state = Convert.ToHexString(RandomNumberGenerator.GetBytes(16)); // keep it in the user's session
return Redirect(fox.GoogleSignInUrl("https://your.app/auth/callback", state: state));

// https://your.app/auth/callback — pass the full URL and the state you kept:
var r = await fox.HandleRedirectAsync(Request.GetDisplayUrl(), expectedState: state); // null: not a Fox Login return
if (r?.Status == "country_required")
    await fox.CompleteGoogleSignUpAsync(r.Ticket!, "TR"); // ask the user first
else if (r?.Status == "profile_required")
    // The application requires fields Google doesn't give (r.Fields, e.g. ["username"]).
    // Ask for them (and the country when r.Country is null); fix errors and send again.
    await fox.CompleteGoogleSignUpAsync(r.Ticket!, r.Country ?? "TR",
        new Dictionary<string, object?> { ["username"] = "ada" });
else if (r?.Status == "mfa_required")
    await fox.VerifyMfaAsync(r.SignIn!.MfaToken!, code);
// fox_error throws FoxLoginError with that code (e.g. "access_denied").
```

`ExchangeGoogleCodeAsync(code, region)` is still there when you read `fox_code` / `fox_region`
yourself. A `phone` in the profile that isn't an international number throws `invalid_field`
before anything is sent.

Whether Google shows Fox Login's app or your own Google app is set in the dashboard; the code is
the same in both cases.

### Sign in with an SMS code

```csharp
// Dashboard › Login settings › SMS. Users need a phone number in their profile.
await fox.SendSmsCodeAsync("+905321234567");            // sent at the region of that user
var r = await fox.SignInWithSmsAsync("+905321234567", code); // like SignInAsync
```

A number without the country code throws `invalid_field` (status 0) before anything is sent.

### Only some countries (IP check)

```csharp
// Dashboard › Login settings › General: "Only listed countries" + IP check (sign-up, sign-in).
var ip = await fox.CheckIpAsync(); // Country "US", SignUpAllowed false, SignInAllowed true, IpCheck true
if (!ip.SignUpAllowed) ShowMessage("Sign-up is not available in your country.");
// The server refuses anyway with FoxLoginError code "ip_country_not_allowed" (403).
```

The IP is the caller's: call it from the visitor's device (a desktop or mobile app), not from
your backend on their behalf.

### Two-factor authentication

```csharp
// The signed-in user turns 2FA on in their settings:
var setup = await fox.SetupTotpAsync();                 // show setup.OtpauthUrl as a QR code
var enabled = await fox.EnableTotpAsync(code);          // first code from the app
// show enabled.RecoveryCodes once
await fox.DisableTotpAsync(code);

// Application policy "required" (dashboard › Login settings › 2FA): a user without 2FA
// sets it up during sign-in, before getting a session.
var r = await fox.SignInAsync(email, password);
if (r.IsMfaSetupRequired) // r.Status == "mfa_setup_required"
{
    var qr = await fox.SetupTotpAsync(r.MfaToken);
    var done = await fox.EnableTotpAsync(code, r.MfaToken); // signed in: done.User
}
```

`RecoveryCodes` is empty when the application turned recovery codes off.

### Sign-up fields

```csharp
var app = await fox.GetAppConfigAsync(); // sign-in methods, providers and user fields of the application
// app.UserFields.Fields["username"].Mode == "required" -> show a required username input
await fox.SignUpAsync(email, password, "TR", name,
    new Dictionary<string, object?> { ["username"] = "ayse", ["plan"] = "pro" });
```

A missing or invalid field throws `FoxLoginError` with code `missing_field` / `invalid_field`
(400) or `field_taken` (409); `error.Details["field"]` names the field. A sign-in method that is
off answers `method_disabled` (403). `User.Profile` holds the field values.

### Users edit their profile

```csharp
var me = await fox.GetProfileAsync();
await fox.UpdateProfileAsync("Ece", new Dictionary<string, object?> { ["username"] = "ece" }); // only "user can edit" fields
```

Both need a signed-in user (`signed_out`, 401, otherwise) and update `fox.User`. Errors:
`field_not_editable`, `missing_field`, `invalid_field` (400) and `field_taken` (409), with
`Details["field"]`.

## Server quick start (your backend — verify tokens, manage users)

```csharp
using FoxLogin;

try
{
    var claims = await FoxLoginTokenVerifier.VerifyTokenAsync(bearerToken, new VerifyOptions
    {
        ApplicationId = "app_123",
    });
    // claims.Sub is the user id, claims.Rgn the region, claims.Labels custom labels.
}
catch (FoxLoginError e)
{
    // e.Code: "invalid_token" | "wrong_application", e.Status == 401
}
```

```csharp
// A secret key (sk_live_...) belongs to one application. Copy it from the application's API keys tab.
var admin = new FoxLoginAdminClient(new FoxLoginAdminClientOptions
{
    SecretKey = Environment.GetEnvironmentVariable("FOXLOGIN_SECRET_KEY"),
});
var user = await admin.CreateUserAsync("app_...", new CreateUserRequest { Email = "a@b.com", Country = "DE" });
```

A secret key works only inside its own application, within the role you gave it (Full access,
Read and write users, Read only). For work across applications, such as creating a new
application, use an organization API key (`fk_live_...`, page "API keys" in the dashboard).
`ApiKey` and `SecretKey` are the same option.

```csharp
var org = new FoxLoginAdminClient(new FoxLoginAdminClientOptions
{
    ApiKey = Environment.GetEnvironmentVariable("FOXLOGIN_API_KEY"),
});
var app = await org.CreateApplicationAsync(new CreateApplicationRequest { Name = "My App", Region = "EU" });
```

Keep both keys on your server. Never ship them to a browser or app.

### ASP.NET Core middleware

```csharp
// FoxLoginAuthMiddleware.cs
using FoxLogin;

public sealed class FoxLoginAuthMiddleware
{
    private readonly RequestDelegate _next;
    private readonly string? _applicationId;

    public FoxLoginAuthMiddleware(RequestDelegate next, IConfiguration config)
    {
        _next = next;
        _applicationId = config["FoxLogin:ApplicationId"];
    }

    public async Task InvokeAsync(HttpContext context)
    {
        var header = context.Request.Headers.Authorization.ToString();
        if (!header.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
        {
            context.Response.StatusCode = StatusCodes.Status401Unauthorized;
            return;
        }

        try
        {
            var claims = await FoxLoginTokenVerifier.VerifyTokenAsync(
                header["Bearer ".Length..],
                new VerifyOptions { ApplicationId = _applicationId });
            context.Items["FoxLoginClaims"] = claims;
        }
        catch (FoxLoginError e)
        {
            context.Response.StatusCode = e.Status;
            await context.Response.WriteAsJsonAsync(new { error = new { code = e.Code } });
            return;
        }

        await _next(context);
    }
}
```

Register it in `Program.cs` and apply it to the routes that require a signed-in user:

```csharp
app.UseWhen(
    ctx => ctx.Request.Path.StartsWithSegments("/api"),
    branch => branch.UseMiddleware<FoxLoginAuthMiddleware>());
```

## Errors

Every failed call throws `FoxLogin.FoxLoginError` with `Status`, `Code`, `Message`, `Retryable`,
`RetryAfter` (seconds, from `Retry-After`), `Region` and `Details` (e.g. `{"user_id": "..."}` on
`email_exists`).

## Testing your own code against this SDK

Inject an `HttpClient` built on a fake `HttpMessageHandler` via the `HttpClient` option on
`FoxLoginClientOptions` / `FoxLoginAdminClientOptions` — see
`tests/FoxLogin.Tests/FakeHttpMessageHandler.cs` in this repository for the helper used by the
SDK's own test suite. `FoxLoginTokenVerifier.VerifyTokenAsync` takes an injectable key set via
`VerifyOptions.Keys` so tests can verify against locally generated Ed25519 keys.

## Development

```bash
dotnet test
```

## SDK contract

This SDK implements the client parts of [Fox Login's cross-SDK contract](SDK-SPEC.md) at
version 0.3 (two-factor sign-in).

## License

MIT — see [LICENSE](LICENSE).
