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
var user = await fox.VerifySignUpAsync("a@b.com", "123456");

user = await fox.SignInAsync("a@b.com", "secret");
var token = await fox.GetTokenAsync(); // refreshes automatically when near expiry; send as Bearer <token>

fox.OnChange(state =>
{
    // state.Status is AuthStatus.SignedIn (with state.User) or AuthStatus.SignedOut
});

await fox.SignOutAsync();
```

Passwordless sign-in and password reset are also available:

```csharp
await fox.SendSignInCodeAsync("a@b.com");
await fox.SignInWithCodeAsync("a@b.com", "123456");

await fox.StartPasswordResetAsync("a@b.com");
await fox.ConfirmPasswordResetAsync("a@b.com", "654321", "new-secret");
```

`GetTokenAsync()` is safe to call concurrently: overlapping callers share one in-flight HTTP
refresh (guarded by a `SemaphoreSlim`), since refresh tokens rotate and a second parallel refresh
would be treated as reuse and end the session.

### Session storage

The session (refresh token, access token, user) is kept via `FoxLogin.ISessionStore`.
`MemorySessionStore` (the default) keeps it only for the process's lifetime. Implement
`ISessionStore` to store it anywhere else — ASP.NET Core's `IDistributedCache`, a database, an
encrypted cookie, Keychain/Keystore on mobile via MAUI, etc.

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
var admin = new FoxLoginAdminClient(new FoxLoginAdminClientOptions { ApiKey = "fk_live_..." });
var app = await admin.CreateApplicationAsync(new CreateApplicationRequest { Name = "My App", Region = "EU" });
var user = await admin.CreateUserAsync(app.Id, new CreateUserRequest { Email = "a@b.com", Country = "DE" });
```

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

## License

MIT — see [LICENSE](LICENSE).
