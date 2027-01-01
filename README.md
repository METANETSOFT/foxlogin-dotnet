# FoxLogin for .NET

Official .NET SDK for [Fox Login](https://foxlogin.app): client (sign-up, sign-in, sessions) and
server-side token verification + management API.

## Install

```bash
dotnet add package FoxLogin
```

Targets `net8.0`. Ed25519 verification is provided by `NSec.Cryptography` (bundles libsodium
natively, no system package required) and ML-DSA-44 verification by `BouncyCastle.Cryptography`
(managed code).

## Two entry points: frontend and server

The namespace you import says which side the code is for:

| Namespace | Runs in | Key | What it has |
|---|---|---|---|
| `FoxLogin.Frontend` | app (desktop, MAUI, Blazor, …) | publishable `pk_live_…` | `FoxLoginFrontend`: configuration, sign-up (one call or in steps), password and email-code sign-in, password reset, the second sign-in step with a code (`VerifyMfaAsync`), tokens and refresh, profile, sign-out, availability / IP checks, discovery (`RequestAsync`) |
| `FoxLogin.Frontend.<Feature>` | app | publishable | one feature each, as extension methods on `FoxLoginFrontend` (below) |
| `FoxLogin.Server` | your backend only | secret `sk_live_…` / org `fk_live_…` | `FoxLoginServer` (Management API), `FoxLoginTokens.VerifyAsync` (token verification) |

Each feature is a static class of extension methods in its own namespace. Add the `using` only
for the ones the app calls; an app published with trimming (`PublishTrimmed`) keeps only the
types it reaches, so unused features are not in the output:

| Namespace | Extension methods |
|---|---|
| `FoxLogin.Frontend.Social` | `GoogleSignInUrl`, `OAuthSignInUrl` (Google, Microsoft, GitHub, Apple), `HandleRedirectAsync` (social returns only), `ExchangeGoogleCodeAsync`, `CompleteGoogleSignUpAsync` |
| `FoxLogin.Frontend.MagicLink` | `SendMagicLinkAsync`, `HandleMagicLinkRedirectAsync`, `SignInWithMagicLinkAsync`, `SignInWithMagicLinkCodeAsync` |
| `FoxLogin.Frontend.Passkeys` | `StartPasskeySignInAsync`, `FinishPasskeySignInAsync`, `StartPasskeyRegistrationAsync`, `FinishPasskeyRegistrationAsync`, `ListPasskeysAsync`, `RenamePasskeyAsync`, `DeletePasskeyAsync`, `StartPasskeyMfaAsync`, `FinishPasskeyMfaAsync` |
| `FoxLogin.Frontend.Mfa` | `SetupTotpAsync`, `EnableTotpAsync`, `DisableTotpAsync`, `SendMfaSmsCodeAsync`, `SetupSmsMfaAsync`, `EnableSmsMfaAsync`, `SendSmsMfaCodeAsync`, `RemoveSmsMfaAsync`, `StepUpAsync` |
| `FoxLogin.Frontend.Sms` | `SendSmsCodeAsync`, `SignInWithSmsAsync` |
| `FoxLogin.Frontend.Hosted` | `FoxLoginHosted.CreatePkce()`, `HostedSignInUrl`, `HandleHostedRedirectAsync`, `ExchangeHostedCodeAsync`, `HostedSignOutUrlAsync` |
| `FoxLogin.Frontend.Invitations` | `LookupInvitationAsync`, `AcceptInvitationAsync` |

```csharp
// App
using FoxLogin;                   // options, errors
using FoxLogin.Frontend;          // FoxLoginFrontend
using FoxLogin.Frontend.Social;   // only if you use social sign-in

var fox = new FoxLoginFrontend(new FoxLoginClientOptions { PublishableKey = "pk_live_eu_…" });
await fox.SignInWithIdentifierAsync(identifier, password);
var url = fox.OAuthSignInUrl("github", "https://your.app/auth/callback", state);
// on the callback page:
var result = await fox.HandleRedirectAsync(callbackUrl, state);
// state and PKCE are mandatory. The client makes and keeps them in memory, which suits one user
// per client. A server keeps them per visitor:
//   var pkce = FoxLoginClient.CreatePkce();
//   fox.OAuthSignInUrl("github", callback, state, null, pkce.CodeChallenge);
//   await fox.HandleRedirectAsync(callbackUrl, state, pkce.CodeVerifier);
```

```csharp
// Backend
using FoxLogin;
using FoxLogin.Server;

var claims = await FoxLoginTokens.VerifyAsync(bearer, new VerifyOptions { ApplicationId = "app_…" });
var server = new FoxLoginServer(new FoxLoginAdminClientOptions { SecretKey = secretKey });
var user = await server.GetUserAsync("app_…", claims.Sub);
```

`FoxLoginClient` (namespace `FoxLogin`) remains: it is `FoxLoginFrontend` with every feature
as an instance method (`fox.ListPasskeysAsync()` instead of `using FoxLogin.Frontend.Passkeys;`
plus the extension), and its `HandleRedirectAsync` handles both social returns and magic links.
The examples below use it. `FoxLoginAdminClient` remains too, as a subclass of `FoxLoginServer`
with the same API, and `FoxLoginTokenVerifier.VerifyTokenAsync` is what `FoxLoginTokens.VerifyAsync`
calls. Trimming note: the SDK still uses reflection-based `System.Text.Json`, so a trimmed app
must set `JsonSerializerIsReflectionEnabledByDefault` to `true` (and keep the model types).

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
configured, or `IsMfaRequired == true` (with `MfaToken` set) when the user has a second factor —
nothing is stored until `VerifyMfaAsync` succeeds. `Factors` lists the second factors the user
has (`totp`, `sms`, `passkey`) when the server sends them.

When the application turns `sign_in.username` on (`(await fox.GetAppConfigAsync()).SignIn.Username`),
people may sign in with their username instead of their email:

```csharp
var r = await fox.SignInWithIdentifierAsync("ayse_k", "secret"); // or an email address
```

The SDK finds the account's region by the username (an identifier with `@` is located as an
email) and sends `{identifier, password}`. A wrong or unknown username answers like a wrong
password (`401 invalid_credentials`). `SignInAsync(email, password)` keeps working.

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

The session (refresh token, access token, user) and the verifier of a magic link are kept via
`FoxLogin.ISessionStore`. `MemorySessionStore` (the default) keeps them only for the process's
lifetime. Implement `ISessionStore` to store them anywhere else — ASP.NET Core's
`IDistributedCache`, a database, an encrypted cookie, Keychain/Keystore on mobile via MAUI, etc.

### Where users are stored

You never pick a region. Each user is stored in the region of the country they choose at
sign-up (Türkiye → TR, every other country → EU), and the SDK sends every call to the right
place: sign-up to the country's region, sign-in, codes and password reset to the region that has
the address (it asks `/v1/client/locate` once per address), every call after sign-in (refresh, sign-out, profile, 2FA, step-up, passkeys, SMS) to the region the account lives in (`AccountHostAsync()` names its host). Your code is the same for every user.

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
var pkce = FoxLoginClient.CreatePkce(); // keep pkce.CodeVerifier in the user's session too
return Redirect(fox.GoogleSignInUrl("https://your.app/auth/callback", state, null, pkce.CodeChallenge));

// https://your.app/auth/callback — pass the full URL and the state and verifier you kept:
var r = await fox.HandleRedirectAsync(Request.GetDisplayUrl(), state, codeVerifier); // null: not a Fox Login return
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

### Sign-up in steps, reset links and other providers

```csharp
// Sign-up in steps: the address first, then the code, then the password.
await fox.StartSignUpAsync("a@b.com", "DE");
await fox.CheckSignUpCodeAsync("a@b.com", "123456");   // optional early check
var signedUp = await fox.CompleteSignUpAsync("a@b.com", "123456", "secret", name: "Ada");

// Password reset by link: the email links to your page with a prt_... token.
await fox.StartPasswordResetAsync("a@b.com", "https://app.example.com/reset");
await fox.CheckPasswordResetLinkAsync(token);           // is the link still good?
await fox.ConfirmPasswordResetLinkAsync(token, "new-secret");

// Google, Microsoft, GitHub or Apple; the return is handled by HandleRedirectAsync.
var url = fox.OAuthSignInUrl("github", "https://app.example.com/callback", state);
```

Any other provider throws `invalid_provider` (status 0, `Details["field"] == "provider"`). With
`sms` in `Factors`, `SendMfaSmsCodeAsync(mfaToken)` sends the code and
`VerifyMfaAsync(mfaToken, code, "sms")` checks it. A signed-in user manages SMS two-factor with
`SetupSmsMfaAsync`, `EnableSmsMfaAsync`, `SendSmsMfaCodeAsync` and `RemoveSmsMfaAsync`;
`SetupSmsMfaAsync(phone, mfaToken)` and `EnableSmsMfaAsync(code, mfaToken)` also work during a
sign-in that returned `mfa_setup_required`.

### Magic links

The email carries a link to your redirect URI (with `fox_magic` and `fox_region`) and a six-digit
code. Both work once, for 15 minutes, and only for the client that asked (PKCE, S256).

**App or desktop: one client with a persistent store.** `SendMagicLinkAsync` makes the PKCE
verifier and keeps it in the client's `ISessionStore` for 15 minutes; the sign-in calls use it and
remove it after a successful sign-in. With the default `MemorySessionStore` the verifier is lost
when the app restarts before the link is opened.

```csharp
var fox = new FoxLoginClient(new FoxLoginClientOptions { PublishableKey = "pk_live_eu_…", SessionStore = myStore });
await fox.SendMagicLinkAsync("a@b.com", "https://app.example.com/callback"); // always "link_sent"

// When the link opens your app or page:
var back = await fox.HandleRedirectAsync(callbackUrl);                       // back.Status "signed_in"

// The email was opened on another device: the user types its six-digit code here.
var result = await fox.SignInWithMagicLinkCodeAsync("a@b.com", "482913");
```

Asking for another link keeps the verifier, so an earlier link still works.

**Web backend: keep the verifier in the visitor's own session.** One client must not be shared by
several visitors with the stored verifier: they would all use the same one, and a link one visitor
asked for would sign in another. Make a pair per visitor and pass it in; the client then stores no
verifier. The client also holds the signed-in user, so make one per request.

```csharp
var pkce = FoxLoginClient.CreatePkce();
HttpContext.Session.SetString("magic_verifier", pkce.CodeVerifier); // server side, this visitor only
await fox.SendMagicLinkAsync(email, "https://app.example.com/callback", pkce.CodeChallenge);

// On https://app.example.com/callback, in the same visitor's session:
var verifier = HttpContext.Session.GetString("magic_verifier");
var back = await fox.HandleMagicLinkRedirectAsync(Request.GetDisplayUrl(), verifier);
// or with the code from the email:
var result = await fox.SignInWithMagicLinkCodeAsync(email, "482913", verifier);
```

| Code | Meaning |
|---|---|
| `link_other_browser` (400) | The link is good, but this client did not ask for it. Nobody is signed in and the link stays usable: ask the user to open it where they asked for it, or to enter the six-digit code there |
| `magic_link_not_started` (0) | `SignInWithMagicLinkCodeAsync` without a verifier: no link was asked for here in the last 15 minutes. Nothing was sent; send a new link |
| `invalid_link` (400) | The link was used, has expired or is wrong |
| `invalid_code` | Wrong six-digit code |
| `too_many_wrong_codes` | Wait `RetryAfter` seconds; the link itself keeps working |

### Passkeys

The SDK returns the WebAuthn options and sends back the credential your platform's authenticator
API produced (any JSON value, such as a `JsonElement`); it does not show a passkey prompt itself.

```csharp
var challenge = await fox.StartPasskeyRegistrationAsync();   // signed in
// ...create the credential with challenge.Options...
var passkey = await fox.FinishPasskeyRegistrationAsync(challenge.PasskeyToken, credential, "Laptop");
await fox.ListPasskeysAsync();
await fox.RenamePasskeyAsync(passkey.Id, "Work laptop");
await fox.DeletePasskeyAsync(passkey.Id);

var login = await fox.StartPasskeySignInAsync();             // sign in with a passkey
var signedIn = await fox.FinishPasskeySignInAsync(login.PasskeyToken, assertion);
// As a second factor: StartPasskeyMfaAsync(mfaToken) / FinishPasskeyMfaAsync(...)
```

### Invitations

An invitation email links to your redirect URL with a `fit_...` token.

```csharp
var info = await fox.LookupInvitationAsync(token);     // application, email, info.Password.Required
var joined = await fox.AcceptInvitationAsync(token, password: "secret");
```

Both go to the token's region and follow one `wrong_region` answer.

### Hosted sign-in pages

Fox Login can host the sign-in, sign-up and password reset pages. The client builds the URL with
S256 PKCE and a state, and exchanges the returned code at the region the page names.

```csharp
var pkce = FoxLoginClient.CreatePkce();
var url = fox.HostedSignInUrl("https://app.example.com/callback", state, pkce.CodeChallenge, page: "sign-in");
// keep state and pkce.CodeVerifier in the user's session, redirect the browser to url

// On the callback page (code, state, fox_region):
var result = await fox.HandleHostedRedirectAsync(callbackUrl, state, pkce.CodeVerifier, "https://app.example.com/callback");

var signOutUrl = await fox.HostedSignOutUrlAsync("https://app.example.com/");
```

`page` is `sign-in`, `sign-up` or `reset-password`. A state that does not match throws
`invalid_state` (400); a refused code `invalid_grant` (400, `Details["reason"]`).

### Step-up before a sensitive action

```csharp
// Your backend answered step_up_required; confirm it is the user:
var facts = await fox.StepUpAsync(password: password);   // or StepUpAsync(code: code) for TOTP, recovery or SMS
// The stored access token is replaced; the refresh token stays the same.
```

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

### Email, phone or username

An account signs in with an email, a phone number (international format) or a username, and may
have no email (`User.Email` is null then). `GetAppConfigAsync()` tells which ones the application
takes (`app.Identifiers.Email` / `.Phone` / `.Username`: `off`, `optional`, `required`).

```csharp
// Sign-up: a code goes to the email if given, else by SMS; a username alone signs in at once.
var up = await fox.SignUpAsync(new SignUpRequest { Phone = "+905321234567", Password = pw, Country = "TR" });
if (up.IsVerificationSent) await fox.VerifySignUpWithIdentifierAsync("+905321234567", code); // up.Channel == "phone"

// Sign-in with whatever was typed in the box (email, phone or username).
var result = await fox.SignInWithIdentifierAsync(typed, pw);
await fox.SendSignInCodeToIdentifierAsync(typed);          // email code or SMS, by kind
await fox.VerifySignInCodeAsync(typed, code);
await fox.StartPasswordResetWithIdentifierAsync(typed);    // email or SMS code
```

Users cannot pick labels at sign-up any more (`400 labels_not_allowed`); see
"Let users choose a label" below.

### Requirements after sign-in

A right sign-in may still owe something: `result.IsRequirements` with `result.Requirements`
(`data_required`, `verification_required`, `mfa_setup_required`) and `result.Details` (missing
fields, identifiers). Nothing is stored; `result.RequirementsToken` works only for meeting them:

```csharp
if (result.IsRequirements)
{
    var t = result.RequirementsToken!;
    await fox.UpdateRequirementsProfileAsync(t, profile: new Dictionary<string, object?> { ["company"] = "Anka" });
    // verification_required: add / verify the identifier with the token (see below)
    result = await fox.CompleteRequirementsAsync(t); // signed_in: the session is stored
}
```

Your backend never accepts such a token: `FoxLoginTokenVerifier` refuses it with
`403 requirements_pending`.

### Users manage their identifiers

`using FoxLogin.Frontend.Identifiers;` (or `FoxLoginClient`). Adding, changing or deleting an
email, phone or username needs a strong factor (authenticator app, passkey or recovery codes;
`403 strong_factor_required` otherwise) and runs in steps: `factor` then `new_code` for an email or
phone add/change, `factor` only for a delete or a username. No code goes to the old value.

```csharp
var change = await fox.StartIdentifierChangeAsync(new IdentifierChangeRequest { Action = "change", Kind = "email", IdentifierId = id, Value = "new@b.com" });
// change.Steps: factor, new_code (sent to the new value once the factor is done)
await fox.SubmitFactorAsync(change.Id, new StrongFactor { Totp = "123456" });
await fox.ConfirmIdentifierChangeAsync(change.Id, newCode); // updates fox.User
```

`ListIdentifiersAsync`, `MakeIdentifierPrimaryAsync`, `ResendIdentifierChangeCodeAsync`,
`CancelIdentifierChangeAsync`, `PasskeyOptionsForChangeAsync`; the old value gets a notice with a
dispute link (`DisputeIdentifierChangeAsync(token)` freezes the account,
`RestoreIdentifierDisputeAsync` brings the old value back). Errors are in `FoxLoginErrorCodes`.
`SubmitOldCodeAsync` is `[Obsolete]`: only changes started before 2026-12-15 carry an `old_code`
step. `UpdateProfileAsync` refuses email / phone / username with
`409 identifier_change_2fa_required` (`Details["field"]`, `Details["factors"]` — the strong
factors the account has, empty means set one up first — and `Details["steps"]`
`["factor", "new_code"]`); the Management API user update keeps `409 identifier_change_required`.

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
    // e.Code: "invalid_token" | "wrong_application" | "missing_application_id" (401),
    // "requirements_pending" (403)
}
```

`ApplicationId` is required: every application of a region signs with the same key, so the
token's audience (`aud`, or `app` on older tokens) must be compared with your application.
Without it verification fails with `401 missing_application_id`. A backend that deliberately
accepts tokens of several of its own applications sets `MultiApp = true` instead and checks
`claims.AudienceOrApp` itself.

Tokens are signed with Ed25519 (`EdDSA`) or ML-DSA-44 (`ML-DSA-44`, FIPS 204, keys of type
`AKP` as in RFC 9964), depending on the application. The key is picked by the token's `kid` from
the JWKS (cached for an hour; an unknown `kid` fetches it again at most every 30 seconds) and
must have the token's algorithm. Tokens without a `kid`, with `crit` or `b64` headers, or with any
other algorithm are refused. When you know which algorithm your application signs with
(`Application.TokenAlg`), pin it, so a token signed with the other one is refused:

```csharp
var claims = await FoxLoginTokenVerifier.VerifyTokenAsync(bearerToken, new VerifyOptions
{
    ApplicationId = "app_123",
    Algorithm = TokenAlgorithms.MlDsa44, // or TokenAlgorithms.EdDsa
});
```

`SessionClaims` also carries the auth facts: `Amr` (e.g. `["pwd", "totp", "mfa"]`), `AuthTime`,
`Mfa`, `MfaTime`, `Email` and `EmailVerified` (null when the user has no email), and with
identifier claims on `PhoneNumber`, `PhoneNumberVerified`, `PreferredUsername`. A restricted
token of a sign-in that still has requirements (`req` claim) is refused with
`403 requirements_pending`. Before a sensitive action, check them:

```csharp
FoxLoginTokenVerifier.RequireFreshAuth(claims, new FreshAuthOptions { MaxAge = TimeSpan.FromMinutes(5) });
// Throws FoxLoginError: Code "step_up_required", Status 403, Details["factor"] "password" or "mfa".
// Send it to the client, which calls StepUpAsync and sends the request again.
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
var app = await org.CreateApplicationAsync(new CreateApplicationRequest
{
    Name = "My App",
    Region = "EU",
    TokenAlg = "ML-DSA-44", // optional: EdDSA (default) or ML-DSA-44
});

// Let people sign in with their username (needs the username user field on, else 400 username_field_off)
await org.UpdateApplicationAsync(app.Id, new UpdateApplicationRequest { SignIn = new UpdateSignInSettings { Username = true } });

// Password policy, lockout, session lifetime, disposable e-mail blocking and the browser origins
// of the publishable key. UpdateApplicationRequest has a property for every field of
// ApplicationUpdateInput (UpdatePasswordRules, UpdateLockout, UpdateSessionRules,
// UpdateIdentifierSettings, UpdatePasswordReset, UpdateSignUp, UpdateMfaSettings; UserFields,
// Sms, Hosted, Captcha, Passkeys, Providers, CountryRestriction and SignInRedirects as
// dictionaries). Null properties are not sent.
await org.UpdateApplicationAsync(app.Id, new UpdateApplicationRequest
{
    Password = new UpdatePasswordRules { MinLength = 12, RequireSymbol = true },
    Lockout = new UpdateLockout { MaxAttempts = 5, LockMinutes = 30 },
    Session = new UpdateSessionRules { IdleTimeoutMinutes = 120 }, // 0 sends null: no idle timeout
    BlockDisposableEmail = true,
    AllowedOrigins = new[] { "https://app.example.com" },
});
```

**AI agents.** An agent can open a Fox Login account by itself: it starts with the MCP server at
`https://api.foxlogin.app/mcp` (tool `create_account`, no key needed). With the organization API
key it gets there, `CreateClaimLinkAsync()` returns a link (`ClaimUrl`) a person opens to claim the
organization (`409 already_claimed`, `404 not_agent_account`):

```csharp
var link = await org.CreateClaimLinkAsync(); // link.ClaimUrl
```

Keep both keys on your server. Never ship them to a browser or app.

### More of the management API

```csharp
// Server-side token check by Fox Login: only a fallback for platforms that cannot verify an
// algorithm locally. FoxLoginTokenVerifier stays the default. Never from a browser or an app
// (403 secret_key_in_browser); it does not check session revocation.
var check = await admin.VerifyTokenAsync("app_123", accessToken); // check.Alg, check.Claims

var batch = await admin.BatchUsersAsync("app_123", new[] { "usr_1", "usr_2" }); // batch.Data, batch.NotFound
await admin.ListUserPasskeysAsync("app_123", "usr_1");
await admin.DeleteUserPasskeyAsync("app_123", "usr_1", "pk_1");

var inv = await admin.CreateInvitationAsync("app_123", new CreateInvitationRequest { Email = "new@user.com", Country = "TR" });
await admin.BulkInvitationsAsync("app_123", new BulkInvitationsRequest { Emails = new[] { "a@b.com", "c@d.com" }, Country = "TR" });
var page = await admin.ListInvitationsAsync("app_123", status: "pending"); // page.NextCursor
await admin.ResendInvitationAsync("app_123", inv.Id);
await admin.RevokeInvitationAsync("app_123", inv.Id);

await admin.ListProvidersAsync("app_123");
await admin.UpdateProviderAsync("app_123", "github", new UpdateProviderRequest
{
    Enabled = true,
    Mode = "custom",
    Credentials = new ProviderCredentials
    {
        ClientId = "Iv1.abc",
        ClientSecret = Environment.GetEnvironmentVariable("GITHUB_CLIENT_SECRET"),
    },
});
```

### Users, identifiers, labels and links

```csharp
// Create a user with a phone and/or a username (at least one identifier).
await admin.CreateUserAsync("app_123", new CreateUserRequest { Phone = "+905321234567", PhoneVerified = true, Username = "ayse", Country = "TR" });

// Users whose email / phone is not verified.
var users = await admin.ListUsersAsync("app_123", new ListUsersQuery { EmailVerified = false }); // users.NextCursor

// Identifiers can't be changed with a user update (409 identifier_change_required): use these.
await admin.ListUserIdentifiersAsync("app_123", "usr_1");
var added = await admin.AddUserIdentifierAsync("app_123", "usr_1", new AddIdentifierRequest { Kind = "email", Value = "a@b.com" });
if (added.IsApprovalRequested) { /* a Support-role key: an owner approves added.Request */ }
await admin.DeleteUserIdentifierAsync("app_123", "usr_1", "idn_1");
await admin.UnfreezeUserAsync("app_123", "usr_1"); // after a dispute

// Before acting on a Fox Login link in your backend: still the same user and identifier?
var link = await admin.VerifyLinkAsync(token, new LinkExpectations { ExpectEmail = "a@b.com" }); // 410 link_stale
```

#### Let users choose a label

End users cannot pick labels at sign-up. When your app lets them choose (a plan, a store), show
the choices in your frontend, send the choice to your backend, and set it there with the secret
key:

```csharp
await admin.SetLabelsAsync("app_123", userId, new Labels { ["store"] = choice });
// The next session token carries it (claims.Labels).
```

### ASP.NET Core: `FoxLogin.AspNetCore`

A separate package. `FoxLogin` itself does not reference ASP.NET Core, so console apps, workers
and MAUI clients that only install `FoxLogin` never build or ship any of it.

```bash
dotnet add package FoxLogin.AspNetCore
```

It adds an authentication handler that reads the access token from `Authorization: Bearer …`,
else from the `foxlogin_token` cookie, verifies it, and signs the user in. Without a valid token
the answer is `401` with `{"error": {"code": "signed_out" | "invalid_token" | "wrong_application", "message": …}}`
(`403 requirements_pending` for a restricted token); a failed requirement answers `403`
(`forbidden`, or `step_up_required` for a fresh sign-in check), the same answers as the other
Fox Login SDKs.

```csharp
using FoxLogin;
using FoxLogin.AspNetCore;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddFoxLogin(o => o.ApplicationId = builder.Configuration["FoxLogin:ApplicationId"]);

var app = builder.Build();
app.UseAuthentication();
app.UseAuthorization();

app.MapGet("/api/me", (HttpContext c) => new { id = c.GetFoxUser()!.Sub }).RequireFoxLogin();
app.MapDelete("/api/stores/{id}", (string id) => Results.NoContent())
    .RequireFoxLogin(p => p.RequireFoxLabel("role", "admin", "owner"));
app.MapPost("/api/payouts", () => Results.Ok())
    .RequireFoxLogin(p => p.RequireFreshFoxAuth(new FreshAuthOptions { MaxAge = TimeSpan.FromMinutes(5), Mfa = true }));
```

- `ApplicationId` is required (startup fails without it), unless `MultiApp = true` for a backend
  that serves several of your own applications and checks `SessionClaims.App` itself. The other
  options are those of `VerifyOptions` (`DiscoveryUrl`, `Issuer`, `JwksUrl`, `Algorithm`, `Keys`,
  ...) plus `CookieName` (`null` reads the header only).
- `HttpContext.GetFoxUser()` returns the verified `SessionClaims` (null when signed out);
  `HttpContext.User` has `sub`, `sid`, `app`, email/phone/username and one
  `foxlogin:label:<name>` claim per label value. The values of the `role` label (`RoleLabel`)
  are role claims, so `[Authorize(Roles = "admin")]` and `User.IsInRole` work.
- Controllers: `[Authorize(AuthenticationSchemes = FoxLoginDefaults.AuthenticationScheme)]`, or
  a named policy built with `RequireFoxLabel` / `RequireFreshFoxAuth`.
- A whole branch without endpoint metadata:
  `app.UseWhen(c => c.Request.Path.StartsWithSegments("/api"), b => b.UseFoxLoginRequired());`
- Next to another scheme (cookies, JWT bearer): `services.AddAuthentication().AddFoxLogin("FoxLogin", o => …)`.

## Hosts and paths (discovery)

The SDK does not keep the server's hosts and paths to itself. It reads them from the discovery
document, `GET https://api.foxlogin.app/.well-known/foxlogin-configuration`, so a region added
later or a path the server moves is followed without a new SDK release.

- The document is cached for its `Cache-Control: max-age` (300 seconds when absent). An expired
  copy is still used while it is read again in the background with its `ETag`
  (`If-None-Match`; a `304` keeps the copy). The client also keeps the copy in its
  `SessionStore`, so it survives a restart.
- If the document cannot be read, the last good copy is used; with none, the hosts and paths
  built into this release. A failed read is not tried again for 30 seconds.
- A document is used only if every host it names is `https://` under `foxlogin.app`, a host in
  `AllowedHosts`, or the origin of an option you set yourself (`BaseUrl`, `DiscoveryUrl`,
  `RegionHosts`). `http://` is accepted only for `localhost` / `127.0.0.1`, and only when you
  name such a host yourself. A document that fails this check is ignored and the previous copy
  kept.
- **`FOXLOGIN_BASE_URL` (staging, self-hosting).** Set this environment variable to the
  deployment root, e.g. `FOXLOGIN_BASE_URL=https://api-staging.foxlogin.app`, and every client
  (`FoxLoginClient`, `FoxLoginAdminClient`, `FoxLoginTokenVerifier`) reads the discovery document
  there and uses its region hosts, management API and key sets, with no code change. The value is
  trimmed, trailing `/` removed, and an empty value counts as unset; its host is trusted like an
  option you set. The client does not use it as its entry host: region hosts come from the
  document. An explicit `BaseUrl` or `DiscoveryUrl` option wins over the variable
  (`FoxLoginEnvironment.BaseUrl()` returns the value the SDK sees).

| Option | Where | What it does |
|---|---|---|
| `DiscoveryUrl` | client, admin, `VerifyOptions` | Document to read: a full URL, or a base the path is added to. Default: `BaseUrl` (admin, client), else `FOXLOGIN_BASE_URL`, else the entry region host (client) or `https://api.foxlogin.app`. |
| `AllowedHosts` | client, admin, `VerifyOptions` | Extra hosts (`login.example.com`, also its subdomains) a document may name, for a deployment on your own domain. |
| `BaseUrl` | client | Entry host. Set it and the client starts there (and reads the document there). |
| `BaseUrl` | admin | Management API used when no document is available; the document's `management_api` wins. |
| `RegionHosts` | client | Per-region hosts; they win over the document. |
| `JwksUrl` | `VerifyOptions` | One key set. Set, the document is not read. |
| `Issuer` | `VerifyOptions` | Expected `iss`. Default: the document's `issuer`, else `https://api.foxlogin.app`. |

A region whose `status` is not `active` takes no new sign-ups: those go to the entry host,
which places the account. Calls for existing accounts still go to their region.

### Operations this SDK has no method for

Every operation of the document has an id (`client.profile.get`, `users.list`, ...). Call one
by id; the path and host come from the document:

```csharp
// Client: region operations. Signed in: the account's host, with the access token.
JsonElement? sessions = await fox.RequestAsync("client.sessions.list");

// Admin: management operations, with the secret key.
JsonElement? hooks = await admin.RequestAsync("webhooks.list",
    new Dictionary<string, string> { ["app_id"] = "app_123" });

// Pages (hosted, callback): a URL to open instead of a call.
string url = await fox.OperationUrlAsync("hosted.sign_in");
```

An id the document does not have throws `unknown_operation`; an operation of another kind
(a page from `RequestAsync`, a management call from the client) throws
`operation_not_callable`; a missing `{placeholder}` throws `invalid_request`.
`RefreshDiscoveryAsync()` reads the document now.

The token verifier reads the same document: it checks keys from every set in `jwks_uris`
(a set that does not answer is skipped while another does) and reads the document again,
at most every 30 seconds, when a token's `kid` is in none of them.

## Errors

Every failed call throws `FoxLogin.FoxLoginError` with `Status`, `Code`, `Message`, `Retryable`,
`RetryAfter` (seconds, from `Retry-After`), `Region` and `Details` (e.g. `{"user_id": "..."}` on
`email_exists`).

## Testing your own code against this SDK

Inject an `HttpClient` built on a fake `HttpMessageHandler` via the `HttpClient` option on
`FoxLoginClientOptions` / `FoxLoginAdminClientOptions` — see
`tests/FoxLogin.Tests/FakeHttpMessageHandler.cs` in this repository for the helper used by the
SDK's own test suite (it records reads of the discovery document in `DiscoveryRequests`, apart
from `Requests`; with no route for it the SDK uses its built-in hosts and paths). `FoxLoginTokenVerifier.VerifyTokenAsync` takes an injectable key set via
`VerifyOptions.Keys` (Ed25519) or `VerifyOptions.VerificationKeys` (both types, for example from
`FoxLoginTokenVerifier.ParseJwksKeys(jwksJson)`) so tests can verify against locally generated
keys.

## Development

```bash
dotnet test
```

`dotnet test` builds and tests both packages: `src/FoxLogin` (no ASP.NET Core) and
`src/FoxLogin.AspNetCore` (its tests run a `TestServer`).

## SDK contract

This SDK implements the client parts of [Fox Login's cross-SDK contract](SDK-SPEC.md) at
version 0.11 (0.10 plus discovery: hosts, paths and key sets from
`/.well-known/foxlogin-configuration`; sign-in by username, `VerifyTokenAsync`,
`UpdateApplicationAsync`, `token_alg` on create and `CreateClaimLinkAsync`).

## License

MIT — see [LICENSE](LICENSE).
