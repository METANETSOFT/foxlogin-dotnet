# Changelog

## 0.9.0 — 2026-12-04

Brings the SDK up to the JS SDK 0.7.0–0.9.0.

- Two-factor: `SetupTotpAsync()`, `EnableTotpAsync(code)`, `DisableTotpAsync(code)`. Sign-in can
  return `Status == "mfa_setup_required"` (`IsMfaSetupRequired`, application policy
  "required"); `SetupTotpAsync(mfaToken)` and `EnableTotpAsync(code, mfaToken)` then finish the
  sign-in. `RecoveryCodes` is empty when the application turned them off. `SignInResult` gains
  `Status`.
- Google: `HandleRedirectAsync(url, expectedState)` parses the redirect (state check,
  `fox_error`, code exchange) and returns `profile_required` with `Fields` (and `Country`) when
  the application requires fields Google does not give. New
  `CompleteGoogleSignUpAsync(ticket, country, profile)`: `country` is optional when the redirect
  carried one; a malformed `phone` throws `invalid_field` before sending.
- `CheckIpAsync()`: the visitor's IP country and whether the application allows sign-up and
  sign-in from there (`ip_country_not_allowed`, 403, from the server).
- `SendSmsCodeAsync(phone)` and `SignInWithSmsAsync(phone, code)`: passwordless sign-in with an
  SMS code, sent to the region of the user with that phone number.

## 0.6.0 — 2026-12-04

This release also brings the profile calls of the JavaScript SDK's 0.5.0; there was no .NET 0.5.0.

- Multi-region: users are stored in their country's region. `SignUpAsync` sends to the region of
  `country` (and retries once where a `wrong_region` answer points); `SignInAsync`, email codes
  and password reset ask `/v1/client/locate` first; refresh, sign-out, two-factor and profile
  calls go to the session's region; Google codes are exchanged at `fox_region` with the new
  `ExchangeGoogleCodeAsync(code, region)` overload. New `RegionForCountryAsync(country)`, the
  `RegionHosts` option and `AppConfig.Regions`. `GetAppConfigAsync` is cached.
- `FoxLoginValidators.IsValidEmail`, `IsValidPhone`, `NormalizePhone`, `IsValidUsername`
  (international phone numbers with the country code) and
  `CheckAvailabilityAsync(field, value)` for usernames and phone numbers. `SignUpAsync` rejects a
  malformed email (`invalid_email`) or phone (`invalid_field`) before sending.
- `GetProfileAsync()` and `UpdateProfileAsync(name, profile)`: the signed-in user reads and
  changes their own details (only fields the application marks "user can edit").

## 0.4.0 — 2026-12-03

- Google sign-in: `GoogleSignInUrl(redirectUri, state, country)`,
  `ExchangeGoogleCodeAsync(code)` (the `fox_code` on the redirect URI; returns a `SignInResult`
  like `SignInAsync`) and `CompleteGoogleSignUpAsync(ticket, country)` for a new user whose
  country is needed. Works the same with Fox Login's Google app and with an application's own
  Google app.
- `GetAppConfigAsync()` returns an `AppConfig` with the application's sign-in methods, providers
  and user fields; a new `SignUpAsync` overload takes `profile` with the values of those fields
  and `User.Profile` holds them.
- New error codes `method_disabled`, `missing_field`, `invalid_field` and `field_taken` arrive
  as `FoxLoginError`; `Details["field"]` names the field.

## 0.3.1 — 2026-12-02

- `FoxLoginAdminClient` accepts per-application secret keys (`sk_live_…`) as well as
  organization API keys (`fk_live_…`). Other keys throw `FoxLoginError` with code
  `invalid_api_key`.
- New `FoxLoginAdminClientOptions.SecretKey`, same as `ApiKey` (wins when both are set).
  `ApiKey` is no longer a `required` member; the constructor still rejects a missing key.

## 0.3.0 — 2026-12-02

- **Breaking:** `SignInAsync`, `VerifySignUpAsync`, `SignInWithCodeAsync` and
  `ConfirmPasswordResetAsync` now return a `SignInResult` record instead of `User` directly:
  `SignInResult.IsMfaRequired` is `false` with `User` set (stored as before), or `true` with
  `MfaToken` set (nothing stored) when the user has two-factor authentication on.
- `VerifyMfaAsync(mfaToken, code)` completes a sign-in for users with two-factor authentication,
  posting `{"mfa_token", "code"}` to `/v1/client/sign_in/mfa` and storing the session.

## 0.1.0 — 2026-12-02

- First release: `FoxLoginClient` (sign-up with email code, passwordless sign-in and password
  reset, sign-in, rotating sessions via `SemaphoreSlim` single-flight refresh, pluggable
  `ISessionStore`), `FoxLoginTokenVerifier.VerifyTokenAsync()` (EdDSA/Ed25519 only via
  `NSec.Cryptography`, JWKS cache), `FoxLoginAdminClient` management client.
