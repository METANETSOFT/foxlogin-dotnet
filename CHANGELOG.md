# Changelog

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
