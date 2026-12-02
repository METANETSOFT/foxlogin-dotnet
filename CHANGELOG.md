# Changelog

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
