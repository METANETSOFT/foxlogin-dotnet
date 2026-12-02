# Changelog

## 0.1.0 — 2026-12-02

- First release: `FoxLoginClient` (sign-up with email code, passwordless sign-in and password
  reset, sign-in, rotating sessions via `SemaphoreSlim` single-flight refresh, pluggable
  `ISessionStore`), `FoxLoginTokenVerifier.VerifyTokenAsync()` (EdDSA/Ed25519 only via
  `NSec.Cryptography`, JWKS cache), `FoxLoginAdminClient` management client.
