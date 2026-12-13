# Changelog

## Unreleased

- **Frontend and server entry points.** Namespace `FoxLogin.Frontend` has `FoxLoginFrontend`,
  the core client (configuration, sign-up incl. steps, password and email-code sign-in, password
  reset, `VerifyMfaAsync`, tokens, profile, sign-out, checks, discovery). Features are extension
  methods on it in their own namespaces: `FoxLogin.Frontend.Social`, `.MagicLink`, `.Passkeys`,
  `.Mfa`, `.Sms`, `.Hosted`, `.Invitations`; a trimmed app keeps only those it calls. Namespace
  `FoxLogin.Server` has `FoxLoginServer` (the Management API client) and `FoxLoginTokens`
  (token verification).
- `FoxLoginClient` keeps its whole API and is now `FoxLoginFrontend` with every feature as a
  method; `FoxLoginAdminClient` keeps its API and is now a subclass of `FoxLoginServer`.
- `HandleRedirectAsync` from `FoxLogin.Frontend.Social` handles social returns only; magic
  links have `HandleMagicLinkRedirectAsync` (also on `FoxLoginClient`).
  `FoxLoginClient.HandleRedirectAsync` still does both.
- `FOXLOGIN_BASE_URL` environment variable: the deployment root (e.g.
  `https://api-staging.foxlogin.app`) where the discovery document is read, for
  `FoxLoginClient`, `FoxLoginAdminClient` (also its Management API base) and
  `FoxLoginTokenVerifier`. Explicit `BaseUrl` / `DiscoveryUrl` options win; then the variable;
  then the built-in hosts. `FoxLoginEnvironment.BaseUrl()` returns the normalized value.

The rest of SDK contract 0.11.

- `FoxLoginClient.SignInWithIdentifierAsync(identifier, password)`: sends
  `{identifier, password}`; the identifier is the email, or the username when the application's
  `sign_in.username` is on. The region is found with `POST /v1/client/locate` by `{username}`
  (an identifier with `@` is located as an email). `SignInAsync(email, password)` is unchanged.
- `AppConfig.SignIn.Username` (`sign_in.username` of `GET /v1/client/app`).
- `FoxLoginAdminClient.VerifyTokenAsync(appId, token)`: `POST /v1/applications/{appId}/tokens/verify`
  (scope `users:read`), returns `TokenVerification` (`Valid`, `Alg`, `Claims`). Server only, a
  fallback for platforms that cannot verify an algorithm locally; `FoxLoginTokenVerifier` stays
  the default.
- `CreateApplicationRequest.TokenAlg` (`EdDSA` or `ML-DSA-44`), sent only when set.
- `FoxLoginAdminClient.UpdateApplicationAsync(appId, UpdateApplicationRequest)`:
  `PATCH /v1/applications/{appId}`, with `SignIn.Username`. `Application.SignIn` is read back.
- `FoxLoginAdminClient.CreateClaimLinkAsync()`: `POST /v1/claim-link` (organization key), returns
  `ClaimLink.ClaimUrl`.
- New error codes pass through as `FoxLoginError.Code`: `required_after_users`,
  `username_field_off`, `secret_key_in_browser`, `already_claimed`, `not_agent_account`,
  `claim_not_found`, `agent_sign_ups_closed`.
- README: an AI agent can start with the MCP server at `https://api.foxlogin.app/mcp`.

## 0.11.0-beta.1 — 2026-12-12

Pre-release. SDK contract 0.11: hosts and paths come from the discovery document.

- The client, the management client and the token verifier read
  `GET /.well-known/foxlogin-configuration` (cached for `max-age`, revalidated with `ETag`,
  kept in the client's `SessionStore`) and take region hosts, operation paths, the management
  API, the key sets (`jwks_uris`) and the issuer from it. A region or a path added on the
  server is followed without a new release. If the document cannot be read, the last good
  copy is used, else the hosts and paths built into this release (the 0.10 behaviour).
- A document naming a host outside `foxlogin.app` is ignored unless the host is in the new
  `AllowedHosts` option or is the origin of an option you set (`BaseUrl`, `DiscoveryUrl`,
  `RegionHosts`); `http://` only for `localhost` / `127.0.0.1`.
- New `DiscoveryUrl` and `AllowedHosts` options on `FoxLoginClientOptions`,
  `FoxLoginAdminClientOptions` and `VerifyOptions`; new `VerifyOptions.Issuer`. An explicit
  `VerifyOptions.JwksUrl` turns discovery off for the verifier.
- New `RequestAsync(operationId, pathParams, query, body)` on the client (region operations)
  and the management client (management operations), `OperationUrlAsync` for pages, and
  `RefreshDiscoveryAsync()`. Errors: `unknown_operation`, `operation_not_callable`.
- The management client's `BaseUrl` is now the fallback: the document's `management_api` wins.
- A region the document marks other than `active` takes no new sign-ups; they go to the entry
  host.

## 0.10.0-beta.1 — 2026-12-10

Pre-release. Brings the JavaScript SDK's 0.10 contract to .NET.

- Calls after sign-in go to the account's region: refresh, sign-out, profile, two-factor
  setup, step-up, passkeys and SMS go to the host of the region the account lives in (the
  user's `region`, else the token's `rgn`, else the `usr_<region>_` id), whichever host the
  sign-in went to. Before, a stored session could keep the entry host (EU) for an account in
  TR and those calls were refused (`401 invalid_token`; a refused refresh signed out), and
  with a `baseUrl` override an account of the entry region was sent to the public host. A
  `409 wrong_region` on such a call is followed once and its host remembered. New
  `AccountHostAsync()`: that host, for your own calls with the access token.
- Token verification picks the key by the token's `kid` and checks the key's own algorithm.
  Tokens may be signed with Ed25519 (`EdDSA`) or ML-DSA-44 (`ML-DSA-44`, FIPS 204; JWKS keys of
  type `AKP` as in RFC 9964), checked with `BouncyCastle.Cryptography` (new dependency). Tokens
  without a `kid`, with `crit` or `b64` headers, or with any other algorithm are refused; `nbf`
  and an empty `sub` are checked too.
- `VerifyOptions.Algorithm` (`TokenAlgorithms.EdDsa` / `TokenAlgorithms.MlDsa44`) pins the
  application's algorithm: a token signed with the other one is refused. `Application.TokenAlg`
  tells which one an application uses.
- `VerifyOptions.VerificationKeys`, `VerificationKey.Ed25519` / `VerificationKey.MlDsa44` and
  `FoxLoginTokenVerifier.ParseJwksKeys` for injected key sets of both types.
- An unknown `kid` fetches the JWKS again at most every 30 seconds. A failing JWKS endpoint
  throws `FoxLoginError` `jwks_fetch_failed` instead of `HttpRequestException`.
- `SessionClaims` gains `Amr`, `AuthTime`, `Mfa`, `MfaTime`, `Email` and `EmailVerified`;
  `FoxLoginTokenVerifier.RequireFreshAuth(claims, FreshAuthOptions)` throws `step_up_required`
  (403, `Details["factor"]` `password` or `mfa`).
- Client: `StepUpAsync` (replaces the access token, keeps the refresh token); sign-up in steps
  (`StartSignUpAsync`, `CheckSignUpCodeAsync`, `CompleteSignUpAsync`); password reset by link
  (`StartPasswordResetAsync(email, redirectUrl)`, `CheckPasswordResetLinkAsync`,
  `ConfirmPasswordResetLinkAsync`); invitations (`LookupInvitationAsync`,
  `AcceptInvitationAsync`); `OAuthSignInUrl` for Google, Microsoft, GitHub and Apple
  (`invalid_provider` otherwise); magic links (`SendMagicLinkAsync`, `SignInWithMagicLinkAsync`,
  and `fox_magic` in `HandleRedirectAsync`); SMS as a second factor (`SendMfaSmsCodeAsync`,
  `VerifyMfaAsync(mfaToken, code, factor)`, `SetupSmsMfaAsync`, `EnableSmsMfaAsync`,
  `SendSmsMfaCodeAsync`, `RemoveSmsMfaAsync`); passkeys (registration, list, rename, delete,
  sign-in and second factor); hosted pages (`CreatePkce`, `HostedSignInUrl`,
  `HandleHostedRedirectAsync`, `ExchangeHostedCodeAsync`, `HostedSignOutUrlAsync`).
- `SignInResult.Factors`; `AppConfig` gains `SignUp`, `PasswordReset` and `Passkeys`,
  `AppProviders` Microsoft, GitHub and Apple, `SignInMethods.MagicLink`. The stored session keeps
  its id (for the hosted sign-out page).
- `HandleRedirectAsync`: a `fox_error` message now reads "The sign-in did not finish (…)", and
  `email_not_verified` is not retryable.
- Admin: `BatchUsersAsync`, `ListUserPasskeysAsync`, `DeleteUserPasskeyAsync`, invitations
  (`CreateInvitationAsync`, `BulkInvitationsAsync`, `ListInvitationsAsync`, `GetInvitationAsync`,
  `RevokeInvitationAsync`, `ResendInvitationAsync`) and providers (`ListProvidersAsync`,
  `GetProviderAsync`, `UpdateProviderAsync`).
- **Breaking: labels are a string or a list of strings.** New `LabelValue` (a `string`, a
  `string[]` and a `List<string>` convert to it implicitly; read it with `Value`, `Values`,
  `IsList`, `Contains`) and `Labels` (`Dictionary<string, LabelValue>`). `User.Labels`,
  `InvitationInfo.Labels`, `UserInvitation.Labels` and `SessionClaims.Labels` were
  `Dictionary<string, string>` and are now `Labels`. Before, a user, an invitation or a token
  with a list-valued label (a label group with `selection: multiple`) threw `JsonException`.
  Migration: `user.Labels["store"].Value` where the code read `user.Labels["store"]`
  (`user.Labels["store"] == "kadikoy"` still compiles).
- `CreateUserRequest.Labels`, `CreateInvitationRequest.Labels` and
  `BulkInvitationsRequest.Labels` are `Labels?`. A `Dictionary<string, string>` converts
  implicitly, so `Labels = new Dictionary<string, string> { ... }` still compiles.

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
