using System;
using System.Collections.Generic;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using FoxLogin.Internal;
using FoxLogin.Models;

namespace FoxLogin.Frontend;

// Flexible sign-in identifiers: sign-up / sign-in / reset with an email, a phone number or a
// username, guest accounts, and the requirements status of a sign-in.
public partial class FoxLoginFrontend
{
    private static FoxLoginError MissingIdentifier() =>
        new(0, FoxLoginErrorCodes.MissingIdentifier, "Give an email, a phone number or a username.");

    private static FoxLoginError InvalidPhoneIdentifier() =>
        new(0, FoxLoginErrorCodes.InvalidPhone, "Enter an international phone number such as +905321234567.",
            details: new Dictionary<string, object?> { ["field"] = "phone" });

    /// <summary>
    /// Sign-up with any identifier: <see cref="SignUpRequest.Email"/>, <see cref="SignUpRequest.Phone"/>
    /// and/or <see cref="SignUpRequest.Username"/>. With an email or a phone the answer is
    /// <c>verification_sent</c> (<see cref="SignUpResult.Channel"/>: the code goes to the email if
    /// given, else by SMS; a value that has an account gets the same answer), then
    /// <see cref="VerifySignUpWithIdentifierAsync"/>. With only a username the account is created
    /// at once and <see cref="SignUpResult.SignIn"/> holds the sign-in outcome. Sent to the region
    /// of <see cref="SignUpRequest.Country"/>. No identifier throws <c>missing_identifier</c>, a
    /// malformed email <c>invalid_email</c>, a phone without country code <c>invalid_phone</c>
    /// (all status 0, before anything is sent).
    /// </summary>
    public async Task<SignUpResult> SignUpAsync(SignUpRequest input, CancellationToken cancellationToken = default)
    {
        if (input is null) throw new ArgumentNullException(nameof(input));
        var email = string.IsNullOrWhiteSpace(input.Email) ? null : input.Email.Trim();
        var phone = string.IsNullOrWhiteSpace(input.Phone) ? null : input.Phone;
        var username = string.IsNullOrWhiteSpace(input.Username) ? null : input.Username.Trim();
        if (email is null && phone is null && username is null) throw MissingIdentifier();
        if (email is not null && !FoxLoginValidators.IsValidEmail(email))
        {
            throw new FoxLoginError(0, "invalid_email", "Enter a valid email address.", details: new Dictionary<string, object?> { ["field"] = "email" });
        }
        if (phone is not null) phone = FoxLoginValidators.NormalizePhone(phone) ?? throw InvalidPhoneIdentifier();
        CheckProfilePhone(input.Profile);

        var body = new Dictionary<string, object?> { ["country"] = input.Country };
        if (email is not null) body["email"] = email;
        if (phone is not null) body["phone"] = phone;
        if (username is not null) body["username"] = username;
        if (input.Password is not null) body["password"] = input.Password;
        if (input.Name is not null) body["name"] = input.Name;
        if (input.Profile is not null) body["profile"] = input.Profile;

        var first = await HostOfAsync(await RegionForCountryAsync(input.Country, cancellationToken).ConfigureAwait(false), cancellationToken, newSignIn: true).ConfigureAwait(false);
        var (answer, host) = await PostFollowingRegionAsync<JsonElement>(first, "client.sign_up", body, cancellationToken).ConfigureAwait(false);
        if (email is not null) _emailHosts[IdentifierHostKey(Identifier.EmailKind, email)] = host;
        if (phone is not null) _emailHosts[IdentifierHostKey(Identifier.PhoneKind, phone)] = host;
        if (username is not null) _emailHosts[IdentifierHostKey(Identifier.UsernameKind, username)] = host;

        var status = answer.ValueKind == JsonValueKind.Object && answer.TryGetProperty("status", out var s) && s.ValueKind == JsonValueKind.String ? s.GetString() : null;
        if (answer.ValueKind != JsonValueKind.Object || status == SignUpResult.VerificationSentStatus)
        {
            var channel = answer.ValueKind == JsonValueKind.Object && answer.TryGetProperty("channel", out var c) && c.ValueKind == JsonValueKind.String
                ? c.GetString()
                : (email is not null ? Identifier.EmailKind : phone is not null ? Identifier.PhoneKind : null);
            return new SignUpResult { Status = SignUpResult.VerificationSentStatus, Channel = channel };
        }
        var response = answer.Deserialize<SignInResponse>() ?? throw EmptyResponse();
        var signIn = await HandleSignInResponseAsync(response, host, cancellationToken).ConfigureAwait(false);
        return new SignUpResult { Status = signIn.Status, SignIn = signIn };
    }

    /// <summary>
    /// Checks the sign-up code sent to an email or a phone (<paramref name="identifier"/> as it
    /// was given at sign-up) at that region and signs in. Body <c>{identifier, code}</c>.
    /// </summary>
    public async Task<SignInResult> VerifySignUpWithIdentifierAsync(string identifier, string code, CancellationToken cancellationToken = default) =>
        await CompleteSignInAsync("client.sign_up.verify", new { identifier, code }, cancellationToken,
            await HostForIdentifierAsync(identifier, cancellationToken).ConfigureAwait(false)).ConfigureAwait(false);

    /// <summary>
    /// Sign-up in steps, step 1, with an email or a phone number: sends a code there. Always
    /// resolves to <c>verification_sent</c>. Sent to the region of <paramref name="country"/>.
    /// </summary>
    public async Task<StatusResult> StartSignUpWithIdentifierAsync(string identifier, string country, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(identifier)) throw MissingIdentifier();
        var config = await TryGetAppConfigAsync(cancellationToken).ConfigureAwait(false);
        var (kind, value) = IdentifierKind(identifier, config?.Identifiers?.DefaultCallingCode);
        var first = await HostOfAsync(await RegionForCountryAsync(country, cancellationToken).ConfigureAwait(false), cancellationToken).ConfigureAwait(false);
        var (answer, host) = await PostFollowingRegionAsync<StatusResult>(first, "client.sign_up.start", new { identifier, country }, cancellationToken).ConfigureAwait(false);
        _emailHosts[IdentifierHostKey(kind, value)] = host;
        return answer ?? new StatusResult { Status = "verification_sent" };
    }

    /// <summary>Step 2 (optional): is the code right? Resolves to <c>code_valid</c>.</summary>
    public async Task<StatusResult> CheckSignUpCodeWithIdentifierAsync(string identifier, string code, CancellationToken cancellationToken = default)
    {
        var host = await HostForIdentifierAsync(identifier, cancellationToken).ConfigureAwait(false);
        return await CallAsync<StatusResult>("client.sign_up.code", new { identifier, code }, cancellationToken, host).ConfigureAwait(false)
            ?? throw EmptyResponse();
    }

    /// <summary>
    /// Step 3: creates the account and signs in. Name the value the code went to
    /// (<see cref="CompleteSignUpRequest.Identifier"/>, <c>Email</c> or <c>Phone</c>) with
    /// <see cref="CompleteSignUpRequest.Code"/>; a username-only sign-up gives <c>Username</c> and
    /// <c>Country</c> without a code.
    /// </summary>
    public async Task<SignInResult> CompleteSignUpAsync(CompleteSignUpRequest input, CancellationToken cancellationToken = default)
    {
        if (input is null) throw new ArgumentNullException(nameof(input));
        CheckProfilePhone(input.Profile);
        var body = new Dictionary<string, object?>();
        if (input.Identifier is not null) body["identifier"] = input.Identifier;
        if (input.Email is not null) body["email"] = input.Email;
        if (input.Phone is not null) body["phone"] = input.Phone;
        if (input.Code is not null) body["code"] = input.Code;
        if (input.Password is not null) body["password"] = input.Password;
        if (input.Username is not null) body["username"] = input.Username;
        if (input.Name is not null) body["name"] = input.Name;
        if (input.Profile is not null) body["profile"] = input.Profile;
        if (input.Country is not null) body["country"] = input.Country;

        var named = input.Identifier ?? input.Email ?? input.Phone;
        string host;
        if (named is not null) host = await HostForIdentifierAsync(named, cancellationToken).ConfigureAwait(false);
        else if (input.Country is not null) host = await HostOfAsync(await RegionForCountryAsync(input.Country, cancellationToken).ConfigureAwait(false), cancellationToken, newSignIn: true).ConfigureAwait(false);
        else if (input.Username is not null) host = EntryHost();
        else throw MissingIdentifier();
        return await CompleteSignInAsync("client.sign_up.complete", body, cancellationToken, host).ConfigureAwait(false);
    }

    /// <summary>
    /// Creates a guest account (a random <c>guest-…</c> username, nothing to type) in the region of
    /// <paramref name="country"/> and signs in. The application must turn guests on
    /// (<see cref="IdentifierSettings.Guest"/>), else <c>403 guest_disabled</c>. A guest adds an
    /// email or phone later with the identifier calls (<c>FoxLogin.Frontend.Identifiers</c>).
    /// </summary>
    public async Task<SignInResult> SignUpAsGuestAsync(string country, CancellationToken cancellationToken = default)
    {
        var first = await HostOfAsync(await RegionForCountryAsync(country, cancellationToken).ConfigureAwait(false), cancellationToken, newSignIn: true).ConfigureAwait(false);
        var (response, host) = await PostFollowingRegionAsync<SignInResponse>(first, "client.sign_up.guest", new { country }, cancellationToken).ConfigureAwait(false);
        return await HandleSignInResponseAsync(response ?? throw EmptyResponse(), host, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Passwordless sign-in, step 1, with what the user typed in the sign-in box: an email gets
    /// an email code, a phone number an SMS. Always resolves to <c>code_sent</c>.
    /// </summary>
    public async Task<StatusResult> SendSignInCodeToIdentifierAsync(string identifier, CancellationToken cancellationToken = default)
    {
        var host = await HostForIdentifierAsync(identifier, cancellationToken).ConfigureAwait(false);
        return await CallAsync<StatusResult>("client.sign_in.code", new { identifier }, cancellationToken, host).ConfigureAwait(false)
            ?? new StatusResult { Status = "code_sent" };
    }

    /// <summary>Passwordless sign-in, step 2: the code from <see cref="SendSignInCodeToIdentifierAsync"/> signs in.</summary>
    public async Task<SignInResult> VerifySignInCodeAsync(string identifier, string code, CancellationToken cancellationToken = default) =>
        await CompleteSignInAsync("client.sign_in.code.verify", new { identifier, code }, cancellationToken,
            await HostForIdentifierAsync(identifier, cancellationToken).ConfigureAwait(false)).ConfigureAwait(false);

    /// <summary>
    /// Password reset by identifier: an email gets the code (or link, with
    /// <paramref name="redirectUrl"/>), a phone number an SMS code. Always resolves to <c>code_sent</c>.
    /// </summary>
    public async Task<StatusResult> StartPasswordResetWithIdentifierAsync(string identifier, string? redirectUrl = null, CancellationToken cancellationToken = default)
    {
        var host = await HostForIdentifierAsync(identifier, cancellationToken).ConfigureAwait(false);
        var body = new Dictionary<string, object?> { ["identifier"] = identifier };
        if (!string.IsNullOrEmpty(redirectUrl)) body["redirect_url"] = redirectUrl;
        return await CallAsync<StatusResult>("client.password_reset", body, cancellationToken, host).ConfigureAwait(false) ?? new StatusResult();
    }

    /// <summary>Sets the new password with the code sent to <paramref name="identifier"/>, ends all other sessions and signs in.</summary>
    public async Task<SignInResult> ConfirmPasswordResetWithIdentifierAsync(string identifier, string code, string password, CancellationToken cancellationToken = default) =>
        await CompleteSignInAsync("client.password_reset.confirm", new { identifier, code, password }, cancellationToken,
            await HostForIdentifierAsync(identifier, cancellationToken).ConfigureAwait(false)).ConfigureAwait(false);

    // ---- requirements ----

    /// <summary>A call with a requirements token (Bearer) at the region that issued it; follows one <c>wrong_region</c>.</summary>
    internal async Task<T?> RequirementsCallAsync<T>(string operationId, IReadOnlyDictionary<string, string>? pathParams, object? body,
        string requirementsToken, CancellationToken cancellationToken)
    {
        if (string.IsNullOrEmpty(requirementsToken)) throw new ArgumentException("The requirements token is required.", nameof(requirementsToken));
        var (method, path, _) = await ResolveAsync(operationId, pathParams, null, cancellationToken).ConfigureAwait(false);
        var host = _requirementsHosts.TryGetValue(requirementsToken, out var h) ? h : EntryHost();
        var headers = new Dictionary<string, string> { ["X-Fox-Publishable-Key"] = _key, ["Authorization"] = "Bearer " + requirementsToken };
        try
        {
            return await JsonHttp.SendAsync<T>(_httpClient, method, host + path, headers, body, cancellationToken).ConfigureAwait(false);
        }
        catch (FoxLoginError e) when (WrongRegionHost(e) is { } next)
        {
            _requirementsHosts[requirementsToken] = next;
            return await JsonHttp.SendAsync<T>(_httpClient, method, next + path, headers, body, cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>With the requirements token when given, else as the signed-in user.</summary>
    internal Task<T?> BearerCallAsync<T>(string operationId, IReadOnlyDictionary<string, string>? pathParams, object? body,
        string? requirementsToken, CancellationToken cancellationToken) =>
        requirementsToken is null
            ? AuthedAsync<T>(operationId, pathParams, body, cancellationToken)
            : RequirementsCallAsync<T>(operationId, pathParams, body, requirementsToken, cancellationToken);

    /// <summary>
    /// After the user met what a <c>requirements</c> sign-in asked (profile filled, identifier
    /// verified, two-factor set up): asks again with the requirements token. Nothing owed: the
    /// full session is stored and a <c>signed_in</c> result returned. Still owed: <c>403
    /// requirements_pending</c> (<c>Details["requirements"]</c>), or another
    /// <c>requirements</c> / <c>mfa_setup_required</c> result.
    /// </summary>
    public async Task<SignInResult> CompleteRequirementsAsync(string requirementsToken, CancellationToken cancellationToken = default)
    {
        var response = await RequirementsCallAsync<SignInResponse>("client.requirements.complete", null, new { }, requirementsToken, cancellationToken).ConfigureAwait(false)
            ?? throw EmptyResponse();
        var host = _requirementsHosts.TryGetValue(requirementsToken, out var h) ? h : EntryHost();
        var result = await HandleSignInResponseAsync(response, host, cancellationToken).ConfigureAwait(false);
        if (result.Status == SignInResult.SignedInStatus) _requirementsHosts.TryRemove(requirementsToken, out _);
        return result;
    }

    /// <summary>The user of a <c>requirements</c> sign-in, with their profile (requirements token as Bearer). Stores nothing.</summary>
    public async Task<User> GetRequirementsProfileAsync(string requirementsToken, CancellationToken cancellationToken = default) =>
        await RequirementsCallAsync<User>("client.profile.get", null, null, requirementsToken, cancellationToken).ConfigureAwait(false)
        ?? throw EmptyResponse();

    /// <summary>
    /// Fills the missing user fields of a <c>requirements</c> sign-in (<c>data_required</c>) with
    /// the requirements token. Email, phone and username cannot be set here
    /// (<c>409 identifier_change_2fa_required</c>): use the identifier calls with the token.
    /// </summary>
    public async Task<User> UpdateRequirementsProfileAsync(string requirementsToken, string? name = null, IReadOnlyDictionary<string, object?>? profile = null,
        CancellationToken cancellationToken = default)
    {
        var body = new Dictionary<string, object?>();
        if (name is not null) body["name"] = name;
        if (profile is not null) body["profile"] = profile;
        return await RequirementsCallAsync<User>("client.profile.update", null, body, requirementsToken, cancellationToken).ConfigureAwait(false)
            ?? throw EmptyResponse();
    }
}
