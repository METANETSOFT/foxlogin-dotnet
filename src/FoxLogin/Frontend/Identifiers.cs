using System.Collections.Generic;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using FoxLogin.Models;

namespace FoxLogin.Frontend.Identifiers;

/// <summary>
/// Feature unit <c>FoxLogin.Frontend.Identifiers</c>: the signed-in user manages their sign-in
/// identifiers (emails, phone numbers, usernames). Extension methods on <see cref="FoxLoginFrontend"/>.
///
/// <para>A change runs in steps (<see cref="IdentifierChange.Steps"/>): adding or changing an email
/// or phone runs <c>factor</c> (a strong factor: authenticator code, recovery code or passkey; SMS
/// and email codes never count) then <c>new_code</c> (a code sent to the new value once the factor
/// is done), then <see cref="ConfirmIdentifierChangeAsync"/>; deleting any identifier, or adding or
/// changing a username, runs <c>factor</c> only. No code goes to the old value: the strong factor
/// proves the account. The user needs a strong factor enrolled, else
/// <c>403 strong_factor_required</c>; adding the first email or phone to an account with no
/// verified channel (a guest, a <c>requirements</c> sign-in) only needs <c>new_code</c>. Every method takes
/// an optional requirements token (from a <c>requirements</c> sign-in) used instead of the session.</para>
///
/// Errors: <c>identifiers_frozen</c> (423), <c>last_identifier</c>, <c>required_identifier</c>,
/// <c>identifier_taken</c> (409), <c>plan_limit</c> (402), <c>strong_factor_required</c> (403):
/// see <see cref="FoxLoginErrorCodes"/>.
/// </summary>
public static class FoxLoginIdentifiers
{
    private static Dictionary<string, string> Change(string changeId) => new() { ["change_id"] = changeId };

    /// <summary>The change in an answer <c>{change: …}</c>, or null when the answer has none.</summary>
    internal static IdentifierChange? ChangeOf(JsonElement answer) =>
        answer.ValueKind == JsonValueKind.Object && answer.TryGetProperty("change", out var change) && change.ValueKind == JsonValueKind.Object
            ? change.Deserialize<IdentifierChange>()
            : null;

    /// <summary>Reads <c>{user, identifiers}</c> and keeps the stored user up to date (signed-in sessions only).</summary>
    private static async Task<IdentifierChangeResult> ResultAsync(FoxLoginFrontend fox, JsonElement answer, string? requirementsToken, CancellationToken cancellationToken)
    {
        var result = answer.ValueKind == JsonValueKind.Object ? answer.Deserialize<IdentifierChangeResult>() ?? new IdentifierChangeResult() : new IdentifierChangeResult();
        if (requirementsToken is null && result.User is { } user) await fox.UpdateStoredUserAsync(user, cancellationToken).ConfigureAwait(false);
        return result;
    }

    /// <summary>The user's identifiers, their strong factors and whether changes are frozen (<c>GET /v1/client/identifiers</c>).</summary>
    public static async Task<IdentifierList> ListIdentifiersAsync(this FoxLoginFrontend fox, string? requirementsToken = null, CancellationToken cancellationToken = default) =>
        await fox.BearerCallAsync<IdentifierList>("client.identifiers.list", null, null, requirementsToken, cancellationToken).ConfigureAwait(false)
        ?? throw FoxLoginFrontend.EmptyResponse();

    /// <summary>
    /// Starts adding, changing or deleting an identifier (<c>POST /v1/client/identifiers/changes</c>).
    /// Nothing is sent to the old value.
    /// </summary>
    public static async Task<IdentifierChange> StartIdentifierChangeAsync(this FoxLoginFrontend fox, IdentifierChangeRequest request, string? requirementsToken = null,
        CancellationToken cancellationToken = default)
    {
        var body = new Dictionary<string, object?> { ["action"] = request.Action, ["kind"] = request.Kind };
        if (request.IdentifierId is not null) body["identifier_id"] = request.IdentifierId;
        if (request.Value is not null) body["value"] = request.Value;
        var answer = await fox.BearerCallAsync<JsonElement>("client.identifiers.changes.create", null, body, requirementsToken, cancellationToken).ConfigureAwait(false);
        return ChangeOf(answer) ?? throw FoxLoginFrontend.EmptyResponse();
    }

    /// <summary>
    /// The legacy <c>old_code</c> step: the code sent to the current value. Returns the change as
    /// it stands when the server sends it. Deprecated: the server no longer creates this step;
    /// only changes started before 2026-12-15 carry one.
    /// </summary>
    [Obsolete("Only identifier changes started before 2026-12-15 carry an old_code step; new changes run factor then new_code.")]
    public static async Task<IdentifierChange?> SubmitOldCodeAsync(this FoxLoginFrontend fox, string changeId, string code, string? requirementsToken = null,
        CancellationToken cancellationToken = default) =>
        ChangeOf(await fox.BearerCallAsync<JsonElement>("client.identifiers.changes.old_code", Change(changeId), new { code }, requirementsToken, cancellationToken).ConfigureAwait(false));

    /// <summary>WebAuthn options for the <c>factor</c> step with a passkey; answer with <see cref="SubmitFactorAsync"/> (<see cref="StrongFactor.PasskeyToken"/> + <see cref="StrongFactor.Credential"/>).</summary>
    public static async Task<IdentifierPasskeyOptions> PasskeyOptionsForChangeAsync(this FoxLoginFrontend fox, string changeId, string? requirementsToken = null,
        CancellationToken cancellationToken = default) =>
        await fox.BearerCallAsync<IdentifierPasskeyOptions>("client.identifiers.changes.passkey_options", Change(changeId), new { }, requirementsToken, cancellationToken).ConfigureAwait(false)
        ?? throw FoxLoginFrontend.EmptyResponse();

    /// <summary>
    /// The <c>factor</c> step: an authenticator code, a recovery code or a passkey assertion.
    /// Once the factor is done and the change has a <c>new_code</c> step, the server sends the
    /// code to the new value.
    /// </summary>
    public static async Task<IdentifierChange?> SubmitFactorAsync(this FoxLoginFrontend fox, string changeId, StrongFactor factor, string? requirementsToken = null,
        CancellationToken cancellationToken = default) =>
        ChangeOf(await fox.BearerCallAsync<JsonElement>("client.identifiers.changes.factor", Change(changeId), factor.ToBody(), requirementsToken, cancellationToken).ConfigureAwait(false));

    /// <summary>
    /// Applies the change: with <paramref name="code"/> (the <c>new_code</c> sent to the new
    /// value) when the change has that step. Returns the user and their identifiers; a signed-in
    /// session's stored user is updated.
    /// </summary>
    public static async Task<IdentifierChangeResult> ConfirmIdentifierChangeAsync(this FoxLoginFrontend fox, string changeId, string? code = null, string? requirementsToken = null,
        CancellationToken cancellationToken = default)
    {
        var body = new Dictionary<string, object?>();
        if (code is not null) body["code"] = code;
        var answer = await fox.BearerCallAsync<JsonElement>("client.identifiers.changes.confirm", Change(changeId), body, requirementsToken, cancellationToken).ConfigureAwait(false);
        return await ResultAsync(fox, answer, requirementsToken, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Sends the code of the current step again.</summary>
    public static async Task<IdentifierChange?> ResendIdentifierChangeCodeAsync(this FoxLoginFrontend fox, string changeId, string? requirementsToken = null,
        CancellationToken cancellationToken = default) =>
        ChangeOf(await fox.BearerCallAsync<JsonElement>("client.identifiers.changes.resend", Change(changeId), new { }, requirementsToken, cancellationToken).ConfigureAwait(false));

    /// <summary>Cancels a change in progress.</summary>
    public static async Task CancelIdentifierChangeAsync(this FoxLoginFrontend fox, string changeId, string? requirementsToken = null, CancellationToken cancellationToken = default) =>
        await fox.BearerCallAsync<JsonElement>("client.identifiers.changes.cancel", Change(changeId), null, requirementsToken, cancellationToken).ConfigureAwait(false);

    /// <summary>Makes a verified extra identifier the primary one of its kind.</summary>
    public static async Task<IdentifierChangeResult> MakeIdentifierPrimaryAsync(this FoxLoginFrontend fox, string identifierId, CancellationToken cancellationToken = default)
    {
        var answer = await fox.AuthedAsync<JsonElement>("client.identifiers.primary", new Dictionary<string, string> { ["identifier_id"] = identifierId }, new { }, cancellationToken).ConfigureAwait(false);
        return await ResultAsync(fox, answer, null, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// "This wasn't me": the token of the notice link sent to the old value after a change. No
    /// sign-in needed. Freezes the account's identifier changes; the user then restores with
    /// <see cref="RestoreIdentifierDisputeAsync"/>. Returns the server's answer as it is.
    /// </summary>
    public static async Task<JsonElement> DisputeIdentifierChangeAsync(this FoxLoginFrontend fox, string token, CancellationToken cancellationToken = default)
    {
        var (answer, _) = await fox.PostFollowingRegionAsync<JsonElement>(null, "client.identifiers.dispute", new { token }, cancellationToken).ConfigureAwait(false);
        return answer;
    }

    /// <summary>
    /// Restores the old value of a disputed change and unfreezes the account, with a strong
    /// factor enrolled before the change. Returns the user and their identifiers when the server sends them.
    /// </summary>
    public static async Task<IdentifierChangeResult> RestoreIdentifierDisputeAsync(this FoxLoginFrontend fox, string disputeId, StrongFactor factor, CancellationToken cancellationToken = default)
    {
        var answer = await fox.AuthedAsync<JsonElement>("client.identifiers.disputes.restore", new Dictionary<string, string> { ["dispute_id"] = disputeId },
            factor.ToBody(), cancellationToken).ConfigureAwait(false);
        return await ResultAsync(fox, answer, null, cancellationToken).ConfigureAwait(false);
    }
}
