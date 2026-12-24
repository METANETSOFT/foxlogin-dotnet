namespace FoxLogin;

/// <summary>
/// Stable <see cref="FoxLoginError.Code"/> values of flexible sign-in identifiers and magic links,
/// to compare against without typing strings. Every other code passes through unchanged.
/// </summary>
public static class FoxLoginErrorCodes
{
    /// <summary>403: an identifier change needs an authenticator app, a passkey or recovery codes first (<c>Details["factors"]</c>).</summary>
    public const string StrongFactorRequired = "strong_factor_required";

    /// <summary>410: the link was sent for an identifier that changed or a user that is gone.</summary>
    public const string LinkStale = "link_stale";

    /// <summary>
    /// 400: a magic link was opened by a client that did not ask for it (its PKCE verifier is
    /// missing or another one). Nobody is signed in and the link stays usable: open it where it was
    /// asked for, or enter the six-digit code from the same email there.
    /// </summary>
    public const string LinkOtherBrowser = "link_other_browser";

    /// <summary>
    /// 0 (checked before sending): a magic-link code was entered, but this client asked for no
    /// link in the last 15 minutes.
    /// </summary>
    public const string MagicLinkNotStarted = "magic_link_not_started";

    /// <summary>403: a requirements (restricted) token was used where a full session is needed.</summary>
    public const string RequirementsPending = "requirements_pending";

    /// <summary>
    /// 401: <see cref="VerifyOptions.ApplicationId"/> is required by default (fox-operations#3960)
    /// and was not set; pass it, or set <see cref="VerifyOptions.MultiApp"/> to opt out explicitly.
    /// </summary>
    public const string MissingApplicationId = "missing_application_id";

    /// <summary>409: the value belongs to another account.</summary>
    public const string IdentifierTaken = "identifier_taken";

    /// <summary>
    /// 409 (Management API): a user update cannot change email, phone or username; the owner uses
    /// the user identifier calls (no codes, no 2FA).
    /// </summary>
    public const string IdentifierChangeRequired = "identifier_change_required";

    /// <summary>
    /// 409 (end user): email, phone or username cannot be changed through the profile; start an
    /// identifier change. <c>Details["field"]</c> (<c>email</c>, <c>phone</c> or <c>username</c>),
    /// <c>Details["factors"]</c> (the strong factors the account has, e.g. <c>totp</c>,
    /// <c>passkey</c>, <c>recovery_code</c>; empty means set one up first) and
    /// <c>Details["steps"]</c> (<c>["factor", "new_code"]</c>).
    /// </summary>
    public const string IdentifierChange2faRequired = "identifier_change_2fa_required";

    /// <summary>409: the account's last identifier cannot be deleted.</summary>
    public const string LastIdentifier = "last_identifier";

    /// <summary>409: the last identifier of a kind the application requires cannot be deleted.</summary>
    public const string RequiredIdentifier = "required_identifier";

    /// <summary>423: identifier changes are frozen after a dispute.</summary>
    public const string IdentifiersFrozen = "identifiers_frozen";

    /// <summary>400: users cannot pick labels at sign-up; set them from your backend (<c>SetLabelsAsync</c>).</summary>
    public const string LabelsNotAllowed = "labels_not_allowed";

    /// <summary>400: the request names no email, phone or username.</summary>
    public const string MissingIdentifier = "missing_identifier";

    /// <summary>402: the plan does not include this (several values of a kind).</summary>
    public const string PlanLimit = "plan_limit";

    /// <summary>422: a custom field can be deleted only after it has been off for 30 days.</summary>
    public const string CustomFieldNotDeletable = "custom_field_not_deletable";

    /// <summary>400: not an international phone number.</summary>
    public const string InvalidPhone = "invalid_phone";

    /// <summary>400: not a valid username.</summary>
    public const string InvalidUsername = "invalid_username";

    /// <summary>202 answer status of an owner call made by a Support-role member: an approval request was created.</summary>
    public const string ApprovalRequested = "approval_requested";
}
