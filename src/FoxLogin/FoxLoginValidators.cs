using System.Text.RegularExpressions;

namespace FoxLogin;

/// <summary>
/// Format checks to run before anything is sent. The API applies the same rules (and decides),
/// so these only give users a faster, clearer error.
/// </summary>
public static class FoxLoginValidators
{
    private static readonly Regex EmailPattern = new(@"^[^\s@]+@[^\s@.][^\s@]*\.[^\s@.]+$", RegexOptions.Compiled);
    private static readonly Regex PhoneSeparators = new(@"[\s\-()]", RegexOptions.Compiled);
    private static readonly Regex PhonePattern = new(@"^\+[1-9][0-9]{6,14}$", RegexOptions.Compiled);
    private static readonly Regex UsernamePattern = new(@"^[A-Za-z0-9_.\-]{3,32}$", RegexOptions.Compiled);

    /// <summary>
    /// Checks that <paramref name="email"/> looks like an email address: one <c>@</c>, something
    /// before it, a domain with a dot after it, no spaces, at most 254 characters (64 before the
    /// <c>@</c>) and no <c>..</c> in the domain. Surrounding spaces are ignored. It does not prove
    /// the address exists: Fox Login sends a 6-digit code for that.
    /// </summary>
    /// <example>
    /// <code>
    /// FoxLoginValidators.IsValidEmail("ayse@anka.com.tr"); // true
    /// FoxLoginValidators.IsValidEmail("ayse@anka");        // false: no dot in the domain
    /// </code>
    /// </example>
    public static bool IsValidEmail(string? email)
    {
        var e = (email ?? "").Trim();
        if (e.Length > 254) return false;
        var at = e.LastIndexOf('@');
        if (at < 1 || at > 64) return false;
        return EmailPattern.IsMatch(e) && !e[at..].Contains("..");
    }

    /// <summary>
    /// Normalises a phone number to the international (E.164) form Fox Login stores: spaces,
    /// dashes and brackets are removed. The number must start with <c>+</c> and the country code
    /// (<c>+90</c> Türkiye, <c>+49</c> Germany, <c>+1</c> USA…) followed by 7 to 15 digits in
    /// total. Returns <c>null</c> when it can't be one.
    /// </summary>
    /// <example>
    /// <code>
    /// FoxLoginValidators.NormalizePhone("+90 532 123 45 67"); // "+905321234567"
    /// FoxLoginValidators.NormalizePhone("0532 123 45 67");    // null: the country code is missing
    /// </code>
    /// </example>
    public static string? NormalizePhone(string? phone)
    {
        var p = PhoneSeparators.Replace((phone ?? "").Trim(), "");
        return PhonePattern.IsMatch(p) ? p : null;
    }

    /// <summary>
    /// True when <paramref name="phone"/> has a <c>+</c>, a country code and 7 to 15 digits, that
    /// is when <see cref="NormalizePhone"/> returns a value.
    /// </summary>
    /// <example>
    /// <code>
    /// FoxLoginValidators.IsValidPhone("+1 415 555 2671"); // true
    /// FoxLoginValidators.IsValidPhone("05321234567");     // false: needs + and the country code
    /// </code>
    /// </example>
    public static bool IsValidPhone(string? phone) => NormalizePhone(phone) is not null;

    /// <summary>
    /// Usernames: 3 to 32 characters, letters, digits, <c>_</c>, <c>.</c> and <c>-</c>, no
    /// <c>@</c> (so a username never looks like an email). Surrounding spaces are ignored.
    /// Usernames are unique in the application, ignoring case: check with
    /// <see cref="FoxLogin.Frontend.FoxLoginFrontend.CheckAvailabilityAsync"/>.
    /// </summary>
    /// <example>
    /// <code>
    /// FoxLoginValidators.IsValidUsername("ece_k"); // true
    /// FoxLoginValidators.IsValidUsername("a@b");   // false
    /// </code>
    /// </example>
    public static bool IsValidUsername(string? username) => UsernamePattern.IsMatch((username ?? "").Trim());
}
