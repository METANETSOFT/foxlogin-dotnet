using System.Threading;
using System.Threading.Tasks;
using FoxLogin.Models;

namespace FoxLogin.Frontend.Sms;

/// <summary>
/// Feature unit <c>FoxLogin.Frontend.Sms</c>: sign-in with a code sent by SMS. Extension
/// methods on <see cref="FoxLoginFrontend"/>. (SMS as a second factor is in
/// <c>FoxLogin.Frontend.Mfa</c>.)
/// </summary>
public static class FoxLoginSms
{
    /// <summary>
    /// SMS sign-in, step 1: sends a 6-digit code to the user with this phone number (international
    /// format, e.g. <c>+905321234567</c>), at the region of that user. Always resolves to
    /// <c>code_sent</c>, also when no account has the number. A number without the country code
    /// throws <c>invalid_field</c> (status 0) before anything is sent. Needs SMS sign-in turned on
    /// for the application.
    /// </summary>
    public static async Task<StatusResult> SendSmsCodeAsync(this FoxLoginFrontend fox, string phone, CancellationToken cancellationToken = default)
    {
        var normalized = FoxLoginValidators.NormalizePhone(phone) ?? throw FoxLoginFrontend.InvalidPhone();
        var host = await fox.HostForPhoneAsync(normalized, cancellationToken).ConfigureAwait(false);
        var result = await fox.CallAsync<StatusResult>("client.sign_in.sms", new { phone = normalized }, cancellationToken, host).ConfigureAwait(false);
        return result ?? new StatusResult { Status = "code_sent" };
    }

    /// <summary>SMS sign-in, step 2: the code from the SMS signs the user in (or asks for two-factor).</summary>
    public static async Task<SignInResult> SignInWithSmsAsync(this FoxLoginFrontend fox, string phone, string code, CancellationToken cancellationToken = default)
    {
        var normalized = FoxLoginValidators.NormalizePhone(phone) ?? phone;
        var host = await fox.HostForPhoneAsync(normalized, cancellationToken).ConfigureAwait(false);
        return await fox.CompleteSignInAsync("client.sign_in.sms.verify", new { phone = normalized, code }, cancellationToken, host).ConfigureAwait(false);
    }
}
