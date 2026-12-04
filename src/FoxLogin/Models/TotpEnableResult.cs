using System.Collections.Generic;

namespace FoxLogin.Models;

/// <summary>
/// Answer of <see cref="FoxLoginClient.EnableTotpAsync"/>: the one-time recovery codes (empty when
/// the application turned them off; show them once) and, when enabled with an MFA token during a
/// sign-in, the signed-in <see cref="User"/> (null otherwise).
/// </summary>
public sealed record TotpEnableResult
{
    public IReadOnlyList<string> RecoveryCodes { get; init; } = new List<string>();
    public User? User { get; init; }
}
