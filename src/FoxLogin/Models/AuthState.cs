namespace FoxLogin.Models;

public enum AuthStatus
{
    SignedIn,
    SignedOut,
}

/// <summary>Emitted on sign-in, refresh and sign-out via <see cref="FoxLogin.Frontend.FoxLoginFrontend.OnChange"/>.</summary>
public sealed record AuthState
{
    public AuthStatus Status { get; init; }
    public User? User { get; init; }

    public static AuthState SignedIn(User user) => new() { Status = AuthStatus.SignedIn, User = user };
    public static AuthState SignedOut() => new() { Status = AuthStatus.SignedOut, User = null };
}
