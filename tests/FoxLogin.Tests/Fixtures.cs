using System.Collections.Generic;

namespace FoxLogin.Tests;

internal static class Fixtures
{
    public static object User() => new
    {
        id = "usr_eu_1",
        region = "EU",
        email = "a@b.com",
        email_verified = true,
        name = (string?)null,
        country = "DE",
        status = "active",
        labels = new Dictionary<string, string>(),
        created_at = "2026-12-02T00:00:00Z",
        last_sign_in_at = (string?)null,
    };

    public static object Pair(int n, int expiresIn = 600) => new
    {
        session_id = "ses_1",
        access_token = $"at{n}",
        refresh_token = $"rt{n}",
        token_type = "Bearer",
        expires_in = expiresIn,
    };

    public static object Session(int n, int expiresIn = 600) => new
    {
        user = User(),
        session_id = "ses_1",
        access_token = $"at{n}",
        refresh_token = $"rt{n}",
        token_type = "Bearer",
        expires_in = expiresIn,
    };
}
