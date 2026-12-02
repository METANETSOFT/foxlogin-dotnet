using System;
using System.Collections.Generic;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using FoxLogin.Internal;
using FoxLogin.Models;

namespace FoxLogin;

public sealed record CreateApplicationRequest
{
    public required string Name { get; init; }
    public required string Region { get; init; }
    public string? Sector { get; init; }
    public List<string>? UserCountries { get; init; }
    public CountryRestriction? CountryRestriction { get; init; }
}

public sealed record CreateUserRequest
{
    public required string Email { get; init; }
    public required string Country { get; init; }
    public string? Name { get; init; }
    public Dictionary<string, string>? Labels { get; init; }
    public string? Password { get; init; }
    public bool EmailVerified { get; init; }
}

/// <summary>
/// Management API client for your backend. Pass a secret key (<c>sk_live_…</c>) for one
/// application, or an organization API key (<c>fk_live_…</c>) for all applications.
/// </summary>
public sealed class FoxLoginAdminClient
{
    private readonly string _base;
    private readonly string _key;
    private readonly HttpClient _httpClient;

    /// <exception cref="FoxLoginError">
    /// Code <c>invalid_api_key</c> when the key starts with neither <c>sk_</c> nor <c>fk_</c>.
    /// </exception>
    public FoxLoginAdminClient(FoxLoginAdminClientOptions options)
    {
        if (options is null) throw new ArgumentNullException(nameof(options));
        var key = options.SecretKey ?? options.ApiKey;
        if (string.IsNullOrEmpty(key)
            || !(key.StartsWith("sk_", StringComparison.Ordinal) || key.StartsWith("fk_", StringComparison.Ordinal)))
        {
            throw new FoxLoginError(
                0,
                "invalid_api_key",
                "Use a secret key (sk_live_…) or an organization API key (fk_live_…).");
        }

        _key = key;
        _base = (options.BaseUrl ?? FoxLoginTokenVerifier.Issuer).TrimEnd('/');
        _httpClient = options.HttpClient ?? new HttpClient();
    }

    private Task<T?> CallAsync<T>(HttpMethod method, string path, object? body, CancellationToken cancellationToken) =>
        JsonHttp.SendAsync<T>(
            _httpClient,
            method,
            _base + "/v1" + path,
            new Dictionary<string, string> { ["Authorization"] = "Bearer " + _key },
            body,
            cancellationToken);

    public async Task<Application> CreateApplicationAsync(CreateApplicationRequest input, CancellationToken cancellationToken = default)
    {
        var body = new
        {
            name = input.Name,
            region = input.Region,
            sector = input.Sector,
            user_countries = input.UserCountries ?? new List<string>(),
            country_restriction = input.CountryRestriction,
        };
        return await CallAsync<Application>(HttpMethod.Post, "/applications", body, cancellationToken).ConfigureAwait(false)
            ?? throw new FoxLoginError(0, "empty_response", "The server returned an empty response.");
    }

    public async Task<IReadOnlyList<Application>> ListApplicationsAsync(CancellationToken cancellationToken = default)
    {
        var result = await CallAsync<ApplicationList>(HttpMethod.Get, "/applications", null, cancellationToken).ConfigureAwait(false);
        return result?.Data ?? new List<Application>();
    }

    public async Task<Application> GetApplicationAsync(string appId, CancellationToken cancellationToken = default)
    {
        return await CallAsync<Application>(HttpMethod.Get, $"/applications/{Uri.EscapeDataString(appId)}", null, cancellationToken).ConfigureAwait(false)
            ?? throw new FoxLoginError(0, "empty_response", "The server returned an empty response.");
    }

    public async Task<User> CreateUserAsync(string appId, CreateUserRequest input, CancellationToken cancellationToken = default)
    {
        var body = new
        {
            email = input.Email,
            country = input.Country,
            name = input.Name,
            labels = input.Labels ?? new Dictionary<string, string>(),
            password = input.Password,
            email_verified = input.EmailVerified,
        };
        return await CallAsync<User>(HttpMethod.Post, $"/applications/{Uri.EscapeDataString(appId)}/users", body, cancellationToken).ConfigureAwait(false)
            ?? throw new FoxLoginError(0, "empty_response", "The server returned an empty response.");
    }

    public async Task<User> GetUserAsync(string appId, string userId, CancellationToken cancellationToken = default)
    {
        var path = $"/applications/{Uri.EscapeDataString(appId)}/users/{Uri.EscapeDataString(userId)}";
        return await CallAsync<User>(HttpMethod.Get, path, null, cancellationToken).ConfigureAwait(false)
            ?? throw new FoxLoginError(0, "empty_response", "The server returned an empty response.");
    }
}
