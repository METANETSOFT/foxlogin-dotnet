using System.Threading;
using System.Threading.Tasks;

namespace FoxLogin;

/// <summary>Where the session (refresh token, access token and user) is kept between calls.</summary>
public interface ISessionStore
{
    Task<string?> GetAsync(string key, CancellationToken cancellationToken = default);

    Task SetAsync(string key, string value, CancellationToken cancellationToken = default);

    Task RemoveAsync(string key, CancellationToken cancellationToken = default);
}
