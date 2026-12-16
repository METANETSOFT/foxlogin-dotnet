using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace FoxLogin.AspNetCore;

/// <summary>Registration of Fox Login in an ASP.NET Core application.</summary>
public static class FoxLoginServiceCollectionExtensions
{
    /// <summary>
    /// Adds authentication with Fox Login as the default scheme, and authorization with the Fox
    /// Login requirements. <c>builder.Services.AddFoxLogin(o => o.ApplicationId = "app_…");</c>
    /// </summary>
    public static AuthenticationBuilder AddFoxLogin(this IServiceCollection services, Action<FoxLoginAuthenticationOptions> configure) =>
        services.AddAuthentication(FoxLoginDefaults.AuthenticationScheme).AddFoxLogin(configure);

    /// <summary>Adds the Fox Login scheme (default name <c>FoxLogin</c>) to an authentication builder.</summary>
    public static AuthenticationBuilder AddFoxLogin(this AuthenticationBuilder builder, Action<FoxLoginAuthenticationOptions> configure) =>
        builder.AddFoxLogin(FoxLoginDefaults.AuthenticationScheme, configure);

    /// <summary>Adds the Fox Login scheme under <paramref name="scheme"/>.</summary>
    public static AuthenticationBuilder AddFoxLogin(this AuthenticationBuilder builder, string scheme, Action<FoxLoginAuthenticationOptions> configure)
    {
        builder.Services.AddHttpContextAccessor();
        builder.Services.AddAuthorization();
        builder.Services.TryAddEnumerable(ServiceDescriptor.Singleton<IAuthorizationHandler, FoxLoginRequirementsHandler>());
        return builder.AddScheme<FoxLoginAuthenticationOptions, FoxLoginAuthenticationHandler>(scheme, configure);
    }

    /// <summary>
    /// Endpoints need a Fox Login user (401 otherwise) and meet <paramref name="configure"/>'s
    /// requirements (403 otherwise): <c>app.MapGet(...).RequireFoxLogin(p =&gt; p.RequireFoxLabel("role", "admin"))</c>.
    /// </summary>
    public static TBuilder RequireFoxLogin<TBuilder>(this TBuilder builder, Action<AuthorizationPolicyBuilder>? configure = null, string scheme = FoxLoginDefaults.AuthenticationScheme)
        where TBuilder : IEndpointConventionBuilder
    {
        var policy = new AuthorizationPolicyBuilder(scheme).RequireAuthenticatedUser();
        configure?.Invoke(policy);
        return builder.RequireAuthorization(policy.Build());
    }

    /// <summary>
    /// Middleware: requests that reach it need a valid Fox Login token, else the challenge answers
    /// 401. For a branch: <c>app.UseWhen(c =&gt; c.Request.Path.StartsWithSegments("/api"), b =&gt; b.UseFoxLoginRequired());</c>
    /// </summary>
    public static IApplicationBuilder UseFoxLoginRequired(this IApplicationBuilder app, string scheme = FoxLoginDefaults.AuthenticationScheme) =>
        app.Use(async (context, next) =>
        {
            var result = await context.AuthenticateAsync(scheme).ConfigureAwait(false);
            if (!result.Succeeded)
            {
                await context.ChallengeAsync(scheme).ConfigureAwait(false);
                return;
            }
            context.User = result.Principal;
            await next(context).ConfigureAwait(false);
        });
}
