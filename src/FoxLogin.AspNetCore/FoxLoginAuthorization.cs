using FoxLogin.Models;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;

namespace FoxLogin.AspNetCore;

/// <summary>The user must have the label <see cref="Label"/>, with one of <see cref="AnyOf"/> when given.</summary>
public sealed class FoxLoginLabelRequirement : IAuthorizationRequirement
{
    public FoxLoginLabelRequirement(string label, IEnumerable<string>? anyOf = null)
    {
        Label = label;
        AnyOf = anyOf?.ToArray() ?? Array.Empty<string>();
    }

    public string Label { get; }

    public IReadOnlyList<string> AnyOf { get; }
}

/// <summary>The user must have signed in (or passed a second factor) recently; else <c>403 step_up_required</c>.</summary>
public sealed class FoxLoginFreshAuthRequirement : IAuthorizationRequirement
{
    public FoxLoginFreshAuthRequirement(FreshAuthOptions options) => Options = options;

    public FreshAuthOptions Options { get; }
}

internal sealed class FoxLoginRequirementsHandler : IAuthorizationHandler
{
    private readonly IHttpContextAccessor _http;

    public FoxLoginRequirementsHandler(IHttpContextAccessor http) => _http = http;

    public Task HandleAsync(AuthorizationHandlerContext context)
    {
        var http = context.Resource as HttpContext ?? _http.HttpContext;
        var user = http?.GetFoxUser();
        foreach (var requirement in context.PendingRequirements.ToList())
        {
            switch (requirement)
            {
                case FoxLoginLabelRequirement label when user is not null:
                    if (HasLabel(user, label)) context.Succeed(label);
                    else context.Fail(new AuthorizationFailureReason(this, $"label {label.Label}"));
                    break;
                case FoxLoginFreshAuthRequirement fresh when user is not null:
                    try
                    {
                        FoxLoginTokenVerifier.RequireFreshAuth(user, fresh.Options);
                        context.Succeed(fresh);
                    }
                    catch (FoxLoginError e)
                    {
                        if (http is not null) http.Items[FoxLoginDefaults.ErrorItem] = e;
                        context.Fail(new AuthorizationFailureReason(this, e.Code));
                    }
                    break;
            }
        }
        return Task.CompletedTask;
    }

    private static bool HasLabel(SessionClaims user, FoxLoginLabelRequirement r) =>
        user.Labels.TryGetValue(r.Label, out var value) && (r.AnyOf.Count == 0 || r.AnyOf.Any(value.Contains));
}

/// <summary>Policy-builder helpers for Fox Login requirements.</summary>
public static class FoxLoginPolicyBuilderExtensions
{
    /// <summary>The user must have the label <paramref name="label"/>, with one of <paramref name="anyOf"/> when given.</summary>
    public static AuthorizationPolicyBuilder RequireFoxLabel(this AuthorizationPolicyBuilder builder, string label, params string[] anyOf) =>
        builder.AddRequirements(new FoxLoginLabelRequirement(label, anyOf));

    /// <summary>The user must have authenticated recently (<c>403 step_up_required</c> otherwise).</summary>
    public static AuthorizationPolicyBuilder RequireFreshFoxAuth(this AuthorizationPolicyBuilder builder, FreshAuthOptions options) =>
        builder.AddRequirements(new FoxLoginFreshAuthRequirement(options));
}
