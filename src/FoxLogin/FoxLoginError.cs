using System;
using System.Collections.Generic;

namespace FoxLogin;

/// <summary>
/// Every failed call throws this. <see cref="Code"/> is stable and meant for programs;
/// <see cref="Exception.Message"/> is for people.
/// </summary>
public sealed class FoxLoginError : Exception
{
    public int Status { get; }
    public string Code { get; }
    public bool Retryable { get; }
    public int? RetryAfter { get; }
    public string? Region { get; }
    public IReadOnlyDictionary<string, object?> Details { get; }

    public FoxLoginError(
        int status,
        string code,
        string message,
        bool retryable = false,
        int? retryAfter = null,
        string? region = null,
        IReadOnlyDictionary<string, object?>? details = null)
        : base(message)
    {
        Status = status;
        Code = code;
        Retryable = retryable;
        RetryAfter = retryAfter;
        Region = region;
        Details = details ?? new Dictionary<string, object?>();
    }
}
