using System;
using System.Collections.Generic;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace FoxLogin.Internal;

/// <summary>JSON request helper shared by the client and the management API.</summary>
internal static class JsonHttp
{
    private static readonly JsonSerializerOptions SerializerOptions = new()
    {
        PropertyNamingPolicy = null,
    };

    public static async Task<T?> SendAsync<T>(
        HttpClient httpClient,
        HttpMethod method,
        string url,
        IReadOnlyDictionary<string, string>? headers,
        object? body,
        CancellationToken cancellationToken)
    {
        using var request = new HttpRequestMessage(method, url);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        if (headers is not null)
        {
            foreach (var (key, value) in headers)
            {
                request.Headers.TryAddWithoutValidation(key, value);
            }
        }

        if (body is not null)
        {
            var json = JsonSerializer.Serialize(body, SerializerOptions);
            request.Content = new StringContent(json, Encoding.UTF8, "application/json");
        }

        HttpResponseMessage response;
        try
        {
            response = await httpClient.SendAsync(request, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception cause) when (cause is not OperationCanceledException)
        {
            throw new FoxLoginError(0, "network_error", $"Could not reach Fox Login: {cause.Message}", retryable: true);
        }

        using (response)
        {
            if ((int)response.StatusCode == 204)
            {
                return default;
            }

            var text = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
            JsonDocument? doc = null;
            if (!string.IsNullOrEmpty(text))
            {
                try
                {
                    doc = JsonDocument.Parse(text);
                }
                catch (JsonException)
                {
                    doc = null;
                }
            }

            if (!response.IsSuccessStatusCode)
            {
                throw BuildError(response, doc);
            }

            if (doc is null)
            {
                return default;
            }

            using (doc)
            {
                return doc.RootElement.Deserialize<T>(SerializerOptions);
            }
        }
    }

    private static FoxLoginError BuildError(HttpResponseMessage response, JsonDocument? doc)
    {
        var status = (int)response.StatusCode;
        string code = "http_error";
        string message = $"HTTP {status}";
        bool retryable = status == 429 || status >= 500;
        string? region = null;
        var details = new Dictionary<string, object?>();

        if (doc is not null &&
            doc.RootElement.ValueKind == JsonValueKind.Object &&
            doc.RootElement.TryGetProperty("error", out var error) &&
            error.ValueKind == JsonValueKind.Object)
        {
            if (error.TryGetProperty("code", out var codeEl) && codeEl.ValueKind == JsonValueKind.String)
            {
                code = codeEl.GetString() ?? code;
            }
            if (error.TryGetProperty("message", out var msgEl) && msgEl.ValueKind == JsonValueKind.String)
            {
                message = msgEl.GetString() ?? message;
            }
            if (error.TryGetProperty("retryable", out var retryEl) && retryEl.ValueKind is JsonValueKind.True or JsonValueKind.False)
            {
                retryable = retryEl.GetBoolean() || retryable;
            }
            if (error.TryGetProperty("region", out var regionEl) && regionEl.ValueKind == JsonValueKind.String)
            {
                region = regionEl.GetString();
            }
            if (error.TryGetProperty("details", out var detailsEl) && detailsEl.ValueKind == JsonValueKind.Object)
            {
                foreach (var prop in detailsEl.EnumerateObject())
                {
                    details[prop.Name] = ExtractValue(prop.Value);
                }
            }
        }

        int? retryAfter = null;
        if (response.Headers.TryGetValues("Retry-After", out var values))
        {
            foreach (var value in values)
            {
                if (int.TryParse(value, out var seconds))
                {
                    retryAfter = seconds;
                    break;
                }
            }
        }

        doc?.Dispose();
        return new FoxLoginError(status, code, message, retryable, retryAfter, region, details);
    }

    private static object? ExtractValue(JsonElement element) => element.ValueKind switch
    {
        JsonValueKind.String => element.GetString(),
        JsonValueKind.Number => element.TryGetInt64(out var l) ? l : element.GetDouble(),
        JsonValueKind.True => true,
        JsonValueKind.False => false,
        JsonValueKind.Null => null,
        _ => element.GetRawText(),
    };
}
