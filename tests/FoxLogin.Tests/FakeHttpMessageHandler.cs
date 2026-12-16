using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace FoxLogin.Tests;

public sealed record CapturedRequest(string Method, Uri Uri, IReadOnlyDictionary<string, string> Headers, string Body);

public sealed record FakeResponse(HttpStatusCode Status, object? Body = null, IReadOnlyDictionary<string, string>? Headers = null);

/// <summary>
/// A fake <see cref="HttpMessageHandler"/> that serves canned responses by request path and
/// records every request made through it, for tests that don't want a real network call.
/// A route is a path, or a full URL without the query (which wins over the path).
/// </summary>
public sealed class FakeHttpMessageHandler : HttpMessageHandler
{
    private readonly Dictionary<string, Func<CapturedRequest, FakeResponse>> _routes = new();
    public List<CapturedRequest> Requests { get; } = new();

    /// <summary>
    /// Reads of the discovery document (<c>/.well-known/foxlogin-configuration</c>). Kept out of
    /// <see cref="Requests"/> so tests that count or list the API calls see only those; a test
    /// can still serve the document with <see cref="On(string, FakeResponse)"/>.
    /// </summary>
    public List<CapturedRequest> DiscoveryRequests { get; } = new();

    public FakeHttpMessageHandler On(string path, FakeResponse response) =>
        On(path, _ => response);

    public FakeHttpMessageHandler On(string path, Func<CapturedRequest, FakeResponse> handler)
    {
        _routes[path] = handler;
        return this;
    }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var body = request.Content is null ? "" : await request.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
        var headers = new Dictionary<string, string>();
        foreach (var header in request.Headers)
        {
            headers[header.Key] = string.Join(",", header.Value);
        }

        var captured = new CapturedRequest(request.Method.Method, request.RequestUri!, headers, body);
        if (request.RequestUri!.AbsolutePath == "/.well-known/foxlogin-configuration") DiscoveryRequests.Add(captured);
        else Requests.Add(captured);

        // A route is a path ("/v1/client/sign_in") or, to tell regions apart, a full URL
        // without the query ("https://tr.auth.foxlogin.app/v1/client/sign_in"), which wins.
        if (!_routes.TryGetValue(request.RequestUri!.GetLeftPart(UriPartial.Path), out var handler)
            && !_routes.TryGetValue(request.RequestUri!.AbsolutePath, out handler))
        {
            return new HttpResponseMessage(HttpStatusCode.NotFound)
            {
                Content = new StringContent("""{"error":{"code":"not_found","message":"nope"}}""", Encoding.UTF8, "application/json"),
            };
        }

        var fake = handler(captured);
        var response = new HttpResponseMessage(fake.Status);
        if (fake.Body is not null)
        {
            response.Content = new StringContent(JsonSerializer.Serialize(fake.Body), Encoding.UTF8, "application/json");
        }
        if (fake.Headers is not null)
        {
            foreach (var (key, value) in fake.Headers)
            {
                response.Headers.TryAddWithoutValidation(key, value);
            }
        }
        return response;
    }

    public HttpClient ToHttpClient() => new(this);
}
