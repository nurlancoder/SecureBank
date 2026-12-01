namespace SecureBank.Api.Security;

/// <summary>
/// HTTP təhlükəsizlik başlıqları. API cavablarının brauzerdə keşlənməsinin,
/// MIME sniffing-in və iframe-ə yerləşdirilməsinin (clickjacking) qarşısını alır.
/// </summary>
public sealed class SecurityHeadersMiddleware(RequestDelegate next)
{
    public Task InvokeAsync(HttpContext context)
    {
        context.Response.OnStarting(() =>
        {
            var h = context.Response.Headers;
            h["X-Content-Type-Options"] = "nosniff";
            h["X-Frame-Options"] = "DENY";
            h["Referrer-Policy"] = "no-referrer";
            h["Permissions-Policy"] = "geolocation=(), camera=(), microphone=()";
            h.Remove("Server");
            h.Remove("X-Powered-By");

            // Swagger UI skript tələb edir; API cavabları isə heç bir aktiv məzmun tələb etmir.
            if (!context.Request.Path.StartsWithSegments("/swagger"))
            {
                h["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'";
                h["Cache-Control"] = "no-store";
                h["Pragma"] = "no-cache";
            }
            return Task.CompletedTask;
        });
        return next(context);
    }
}

/// <summary>Hər sorğu üçün qısa, həssas məlumatsız jurnal yazısı (gövdə, token, parol yazılmır).</summary>
public sealed class RequestLoggingMiddleware(RequestDelegate next, ILogger<RequestLoggingMiddleware> logger)
{
    public async Task InvokeAsync(HttpContext context)
    {
        var started = System.Diagnostics.Stopwatch.GetTimestamp();
        try
        {
            await next(context);
        }
        finally
        {
            var elapsed = System.Diagnostics.Stopwatch.GetElapsedTime(started).TotalMilliseconds;
            var userId = context.User.FindFirst("sub")?.Value ?? "anonymous";
            // Diqqət: QueryString və Authorization başlığı qəsdən jurnala yazılmır.
            logger.LogInformation("HTTP {Method} {Path} -> {Status} in {Elapsed:0} ms (user={UserId}, trace={TraceId})",
                context.Request.Method, context.Request.Path, context.Response.StatusCode, elapsed, userId, context.TraceIdentifier);
        }
    }
}
