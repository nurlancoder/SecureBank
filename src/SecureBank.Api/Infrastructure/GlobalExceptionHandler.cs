using System.Diagnostics;
using Microsoft.AspNetCore.Diagnostics;
using Microsoft.AspNetCore.Mvc;

namespace SecureBank.Api.Infrastructure;

/// <summary>
/// Təhlükəsiz xəta emalı: istifadəçiyə yalnız ümumi ProblemDetails (RFC 7807) qaytarılır,
/// texniki detallar (exception mesajı, stack trace, SQL) yalnız server jurnalına yazılır.
/// traceId vasitəsilə dəstək komandası xətanı jurnalda tapa bilir.
/// </summary>
public sealed class GlobalExceptionHandler(ILogger<GlobalExceptionHandler> logger) : IExceptionHandler
{
    public async ValueTask<bool> TryHandleAsync(HttpContext httpContext, Exception exception, CancellationToken ct)
    {
        var traceId = Activity.Current?.Id ?? httpContext.TraceIdentifier;
        ProblemDetails problem;

        switch (exception)
        {
            case AppException app:
                // Gözlənilən xəta — Warning səviyyəsində, həssas məlumatsız
                logger.LogWarning("Handled {ErrorCode} ({Status}) on {Method} {Path}. TraceId={TraceId}",
                    app.ErrorCode, app.StatusCode, httpContext.Request.Method, httpContext.Request.Path, traceId);
                problem = ProblemFactory.Create(app.StatusCode, app.Title, app.Message, app.ErrorCode);
                break;

            case BadHttpRequestException bad:
                logger.LogWarning("Bad HTTP request: {Status}. TraceId={TraceId}", bad.StatusCode, traceId);
                problem = ProblemFactory.Create(bad.StatusCode, "Yanlış sorğu", "Sorğu formatı və ya ölçüsü yolverilməzdir.", "bad_request");
                break;

            default:
                // Gözlənilməz xəta — tam detal YALNIZ server jurnalına
                logger.LogError(exception, "Unhandled exception on {Method} {Path}. TraceId={TraceId}",
                    httpContext.Request.Method, httpContext.Request.Path, traceId);
                problem = ProblemFactory.Create(StatusCodes.Status500InternalServerError,
                    "Daxili server xətası",
                    "Sorğunu emal edərkən gözlənilməz xəta baş verdi. Problem təkrarlanarsa, traceId ilə dəstəyə müraciət edin.",
                    "internal_error");
                break;
        }

        problem.Extensions["traceId"] = traceId;
        httpContext.Response.StatusCode = problem.Status ?? 500;
        httpContext.Response.ContentType = "application/problem+json";
        await httpContext.Response.WriteAsJsonAsync(problem, (System.Text.Json.JsonSerializerOptions?)null, "application/problem+json", ct);
        return true;
    }
}

public static class ProblemFactory
{
    public static ProblemDetails Create(int status, string title, string detail, string errorCode)
    {
        var problem = new ProblemDetails
        {
            Status = status,
            Title = title,
            Detail = detail,
            Type = $"https://httpstatuses.io/{status}",
        };
        problem.Extensions["errorCode"] = errorCode;
        return problem;
    }
}
