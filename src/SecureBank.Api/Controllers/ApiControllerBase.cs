using Microsoft.AspNetCore.Mvc;
using SecureBank.Api.Services;

namespace SecureBank.Api.Controllers;

[ApiController]
[Produces("application/json")]
public abstract class ApiControllerBase : ControllerBase
{
    protected string? ClientIp => HttpContext.Connection.RemoteIpAddress?.ToString();

    /// <summary>Idempotent nəticəni HTTP cavabına çevirir. Təkrar cavabda "Idempotent-Replayed: true" başlığı əlavə olunur.</summary>
    protected IActionResult FromIdempotent(IdempotentResult result, string? locationTemplate = null)
    {
        if (result.Replayed)
            Response.Headers["Idempotent-Replayed"] = "true";
        if (result.StatusCode == StatusCodes.Status201Created && locationTemplate is not null && result.ResourceId is { } id)
            Response.Headers.Location = string.Format(locationTemplate, id);

        return new ContentResult
        {
            StatusCode = result.StatusCode,
            Content = result.Body,
            ContentType = result.StatusCode >= 400 ? "application/problem+json" : "application/json",
        };
    }
}
