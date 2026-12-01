using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using SecureBank.Api.Dtos;
using SecureBank.Api.Security;
using SecureBank.Api.Services;

namespace SecureBank.Api.Controllers;

/// <summary>Autentifikasiya: qeydiyyat, giriş (JWT), cari istifadəçi.</summary>
[Route("api/auth")]
[Tags("1. Autentifikasiya")]
public sealed class AuthController(AuthService auth) : ApiControllerBase
{
    /// <summary>Yeni müştəri qeydiyyatı (rol həmişə Customer; 0 AZN balanslı hesab açılır).</summary>
    /// <response code="201">İstifadəçi yaradıldı</response>
    /// <response code="400">Validasiya xətası və ya naməlum sahə (məs. "role")</response>
    /// <response code="409">İstifadəçi adı artıq mövcuddur</response>
    [HttpPost("register")]
    [AllowAnonymous]
    [EnableRateLimiting(RateLimitPolicies.Login)]
    [ProducesResponseType<UserResponse>(StatusCodes.Status201Created)]
    [ProducesResponseType<ValidationProblemDetails>(StatusCodes.Status400BadRequest)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status409Conflict)]
    public async Task<IActionResult> Register(RegisterRequest request, CancellationToken ct)
    {
        var user = await auth.RegisterAsync(request, ClientIp, ct);
        return StatusCode(StatusCodes.Status201Created, user);
    }

    /// <summary>Giriş — 15 dəqiqəlik JWT access token qaytarır.</summary>
    /// <remarks>Demo istifadəçilər: alice / Alice#Demo2026, bob / Bob#Demo2026!, admin / Admin#Demo2026, auditor / Auditor#Demo2026</remarks>
    /// <response code="200">Uğurlu giriş</response>
    /// <response code="401">İstifadəçi adı və ya parol yanlışdır (və ya hesab müvəqqəti bloklanıb)</response>
    /// <response code="429">Çox sayda cəhd (rate limit)</response>
    [HttpPost("login")]
    [AllowAnonymous]
    [EnableRateLimiting(RateLimitPolicies.Login)]
    [ProducesResponseType<TokenResponse>(StatusCodes.Status200OK)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status401Unauthorized)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status429TooManyRequests)]
    public async Task<ActionResult<TokenResponse>> Login(LoginRequest request, CancellationToken ct) =>
        Ok(await auth.LoginAsync(request, ClientIp, ct));

    /// <summary>Cari istifadəçinin məlumatları (token-dən).</summary>
    [HttpGet("me")]
    [Authorize]
    [ProducesResponseType<UserResponse>(StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    public async Task<ActionResult<UserResponse>> Me(CancellationToken ct) =>
        Ok(await auth.GetMeAsync(User.GetUserId(), ct));
}
