using System.Security.Claims;
using System.Text;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using SecureBank.Api.Domain;
using SecureBank.Api.Infrastructure;

namespace SecureBank.Api.Security;

public interface ITokenService
{
    (string Token, int ExpiresInSeconds) CreateAccessToken(User user);
}

/// <summary>
/// Qısaömürlü (15 dəq) JWT access token yaradır. İmza: HMAC-SHA256.
/// Token-də yalnız minimal məlumat var: sub, unique_name, role, jti — parol, balans və s. yoxdur.
/// </summary>
public sealed class TokenService(IOptions<JwtOptions> options, TimeProvider time) : ITokenService
{
    private readonly JwtOptions _opt = options.Value;

    public (string Token, int ExpiresInSeconds) CreateAccessToken(User user)
    {
        var now = time.GetUtcNow().UtcDateTime;
        var expires = now.AddMinutes(_opt.AccessTokenMinutes);
        var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(_opt.SigningKey));

        var descriptor = new SecurityTokenDescriptor
        {
            Issuer = _opt.Issuer,
            Audience = _opt.Audience,
            IssuedAt = now,
            NotBefore = now,
            Expires = expires,
            SigningCredentials = new SigningCredentials(key, SecurityAlgorithms.HmacSha256),
            Subject = new ClaimsIdentity(new[]
            {
                new Claim(JwtRegisteredClaimNames.Sub, user.Id.ToString()),
                new Claim(JwtRegisteredClaimNames.UniqueName, user.Username),
                new Claim("role", user.Role),
                new Claim(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString("N")),
            }),
        };

        var token = new JsonWebTokenHandler().CreateToken(descriptor);
        return (token, _opt.AccessTokenMinutes * 60);
    }
}

public static class ClaimsPrincipalExtensions
{
    /// <summary>
    /// İstifadəçi kimliyi YALNIZ imzalanmış JWT-dən götürülür — heç vaxt sorğu gövdəsindən və ya URL-dən.
    /// </summary>
    public static Guid GetUserId(this ClaimsPrincipal user)
    {
        var sub = user.FindFirstValue(JwtRegisteredClaimNames.Sub);
        return Guid.TryParse(sub, out var id) ? id : throw new UnauthorizedException("Token-də istifadəçi identifikatoru yoxdur.");
    }

    public static string GetUsername(this ClaimsPrincipal user) =>
        user.FindFirstValue(JwtRegisteredClaimNames.UniqueName) ?? "unknown";
}
