using System.Security.Cryptography;
using Dapper;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;
using Npgsql;
using SecureBank.Api.Domain;
using SecureBank.Api.Dtos;
using SecureBank.Api.Infrastructure;
using SecureBank.Api.Security;

namespace SecureBank.Api.Services;

public sealed class AuthService(
    NpgsqlDataSource dataSource,
    IPasswordHasher<User> hasher,
    ITokenService tokens,
    AuditService audit,
    IOptions<SecureBank.Api.Infrastructure.LockoutOptions> lockoutOptions,
    TimeProvider time,
    ILogger<AuthService> logger)
{
    private const string GenericLoginError = "İstifadəçi adı və ya parol yanlışdır.";
    private static string? _dummyHash;

    /// <summary>
    /// Qeydiyyat. Rol həmişə Customer təyin olunur — sorğudan rol qəbul edilmir (vertikal imtiyaz artımına qarşı).
    /// Yeni müştəriyə 0 balanslı AZN hesabı açılır; balansı yalnız Admin (kassa mədaxili) artıra bilər.
    /// </summary>
    public async Task<UserResponse> RegisterAsync(RegisterRequest req, string? ip, CancellationToken ct)
    {
        if (req.Password.Contains(req.Username, StringComparison.OrdinalIgnoreCase))
            throw new BadRequestException("weak_password", "Parol istifadəçi adını ehtiva etməməlidir.");

        var user = new User
        {
            Id = Guid.NewGuid(),
            Username = req.Username.Trim(),
            FullName = req.FullName.Trim(),
            Role = Roles.Customer,
        };
        user.PasswordHash = hasher.HashPassword(user, req.Password);

        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var tx = await conn.BeginTransactionAsync(ct);
        try
        {
            await conn.ExecuteAsync("""
                INSERT INTO users (id, username, full_name, password_hash, role)
                VALUES (@Id, @Username, @FullName, @PasswordHash, @Role)
                """, user, tx);
        }
        catch (PostgresException ex) when (ex.SqlState == PostgresErrorCodes.UniqueViolation)
        {
            throw new ConflictException("username_taken", "Bu istifadəçi adı artıq mövcuddur.");
        }

        await conn.ExecuteAsync("""
            INSERT INTO accounts (id, account_number, owner_id, currency, balance)
            VALUES (@id, @number, @owner, 'AZN', 0)
            """, new { id = Guid.NewGuid(), number = GenerateAccountNumber(), owner = user.Id }, tx);

        await audit.AppendAsync(conn, tx, new AuditEntry("USER_REGISTERED", true, user.Id, user.Username, "User", user.Id.ToString(), ip));
        await tx.CommitAsync(ct);

        return new UserResponse(user.Id, user.Username, user.FullName, user.Role);
    }

    /// <summary>
    /// Giriş. Brute-force müdafiəsi: N uğursuz cəhddən sonra hesab müvəqqəti bloklanır (+ IP üzrə rate limiting).
    /// İstifadəçi mövcud olmasa belə eyni xəta mesajı və təxminən eyni müddət (dummy hash) — user enumeration-a qarşı.
    /// </summary>
    public async Task<TokenResponse> LoginAsync(LoginRequest req, string? ip, CancellationToken ct)
    {
        var opt = lockoutOptions.Value;
        var now = time.GetUtcNow().UtcDateTime;

        await using var conn = await dataSource.OpenConnectionAsync(ct);
        var user = await conn.QuerySingleOrDefaultAsync<User>(
            "SELECT * FROM users WHERE lower(username) = lower(@u)", new { u = req.Username.Trim() });

        if (user is null)
        {
            // Mövcud olmayan istifadəçi üçün də hash yoxlaması aparılır — cavab vaxtından hesabın varlığı bilinməsin.
            _dummyHash ??= hasher.HashPassword(new User(), Convert.ToBase64String(RandomNumberGenerator.GetBytes(16)));
            hasher.VerifyHashedPassword(new User(), _dummyHash, req.Password);
            await audit.AppendStandaloneAsync(new AuditEntry("LOGIN_FAILED", false, null, Truncate(req.Username, 30), "User", null, ip,
                new { reason = "unknown_user" }), ct);
            throw new UnauthorizedException(GenericLoginError);
        }

        if (user.LockoutEnd is { } until && until > now)
        {
            await audit.AppendStandaloneAsync(new AuditEntry("LOGIN_BLOCKED", false, user.Id, user.Username, "User", user.Id.ToString(), ip,
                new { reason = "locked_out" }), ct);
            throw new UnauthorizedException(GenericLoginError);
        }

        var result = hasher.VerifyHashedPassword(user, user.PasswordHash, req.Password);
        if (result == PasswordVerificationResult.Failed)
        {
            // Atomar artırma — paralel cəhdlərdə sayğac itmir.
            var failed = await conn.ExecuteScalarAsync<int>("""
                UPDATE users
                SET failed_login_count = failed_login_count + 1,
                    lockout_end = CASE WHEN failed_login_count + 1 >= @max THEN @lockUntil ELSE lockout_end END
                WHERE id = @id
                RETURNING failed_login_count
                """, new { id = user.Id, max = opt.MaxFailedAttempts, lockUntil = now.AddMinutes(opt.LockoutMinutes) });

            if (failed >= opt.MaxFailedAttempts)
                logger.LogWarning("User {UserId} locked out after {Count} failed attempts", user.Id, failed);

            await audit.AppendStandaloneAsync(new AuditEntry("LOGIN_FAILED", false, user.Id, user.Username, "User", user.Id.ToString(), ip,
                new { reason = "bad_password", failedCount = failed }), ct);
            throw new UnauthorizedException(GenericLoginError);
        }

        if (result == PasswordVerificationResult.SuccessRehashNeeded)
        {
            await conn.ExecuteAsync("UPDATE users SET password_hash = @h WHERE id = @id",
                new { h = hasher.HashPassword(user, req.Password), id = user.Id });
        }

        await conn.ExecuteAsync("UPDATE users SET failed_login_count = 0, lockout_end = NULL WHERE id = @id", new { id = user.Id });
        await audit.AppendStandaloneAsync(new AuditEntry("LOGIN_SUCCESS", true, user.Id, user.Username, "User", user.Id.ToString(), ip), ct);

        var (token, expiresIn) = tokens.CreateAccessToken(user);
        return new TokenResponse(token, "Bearer", expiresIn);
    }

    public async Task<UserResponse> GetMeAsync(Guid userId, CancellationToken ct)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        var u = await conn.QuerySingleOrDefaultAsync<User>("SELECT * FROM users WHERE id = @id", new { id = userId })
                ?? throw new NotFoundException("İstifadəçi tapılmadı.");
        return new UserResponse(u.Id, u.Username, u.FullName, u.Role);
    }

    private static string GenerateAccountNumber()
    {
        // AZ + 2 nəzarət rəqəmi + bank kodu (SBNK) + 20 rəqəm = 28 simvol. Kriptoqrafik təsadüfi.
        var digits = string.Concat(Enumerable.Range(0, 20).Select(_ => RandomNumberGenerator.GetInt32(0, 10)));
        return $"AZ{RandomNumberGenerator.GetInt32(10, 100)}SBNK{digits}";
    }

    private static string Truncate(string s, int max) => s.Length <= max ? s : s[..max];
}
