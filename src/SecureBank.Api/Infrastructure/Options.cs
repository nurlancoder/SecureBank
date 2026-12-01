using System.ComponentModel.DataAnnotations;

namespace SecureBank.Api.Infrastructure;

/// <summary>JWT parametrləri. SigningKey heç vaxt appsettings.json-da saxlanılmır (user-secrets / mühit dəyişəni).</summary>
public sealed class JwtOptions
{
    public const string Section = "Jwt";

    [Required] public string Issuer { get; set; } = "";
    [Required] public string Audience { get; set; } = "";

    /// <summary>HMAC-SHA256 açarı, ən azı 32 simvol (256 bit).</summary>
    [Required, MinLength(32)] public string SigningKey { get; set; } = "";

    [Range(1, 60)] public int AccessTokenMinutes { get; set; } = 15;
}

/// <summary>Audit jurnalının HMAC açarı — verilənlər bazasından ayrı saxlanılır.</summary>
public sealed class AuditOptions
{
    public const string Section = "Audit";

    [Required, MinLength(32)] public string HmacKey { get; set; } = "";
}

/// <summary>Köçürmə limitləri — server tərəfində tətbiq olunan biznes qaydaları.</summary>
public sealed class TransferOptions
{
    public const string Section = "Transfers";

    [Range(0.01, 1_000_000)] public decimal MinAmount { get; set; } = 0.01m;
    [Range(0.01, 1_000_000)] public decimal MaxAmountPerTransfer { get; set; } = 10_000m;
}

public sealed class RateLimitOptions
{
    public const string Section = "RateLimiting";

    [Range(1, 100_000)] public int LoginPermitLimit { get; set; } = 5;
    [Range(1, 3600)] public int LoginWindowSeconds { get; set; } = 60;
    [Range(1, 100_000)] public int TransferPermitLimit { get; set; } = 20;
    [Range(1, 3600)] public int TransferWindowSeconds { get; set; } = 60;
    [Range(1, 100_000)] public int GlobalPermitLimit { get; set; } = 300;
}

public sealed class LockoutOptions
{
    public const string Section = "Lockout";

    [Range(1, 20)] public int MaxFailedAttempts { get; set; } = 5;
    [Range(1, 1440)] public int LockoutMinutes { get; set; } = 15;
}

/// <summary>
/// Dərs məqsədli "zəif" endpoint-lər. YALNIZ Development/Testing mühitində və açıq şəkildə
/// aktivləşdirildikdə işləyir. Production-da həmişə 404 qaytarır.
/// </summary>
public sealed class DemoOptions
{
    public const string Section = "DemoMode";

    public bool EnableVulnerableEndpoints { get; set; }
    public bool SeedDemoData { get; set; }

    /// <summary>Zəif endpoint-də oxuma ilə yazma arasındakı süni gecikmə (race pəncərəsini göstərmək üçün).</summary>
    [Range(0, 5000)] public int VulnerableDelayMs { get; set; } = 300;
}
