using System.ComponentModel.DataAnnotations;

namespace SecureBank.Api.Dtos;

// ============================================================================
// DTO-lar: API yalnız bu sahələri qəbul edir. JSON-da əlavə (naməlum) sahə olarsa,
// sorğu 400 ilə rədd edilir (UnmappedMemberHandling.Disallow) — Mass Assignment-ə qarşı.
// Daxili sahələr (role, balance, ownerId, status) heç bir giriş DTO-sunda yoxdur.
// Məbləğ limitləri InvariantCulture ilə oxunur: az-Latn-AZ kimi onluq vergüllü
// regional parametrlərdə "0.01" sətri düzgün çevrilsin (əks halda validasiya 500 verir).
// ============================================================================

// ---------- Auth ----------
public sealed class RegisterRequest
{
    /// <example>leyla</example>
    [Required, RegularExpression("^[a-zA-Z0-9_.-]{3,30}$", ErrorMessage = "İstifadəçi adı 3–30 simvol: hərf, rəqəm, _ . -")]
    public string Username { get; init; } = "";

    /// <example>Leyla Həsənova</example>
    [Required, StringLength(100, MinimumLength = 2)]
    public string FullName { get; init; } = "";

    /// <example>Leyla#Secure2026</example>
    [Required, StrongPassword]
    public string Password { get; init; } = "";
}

public sealed class LoginRequest
{
    /// <example>alice</example>
    [Required, StringLength(30, MinimumLength = 1)]
    public string Username { get; init; } = "";

    /// <example>Alice#Demo2026</example>
    [Required, StringLength(128, MinimumLength = 1)]
    public string Password { get; init; } = "";
}

public sealed record TokenResponse(string AccessToken, string TokenType, int ExpiresInSeconds);

public sealed record UserResponse(Guid Id, string Username, string FullName, string Role);

// ---------- Accounts ----------
public sealed record AccountResponse(
    Guid Id, string AccountNumber, string Currency, decimal Balance, string Status, decimal DailyLimit);

public sealed record LedgerEntryResponse(
    long Id, Guid? TransferId, string EntryType, decimal Amount, decimal BalanceAfter, string? Description, DateTime CreatedAt);

public sealed record PagedResponse<T>(IReadOnlyList<T> Items, int Page, int PageSize, long TotalCount);

// ---------- Transfers ----------
public sealed class CreateTransferRequest
{
    /// <summary>Göndərənin hesabı — mütləq cari istifadəçiyə məxsus olmalıdır (server yoxlayır).</summary>
    /// <example>20000000-0000-0000-0000-000000000001</example>
    [NotEmptyGuid]
    public Guid FromAccountId { get; init; }

    /// <summary>Alıcının hesab nömrəsi (IBAN formatı).</summary>
    /// <example>AZ21SBNK00000000000000000003</example>
    [Required, RegularExpression("^AZ[0-9]{2}[A-Z]{4}[0-9A-Z]{20}$", ErrorMessage = "Hesab nömrəsi AZ IBAN formatında olmalıdır.")]
    public string ToAccountNumber { get; init; } = "";

    /// <summary>Məbləğ: 0.01 – 10 000, ən çox 2 onluq rəqəm. Limit serverdə də yoxlanılır.</summary>
    /// <example>80.00</example>
    [Range(typeof(decimal), "0.01", "1000000", ParseLimitsInInvariantCulture = true, ConvertValueInInvariantCulture = true), MaxDecimalPlaces(2)]
    public decimal Amount { get; init; }

    /// <example>AZN</example>
    [Required, RegularExpression("^(AZN|USD|EUR)$")]
    public string Currency { get; init; } = "";

    /// <example>Kirayə haqqı</example>
    [StringLength(140)]
    public string? Description { get; init; }
}

public sealed record TransferResponse(
    Guid Id, Guid FromAccountId, string ToAccountNumber, decimal Amount, string Currency,
    string? Description, string Status, decimal FromBalanceAfter, DateTime CreatedAt);

public sealed record TransferDetailsResponse(
    Guid Id, string FromAccountNumber, string ToAccountNumber, decimal Amount, string Currency,
    string? Description, string Status, DateTime CreatedAt);

// ---------- Admin ----------
public sealed class DepositRequest
{
    /// <example>250.00</example>
    [Range(typeof(decimal), "0.01", "1000000", ParseLimitsInInvariantCulture = true, ConvertValueInInvariantCulture = true), MaxDecimalPlaces(2)]
    public decimal Amount { get; init; }

    /// <example>Kassada nağd mədaxil</example>
    [Required, StringLength(140, MinimumLength = 3)]
    public string Description { get; init; } = "";
}

public sealed record DepositResponse(Guid AccountId, decimal Amount, decimal BalanceAfter, long LedgerEntryId);

public sealed record AuditLogResponse(
    long Id, DateTime OccurredAt, Guid? UserId, string? Username, string Action, string? EntityType,
    string? EntityId, string? IpAddress, bool Success, string? Details);

public sealed record AuditVerificationResponse(bool IsValid, long CheckedEntries, long? FirstInvalidEntryId, string Message);

// ---------- Vulnerable demo ----------
public sealed class VulnerableTransferRequest
{
    public Guid FromAccountId { get; init; }
    public string ToAccountNumber { get; init; } = "";
    public decimal Amount { get; init; }
    public string? Description { get; init; }
}
