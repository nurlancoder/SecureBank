namespace SecureBank.Api.Domain;

/// <summary>Sistemdəki rollar (minimal imtiyaz prinsipi).</summary>
public static class Roles
{
    public const string Customer = "Customer";
    public const string Admin = "Admin";
    public const string Auditor = "Auditor";
}

public static class AccountStatus
{
    public const string Active = "Active";
    public const string Frozen = "Frozen";
    public const string Closed = "Closed";
}

public sealed class User
{
    public Guid Id { get; set; }
    public string Username { get; set; } = "";
    public string FullName { get; set; } = "";
    public string PasswordHash { get; set; } = "";
    public string Role { get; set; } = Roles.Customer;
    public int FailedLoginCount { get; set; }
    public DateTime? LockoutEnd { get; set; }
    public DateTime CreatedAt { get; set; }
}

public sealed class Account
{
    public Guid Id { get; set; }
    public string AccountNumber { get; set; } = "";
    public Guid OwnerId { get; set; }
    public string Currency { get; set; } = "AZN";
    public decimal Balance { get; set; }
    public string Status { get; set; } = AccountStatus.Active;
    public decimal DailyLimit { get; set; }
    public long Version { get; set; }
    public DateTime CreatedAt { get; set; }
}

public sealed class Transfer
{
    public Guid Id { get; set; }
    public Guid FromAccountId { get; set; }
    public Guid ToAccountId { get; set; }
    public decimal Amount { get; set; }
    public string Currency { get; set; } = "AZN";
    public string? Description { get; set; }
    public string Status { get; set; } = "Completed";
    public Guid InitiatedBy { get; set; }
    public string? IdempotencyKey { get; set; }
    public DateTime CreatedAt { get; set; }
}

public sealed class LedgerEntry
{
    public long Id { get; set; }
    public Guid AccountId { get; set; }
    public Guid? TransferId { get; set; }
    public string EntryType { get; set; } = "";
    public decimal Amount { get; set; }
    public decimal BalanceAfter { get; set; }
    public string? Description { get; set; }
    public DateTime CreatedAt { get; set; }
}

public sealed class IdempotencyRecord
{
    public Guid UserId { get; set; }
    public string IdemKey { get; set; } = "";
    public string Endpoint { get; set; } = "";
    public string RequestHash { get; set; } = "";
    public int? ResponseStatus { get; set; }
    public string? ResponseBody { get; set; }
    public Guid? ResourceId { get; set; }
}

public sealed class AuditLog
{
    public long Id { get; set; }
    public DateTime OccurredAt { get; set; }
    public Guid? UserId { get; set; }
    public string? Username { get; set; }
    public string Action { get; set; } = "";
    public string? EntityType { get; set; }
    public string? EntityId { get; set; }
    public string? IpAddress { get; set; }
    public bool Success { get; set; }
    public string? Details { get; set; }
    public string PrevHash { get; set; } = "";
    public string Hash { get; set; } = "";
}
