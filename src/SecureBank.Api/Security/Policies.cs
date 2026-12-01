namespace SecureBank.Api.Security;

/// <summary>Siyasət əsaslı avtorizasiya (Policy-Based Authorization).</summary>
public static class AuthPolicies
{
    /// <summary>Yalnız müştərilər pul köçürə və hesablarını görə bilər.</summary>
    public const string Customer = "CustomerOnly";

    /// <summary>Audit jurnalını oxumaq: Admin və ya Auditor.</summary>
    public const string AuditReader = "AuditReader";

    /// <summary>Balansı artırmaq (kassa mədaxili): yalnız Admin.</summary>
    public const string Admin = "AdminOnly";
}

public static class RateLimitPolicies
{
    public const string Login = "login";
    public const string Transfers = "transfers";
}
