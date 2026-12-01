using Dapper;
using Microsoft.AspNetCore.Identity;
using Npgsql;
using SecureBank.Api.Domain;

namespace SecureBank.Api.Data;

/// <summary>
/// Demo və test məlumatları. YALNIZ Development/Testing mühitində işə düşür
/// (Program.cs-də mühit yoxlanılır). Production-da heç vaxt çağırılmır.
/// </summary>
public static class DemoData
{
    public static readonly Guid AliceId = Guid.Parse("10000000-0000-0000-0000-000000000001");
    public static readonly Guid BobId = Guid.Parse("10000000-0000-0000-0000-000000000002");
    public static readonly Guid AdminId = Guid.Parse("10000000-0000-0000-0000-000000000003");
    public static readonly Guid AuditorId = Guid.Parse("10000000-0000-0000-0000-000000000004");

    public static readonly Guid AliceAznAccountId = Guid.Parse("20000000-0000-0000-0000-000000000001");
    public static readonly Guid AliceUsdAccountId = Guid.Parse("20000000-0000-0000-0000-000000000002");
    public static readonly Guid BobAznAccountId = Guid.Parse("20000000-0000-0000-0000-000000000003");

    public const string AliceAznNumber = "AZ21SBNK00000000000000000001";
    public const string AliceUsdNumber = "AZ21SBNK00000000000000000002";
    public const string BobAznNumber = "AZ21SBNK00000000000000000003";

    // Demo parollar — yalnız lokal test mühiti üçün, README-də sənədləşdirilib.
    public const string AlicePassword = "Alice#Demo2026";
    public const string BobPassword = "Bob#Demo2026!";
    public const string AdminPassword = "Admin#Demo2026";
    public const string AuditorPassword = "Auditor#Demo2026";
}

public sealed class DataSeeder(NpgsqlDataSource dataSource, IPasswordHasher<User> hasher, ILogger<DataSeeder> logger)
{
    // PBKDF2 bahalı əməliyyatdır — test sıfırlamalarında təkrar hesablamamaq üçün keşlənir.
    private static readonly Dictionary<string, string> HashCache = new();
    private static readonly object CacheLock = new();

    private string Hash(string password)
    {
        lock (CacheLock)
        {
            if (!HashCache.TryGetValue(password, out var h))
            {
                h = hasher.HashPassword(new User(), password);
                HashCache[password] = h;
            }
            return h;
        }
    }

    public async Task SeedIfEmptyAsync(CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        var count = await conn.ExecuteScalarAsync<long>("SELECT count(*) FROM users");
        if (count > 0) return;
        await SeedAsync(conn, ct);
        logger.LogInformation("Demo data seeded");
    }

    /// <summary>Bütün cədvəlləri təmizləyib demo məlumatlarını yenidən yazır (yalnız testlər üçün).</summary>
    public async Task ResetAsync(CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await conn.ExecuteAsync("""
            TRUNCATE demo_vulnerable_transfers, audit_logs, idempotency_records, ledger_entries, transfers, accounts, users
            RESTART IDENTITY CASCADE
            """);
        await SeedAsync(conn, ct);
    }

    private async Task SeedAsync(NpgsqlConnection conn, CancellationToken ct)
    {
        await using var tx = await conn.BeginTransactionAsync(ct);

        var users = new[]
        {
            new { id = DemoData.AliceId, username = "alice", full_name = "Alice Məmmədova", hash = Hash(DemoData.AlicePassword), role = Roles.Customer },
            new { id = DemoData.BobId, username = "bob", full_name = "Bob Əliyev", hash = Hash(DemoData.BobPassword), role = Roles.Customer },
            new { id = DemoData.AdminId, username = "admin", full_name = "Bank Operatoru", hash = Hash(DemoData.AdminPassword), role = Roles.Admin },
            new { id = DemoData.AuditorId, username = "auditor", full_name = "Daxili Auditor", hash = Hash(DemoData.AuditorPassword), role = Roles.Auditor },
        };
        await conn.ExecuteAsync("""
            INSERT INTO users (id, username, full_name, password_hash, role)
            VALUES (@id, @username, @full_name, @hash, @role)
            """, users, tx);

        var accounts = new[]
        {
            new { id = DemoData.AliceAznAccountId, number = DemoData.AliceAznNumber, owner = DemoData.AliceId, currency = "AZN", balance = 100.00m },
            new { id = DemoData.AliceUsdAccountId, number = DemoData.AliceUsdNumber, owner = DemoData.AliceId, currency = "USD", balance = 50.00m },
            new { id = DemoData.BobAznAccountId, number = DemoData.BobAznNumber, owner = DemoData.BobId, currency = "AZN", balance = 50.00m },
        };
        await conn.ExecuteAsync("""
            INSERT INTO accounts (id, account_number, owner_id, currency, balance)
            VALUES (@id, @number, @owner, @currency, @balance)
            """, accounts, tx);

        // Açılış balansları ledger-də də əks olunur: balans = Σ kredit − Σ debit
        await conn.ExecuteAsync("""
            INSERT INTO ledger_entries (account_id, entry_type, amount, balance_after, description)
            VALUES (@id, 'Credit', @balance, @balance, 'Açılış balansı')
            """, accounts, tx);

        await tx.CommitAsync(ct);
    }
}
