using Dapper;
using Npgsql;
using SecureBank.Api.Dtos;
using SecureBank.Api.Infrastructure;

namespace SecureBank.Api.Services;

/// <summary>
/// Hesablar və əməliyyat tarixçəsi. Hər sorğuda resurs əsaslı avtorizasiya:
/// "WHERE id = @id AND owner_id = @userId" — başqasının hesabı "tapılmadı" (404) kimi görünür,
/// beləliklə hesabın mövcudluğu da ifşa olunmur (IDOR müdafiəsi).
/// </summary>
public sealed class AccountService(NpgsqlDataSource dataSource)
{
    public async Task<IReadOnlyList<AccountResponse>> GetMyAccountsAsync(Guid userId, CancellationToken ct)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        var rows = await conn.QueryAsync<AccountResponse>("""
            SELECT id, account_number, currency, balance, status, daily_limit
            FROM accounts WHERE owner_id = @userId ORDER BY created_at, account_number
            """, new { userId });
        return rows.ToList();
    }

    public async Task<AccountResponse> GetMyAccountAsync(Guid userId, Guid accountId, CancellationToken ct)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        return await conn.QuerySingleOrDefaultAsync<AccountResponse>("""
                   SELECT id, account_number, currency, balance, status, daily_limit
                   FROM accounts WHERE id = @accountId AND owner_id = @userId
                   """, new { accountId, userId })
               ?? throw new NotFoundException("Hesab tapılmadı.");
    }

    /// <summary>
    /// Əməliyyat tarixçəsi + mətn axtarışı. Axtarış mətni HEÇ VAXT SQL-ə birləşdirilmir —
    /// parametr kimi ötürülür (@pattern), LIKE xüsusi simvolları (% _ \) da escape edilir.
    /// </summary>
    public async Task<PagedResponse<LedgerEntryResponse>> GetTransactionsAsync(
        Guid userId, Guid accountId, string? search, int page, int pageSize, CancellationToken ct)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);

        var owns = await conn.ExecuteScalarAsync<bool>(
            "SELECT EXISTS (SELECT 1 FROM accounts WHERE id = @accountId AND owner_id = @userId)", new { accountId, userId });
        if (!owns) throw new NotFoundException("Hesab tapılmadı.");

        var pattern = string.IsNullOrWhiteSpace(search) ? null : "%" + EscapeLike(search.Trim()) + "%";
        var args = new { accountId, pattern, take = pageSize, skip = (page - 1) * pageSize };

        const string where = "WHERE account_id = @accountId AND (@pattern::text IS NULL OR description ILIKE @pattern ESCAPE '\\')";
        var total = await conn.ExecuteScalarAsync<long>($"SELECT count(*) FROM ledger_entries {where}", args);
        var items = await conn.QueryAsync<LedgerEntryResponse>($"""
            SELECT id, transfer_id, entry_type, amount, balance_after, description, created_at
            FROM ledger_entries {where}
            ORDER BY id DESC LIMIT @take OFFSET @skip
            """, args);

        return new(items.ToList(), page, pageSize, total);
    }

    private static string EscapeLike(string s) =>
        s.Replace("\\", "\\\\").Replace("%", "\\%").Replace("_", "\\_");
}
