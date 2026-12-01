using Dapper;
using Microsoft.Extensions.Options;
using Npgsql;
using SecureBank.Api.Domain;
using SecureBank.Api.Dtos;
using SecureBank.Api.Infrastructure;

namespace SecureBank.Api.Services;

/// <summary>
/// Pul köçürmələrinin təhlükəsiz icrası.
///
/// Race Condition / TOCTOU müdafiəsi:
///   • Hər iki hesab tranzaksiya daxilində "SELECT … FOR UPDATE" ilə kilidlənir.
///     Kilidlər həmişə id sırası ilə alınır — qarşılıqlı köçürmələrdə deadlock yaranmır.
///   • Balans yoxlaması (check) və silinməsi (use) eyni kilid altında baş verir — arada heç kim balansı dəyişə bilməz.
///   • Balans "balance = balance - @amount WHERE balance >= @amount" atomar UPDATE ilə dəyişir
///     (oxu-hesabla-yaz yox), bazada isə CHECK (balance >= 0) son müdafiə xəttidir.
///   • Köçürmə, iki ledger yazısı, audit və idempotency qeydi — hamısı BİR tranzaksiyadadır (atomar).
/// </summary>
public sealed class TransferService(
    NpgsqlDataSource dataSource,
    IdempotencyExecutor idempotency,
    AuditService audit,
    IOptions<TransferOptions> options,
    TimeProvider time)
{
    public const string TransferEndpoint = "POST /api/transfers";
    private readonly TransferOptions _opt = options.Value;

    public Task<IdempotentResult> CreateTransferAsync(
        Guid userId, string username, string? ip, string idempotencyKey, CreateTransferRequest req, CancellationToken ct)
    {
        var toNumber = req.ToAccountNumber.Trim().ToUpperInvariant();
        var description = string.IsNullOrWhiteSpace(req.Description) ? null : req.Description.Trim();

        // Sorğunun kanonik forması — eyni açarla FƏRQLİ sorğu göndərilməsini aşkarlamaq üçün.
        var requestHash = HashUtil.Sha256Hex(string.Join('|',
            req.FromAccountId.ToString("D"), toNumber, HashUtil.Money(req.Amount), req.Currency, description ?? ""));

        return idempotency.ExecuteAsync(userId, username, ip, idempotencyKey, TransferEndpoint, requestHash,
            (conn, tx) => ExecuteTransferAsync(conn, tx, userId, username, ip, idempotencyKey, req, toNumber, description),
            ct);
    }

    private async Task<OperationOutcome> ExecuteTransferAsync(
        NpgsqlConnection conn, NpgsqlTransaction tx, Guid userId, string username, string? ip,
        string idempotencyKey, CreateTransferRequest req, string toNumber, string? description)
    {
        var amount = req.Amount;

        async Task<OperationOutcome> Reject(int status, string code, string detail, Guid? fromId = null)
        {
            await audit.AppendAsync(conn, tx, new AuditEntry("TRANSFER_REJECTED", false, userId, username, "Account",
                (fromId ?? req.FromAccountId).ToString(), ip,
                new { reason = code, amount = HashUtil.Money(amount), currency = req.Currency, toAccount = toNumber }));
            return OperationOutcome.Fail(status, code, detail);
        }

        // --- 1. Resurs əsaslı avtorizasiya (IDOR): göndərən hesab cari istifadəçiyə məxsus olmalıdır ---
        var fromOwned = await conn.ExecuteScalarAsync<bool>(
            "SELECT EXISTS (SELECT 1 FROM accounts WHERE id = @id AND owner_id = @userId)",
            new { id = req.FromAccountId, userId }, tx);
        if (!fromOwned)
            return await Reject(404, "account_not_found", "Göndərən hesab tapılmadı.");

        var toId = await conn.ExecuteScalarAsync<Guid?>(
            "SELECT id FROM accounts WHERE account_number = @toNumber", new { toNumber }, tx);
        if (toId is null)
            return await Reject(404, "recipient_not_found", "Alıcı hesab tapılmadı.");
        if (toId == req.FromAccountId)
            return await Reject(422, "same_account", "Hesabdan eyni hesaba köçürmə edilə bilməz.");

        // --- 2. Hər iki hesabı deterministik sıra ilə kilidləyirik (deadlock-un qarşısı) ---
        var locked = (await conn.QueryAsync<Account>(
                "SELECT * FROM accounts WHERE id = ANY(@ids) ORDER BY id FOR UPDATE",
                new { ids = new[] { req.FromAccountId, toId.Value } }, tx))
            .ToDictionary(a => a.Id);
        var from = locked[req.FromAccountId];
        var to = locked[toId.Value];

        // --- 3. Server tərəfində biznes qaydaları (kilid altında, təzə məlumatla) ---
        if (from.Status != AccountStatus.Active || to.Status != AccountStatus.Active)
            return await Reject(422, "account_inactive", "Hesablardan biri aktiv deyil.");

        if (req.Currency != from.Currency || to.Currency != from.Currency)
            return await Reject(422, "currency_mismatch", "Valyuta hər iki hesabın valyutası ilə eyni olmalıdır.");

        if (amount < _opt.MinAmount || amount > _opt.MaxAmountPerTransfer)
            return await Reject(422, "amount_out_of_range",
                $"Bir köçürmənin məbləği {HashUtil.Money(_opt.MinAmount)} – {HashUtil.Money(_opt.MaxAmountPerTransfer)} aralığında olmalıdır.");

        var spentToday = await conn.ExecuteScalarAsync<decimal>("""
            SELECT COALESCE(SUM(amount), 0) FROM ledger_entries
            WHERE account_id = @id AND entry_type = 'Debit' AND created_at >= @dayStart
            """, new { id = from.Id, dayStart = BakuDayStartUtc() }, tx);
        if (spentToday + amount > from.DailyLimit)
            return await Reject(422, "daily_limit_exceeded",
                $"Gündəlik limit aşılır. Bu gün istifadə olunub: {HashUtil.Money(spentToday)}, limit: {HashUtil.Money(from.DailyLimit)}.");

        if (from.Balance < amount)
            return await Reject(422, "insufficient_funds", "Hesabda kifayət qədər vəsait yoxdur.");

        // --- 4. Atomar dəyişikliklər ---
        var fromAfter = await conn.ExecuteScalarAsync<decimal?>("""
            UPDATE accounts SET balance = balance - @amount, version = version + 1
            WHERE id = @id AND balance >= @amount AND status = 'Active'
            RETURNING balance
            """, new { id = from.Id, amount }, tx);
        if (fromAfter is null) // kilid altında baş verməməlidir — əlavə qoruma
            return await Reject(422, "insufficient_funds", "Hesabda kifayət qədər vəsait yoxdur.");

        var toAfter = await conn.ExecuteScalarAsync<decimal>("""
            UPDATE accounts SET balance = balance + @amount, version = version + 1
            WHERE id = @id RETURNING balance
            """, new { id = to.Id, amount }, tx);

        var transfer = new Transfer
        {
            Id = Guid.NewGuid(),
            FromAccountId = from.Id,
            ToAccountId = to.Id,
            Amount = amount,
            Currency = from.Currency,
            Description = description,
            Status = "Completed",
            InitiatedBy = userId,
            IdempotencyKey = idempotencyKey,
            CreatedAt = time.GetUtcNow().UtcDateTime,
        };
        await conn.ExecuteAsync("""
            INSERT INTO transfers (id, from_account_id, to_account_id, amount, currency, description, status, initiated_by, idempotency_key, created_at)
            VALUES (@Id, @FromAccountId, @ToAccountId, @Amount, @Currency, @Description, @Status, @InitiatedBy, @IdempotencyKey, @CreatedAt)
            """, transfer, tx);

        await conn.ExecuteAsync("""
            INSERT INTO ledger_entries (account_id, transfer_id, entry_type, amount, balance_after, description, created_at)
            VALUES (@fromId, @tid, 'Debit',  @amount, @fromAfter, @d, @at),
                   (@toId,   @tid, 'Credit', @amount, @toAfter,   @d, @at)
            """, new { fromId = from.Id, toId = to.Id, tid = transfer.Id, amount, fromAfter, toAfter, d = description, at = transfer.CreatedAt }, tx);

        await audit.AppendAsync(conn, tx, new AuditEntry("TRANSFER_COMPLETED", true, userId, username, "Transfer",
            transfer.Id.ToString(), ip,
            new
            {
                from = from.AccountNumber, to = to.AccountNumber, amount = HashUtil.Money(amount), currency = from.Currency,
                fromBalanceBefore = HashUtil.Money(from.Balance), fromBalanceAfter = HashUtil.Money(fromAfter.Value),
            }));

        return OperationOutcome.Created(new TransferResponse(transfer.Id, from.Id, to.AccountNumber, amount, from.Currency,
            description, transfer.Status, fromAfter.Value, transfer.CreatedAt), transfer.Id);
    }

    /// <summary>Köçürmə yalnız göndərən və ya alan hesabın sahibinə görünür.</summary>
    public async Task<TransferDetailsResponse> GetTransferAsync(Guid userId, Guid transferId, CancellationToken ct)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        return await conn.QuerySingleOrDefaultAsync<TransferDetailsResponse>("""
                   SELECT t.id, fa.account_number AS from_account_number, ta.account_number AS to_account_number,
                          t.amount, t.currency, t.description, t.status, t.created_at
                   FROM transfers t
                   JOIN accounts fa ON fa.id = t.from_account_id
                   JOIN accounts ta ON ta.id = t.to_account_id
                   WHERE t.id = @transferId AND (fa.owner_id = @userId OR ta.owner_id = @userId)
                   """, new { transferId, userId })
               ?? throw new NotFoundException("Köçürmə tapılmadı.");
    }

    /// <summary>Admin: kassada nağd mədaxil (hesabın balansını artırır). Idempotent.</summary>
    public Task<IdempotentResult> DepositAsync(
        Guid adminId, string adminName, string? ip, string idempotencyKey, Guid accountId, DepositRequest req, CancellationToken ct)
    {
        var endpoint = $"POST /api/admin/accounts/{accountId:D}/deposits";
        var description = req.Description.Trim();
        var hash = HashUtil.Sha256Hex(string.Join('|', accountId.ToString("D"), HashUtil.Money(req.Amount), description));

        return idempotency.ExecuteAsync(adminId, adminName, ip, idempotencyKey, endpoint, hash, async (conn, tx) =>
        {
            var account = await conn.QuerySingleOrDefaultAsync<Account>(
                "SELECT * FROM accounts WHERE id = @accountId FOR UPDATE", new { accountId }, tx);
            if (account is null)
                return OperationOutcome.Fail(404, "account_not_found", "Hesab tapılmadı.");
            if (account.Status != AccountStatus.Active)
                return OperationOutcome.Fail(422, "account_inactive", "Hesab aktiv deyil.");

            var after = await conn.ExecuteScalarAsync<decimal>(
                "UPDATE accounts SET balance = balance + @amount, version = version + 1 WHERE id = @accountId RETURNING balance",
                new { accountId, amount = req.Amount }, tx);
            var entryId = await conn.ExecuteScalarAsync<long>("""
                INSERT INTO ledger_entries (account_id, entry_type, amount, balance_after, description)
                VALUES (@accountId, 'Credit', @amount, @after, @description) RETURNING id
                """, new { accountId, amount = req.Amount, after, description }, tx);

            await audit.AppendAsync(conn, tx, new AuditEntry("DEPOSIT_COMPLETED", true, adminId, adminName, "Account",
                accountId.ToString(), ip, new { amount = HashUtil.Money(req.Amount), balanceAfter = HashUtil.Money(after) }));

            return OperationOutcome.Created(new DepositResponse(accountId, req.Amount, after, entryId), accountId);
        }, ct);
    }

    /// <summary>Bakı vaxtı ilə (UTC+4, yay vaxtı yoxdur) günün başlanğıcı — gündəlik limit üçün.</summary>
    private DateTime BakuDayStartUtc()
    {
        var bakuNow = time.GetUtcNow().UtcDateTime.AddHours(4);
        return DateTime.SpecifyKind(bakuNow.Date.AddHours(-4), DateTimeKind.Utc);
    }
}
