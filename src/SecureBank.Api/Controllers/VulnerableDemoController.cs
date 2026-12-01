using Dapper;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Filters;
using Microsoft.Extensions.Options;
using Npgsql;
using SecureBank.Api.Data;
using SecureBank.Api.Domain;
using SecureBank.Api.Dtos;
using SecureBank.Api.Infrastructure;
using SecureBank.Api.Security;

namespace SecureBank.Api.Controllers;

// ╔══════════════════════════════════════════════════════════════════════════════╗
// ║  ⚠  QƏSDƏN ZƏİF KOD — YALNIZ DƏRS NÜMAYİŞİ ÜÇÜN                               ║
// ║  Bu endpoint-lər hər bir təhlükəsizlik probleminin mövcudluğunu test           ║
// ║  mühitində praktik göstərmək üçündür. Production-da həmişə 404 qaytarır.      ║
// ║  Təhlükəsiz versiyalar: AccountsController, TransfersController.               ║
// ╚══════════════════════════════════════════════════════════════════════════════╝

/// <summary>Zəif endpoint-ləri yalnız Development/Testing + DemoMode:EnableVulnerableEndpoints=true olduqda aktiv edir.</summary>
public sealed class VulnerableDemoOnlyAttribute : Attribute, IResourceFilter
{
    public void OnResourceExecuting(ResourceExecutingContext context)
    {
        var services = context.HttpContext.RequestServices;
        var env = services.GetRequiredService<IWebHostEnvironment>();
        var demo = services.GetRequiredService<IOptions<DemoOptions>>().Value;
        var allowedEnv = env.IsDevelopment() || env.IsEnvironment("Testing");
        if (!allowedEnv || !demo.EnableVulnerableEndpoints)
            context.Result = new NotFoundResult();
    }

    public void OnResourceExecuted(ResourceExecutedContext context) { }
}

/// <summary>⚠ Zəif (vulnerable) implementasiyalar — müqayisə üçün.</summary>
[Route("api/demo/vulnerable")]
[Authorize]
[VulnerableDemoOnly]
[Tags("9. ⚠ ZƏİF DEMO (yalnız test mühiti)")]
public sealed class VulnerableDemoController(NpgsqlDataSource dataSource, IOptions<DemoOptions> demo) : ApiControllerBase
{
    /// <summary>Demo məlumatlarını ilkin vəziyyətə qaytarır (təqdimat zamanı ssenariləri təkrarlamaq üçün; yalnız Admin).</summary>
    [HttpPost("~/api/demo/reset")]
    [Authorize(Policy = AuthPolicies.Admin)]
    public async Task<IActionResult> Reset([FromServices] DataSeeder seeder, CancellationToken ct)
    {
        await seeder.ResetAsync(ct);
        return Ok(new { message = "Demo məlumatları sıfırlandı: alice 100 AZN + 50 USD, bob 50 AZN." });
    }

    /// <summary>⚠ ZƏİF köçürmə: IDOR, Race Condition/TOCTOU, Idempotency yoxdur, məbləğ yoxlanılmır, tranzaksiya yoxdur.</summary>
    [HttpPost("transfers")]
    public async Task<IActionResult> Transfer(VulnerableTransferRequest req, CancellationToken ct)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);

        // ❌ IDOR: hesabın cari istifadəçiyə məxsus olub-olmadığı yoxlanılmır
        var from = await conn.QuerySingleOrDefaultAsync<Account>(
            "SELECT * FROM accounts WHERE id = @id", new { id = req.FromAccountId });
        var to = await conn.QuerySingleOrDefaultAsync<Account>(
            "SELECT * FROM accounts WHERE account_number = @n", new { n = req.ToAccountNumber });
        if (from is null || to is null) return NotFound();

        // ❌ TOCTOU — CHECK: balans burada yoxlanılır...
        // ❌ Məbləğ server tərəfində yoxlanılmır: mənfi məbləğ "yoxlamadan" keçir
        if (from.Balance < req.Amount)
            return UnprocessableEntity(new { error = "insufficient_funds" });

        // Real sistemlərdə burada fraud-servis, valyuta məzənnəsi və s. çağırışlar olur.
        // Gecikmə race pəncərəsini aydın göstərmək üçündür.
        await Task.Delay(demo.Value.VulnerableDelayMs, ct);

        // ❌ ... USE: balans köhnə (artıq etibarsız) dəyər əsasında hesablanıb yazılır (lost update)
        var newFromBalance = from.Balance - req.Amount;
        var newToBalance = to.Balance + req.Amount;

        // ❌ Tranzaksiya və kilid yoxdur: əməliyyatlar bir-birindən asılı olmayaraq icra olunur
        await conn.ExecuteAsync("UPDATE accounts SET balance = @b WHERE id = @id", new { b = newFromBalance, id = from.Id });
        await conn.ExecuteAsync("UPDATE accounts SET balance = @b WHERE id = @id", new { b = newToBalance, id = to.Id });

        // ❌ Idempotency yoxdur: eyni sorğu təkrarlananda yeni köçürmə yaranır
        var id = Guid.NewGuid();
        await conn.ExecuteAsync("""
            INSERT INTO demo_vulnerable_transfers (id, from_account_id, to_account_id, amount, description, initiated_by)
            VALUES (@id, @from, @to, @amount, @d, @u)
            """, new { id, from = from.Id, to = to.Id, amount = req.Amount, d = req.Description, u = User.GetUserId() });

        return Ok(new { id, fromBalanceAfter = newFromBalance });
    }

    /// <summary>⚠ ZƏİF: istənilən hesabın məlumatlarını qaytarır (IDOR).</summary>
    [HttpGet("accounts/{accountId:guid}")]
    public async Task<IActionResult> GetAccount(Guid accountId, CancellationToken ct)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        // ❌ "AND owner_id = @userId" şərti yoxdur
        var acc = await conn.QuerySingleOrDefaultAsync<AccountResponse>(
            "SELECT id, account_number, currency, balance, status, daily_limit FROM accounts WHERE id = @accountId",
            new { accountId });
        return acc is null ? NotFound() : Ok(acc);
    }

    /// <summary>⚠ ZƏİF: axtarış mətni SQL sorğusuna birbaşa birləşdirilir (SQL Injection).</summary>
    [HttpGet("accounts/{accountId:guid}/transactions")]
    public async Task<IActionResult> Transactions(Guid accountId, [FromQuery] string? search, CancellationToken ct)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        var owns = await conn.ExecuteScalarAsync<bool>(
            "SELECT EXISTS (SELECT 1 FROM accounts WHERE id = @accountId AND owner_id = @userId)",
            new { accountId, userId = User.GetUserId() });
        if (!owns) return NotFound();

        // ❌ SQL INJECTION: istifadəçi mətni sorğu mətninin bir hissəsinə çevrilir
        var sql = "SELECT id, transfer_id, entry_type, amount, balance_after, description, created_at " +
                  "FROM ledger_entries WHERE account_id = '" + accountId + "' " +
                  "AND description ILIKE '%" + search + "%' ORDER BY id DESC";
        var rows = await conn.QueryAsync<LedgerEntryResponse>(sql);
        return Ok(rows);
    }
}
