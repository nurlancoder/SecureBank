using Dapper;
using System.Net;
using SecureBank.Api.Data;
using SecureBank.Tests.Infrastructure;
using Xunit.Abstractions;

namespace SecureBank.Tests;

/// <summary>
/// Race Condition və TOCTOU. Ssenari (tapşırıqdan): hesabda 100 AZN, eyni anda 80 AZN-lik iki köçürmə.
/// Gözlənilən: yalnız biri uğurlu, balans mənfi deyil.
/// </summary>
public sealed class RaceConditionTests(SecureBankFactory factory, ITestOutputHelper output)
    : IntegrationTestBase(factory, output)
{
    [Fact(DisplayName = "RC-01 [ZƏİF] 100 AZN hesabdan paralel 2×80 AZN — hər ikisi uğurlu olur (problem göstərilir)")]
    public async Task Vulnerable_ParallelTransfers_BothSucceed()
    {
        var alice = await AliceAsync();

        var results = await Task.WhenAll(
            VulnerableTransferAsync(alice, DemoData.AliceAznAccountId, DemoData.BobAznNumber, 80m),
            VulnerableTransferAsync(alice, DemoData.AliceAznAccountId, DemoData.BobAznNumber, 80m));

        var successCount = results.Count(r => r.StatusCode == HttpStatusCode.OK);
        var totalSent = await CountAsync("SELECT COALESCE(SUM(amount),0)::bigint FROM demo_vulnerable_transfers WHERE from_account_id = @id",
            new { id = DemoData.AliceAznAccountId });
        var aliceBalance = await BalanceAsync(DemoData.AliceAznAccountId);
        var bobBalance = await BalanceAsync(DemoData.BobAznAccountId);

        Log($"Uğurlu cavablar: {successCount}/2; göndərilmiş cəmi: {totalSent} AZN (ilkin balans 100 AZN)");
        Log($"Alice balansı: {aliceBalance} AZN, Bob balansı: {bobBalance} AZN (lost update)");

        // Zəiflik təsdiqlənir: 100 AZN-lik hesabdan 160 AZN "köçürülüb"
        Assert.Equal(2, successCount);
        Assert.Equal(160, totalSent);
        Assert.True(totalSent > 100);
    }

    [Fact(DisplayName = "RC-02 [TƏHLÜKƏSİZ] 100 AZN hesabdan paralel 2×80 AZN — yalnız biri uğurlu, balans 20 AZN")]
    public async Task Secure_ParallelTransfers_OnlyOneSucceeds()
    {
        var alice = await AliceAsync();

        var results = await Task.WhenAll(
            SecureTransferAsync(alice, DemoData.AliceAznAccountId, DemoData.BobAznNumber, 80m),
            SecureTransferAsync(alice, DemoData.AliceAznAccountId, DemoData.BobAznNumber, 80m));

        var codes = results.Select(r => (int)r.StatusCode).OrderBy(c => c).ToArray();
        var rejected = results.Single(r => r.StatusCode == HttpStatusCode.UnprocessableEntity);
        Log($"Status kodları: {string.Join(", ", codes)}; rədd səbəbi: {await ErrorCodeAsync(rejected)}");
        Log($"Alice: {await BalanceAsync(DemoData.AliceAznAccountId)} AZN, Bob: {await BalanceAsync(DemoData.BobAznAccountId)} AZN");

        Assert.Equal(new[] { 201, 422 }, codes);
        Assert.Equal("insufficient_funds", await ErrorCodeAsync(rejected));
        Assert.Equal(20.00m, await BalanceAsync(DemoData.AliceAznAccountId));
        Assert.Equal(130.00m, await BalanceAsync(DemoData.BobAznAccountId));
        Assert.Equal(1, await CountAsync("SELECT count(*) FROM transfers"));
        await AssertLedgerConsistentAsync();
    }

    [Fact(DisplayName = "RC-03 [TƏHLÜKƏSİZ] Stress: 20 paralel × 10 AZN (100 AZN balans) — dəqiq 10 uğurlu, balans 0")]
    public async Task Secure_StressTest_ExactlyTenSucceed()
    {
        var alice = await AliceAsync();

        var results = await Task.WhenAll(Enumerable.Range(0, 20).Select(_ =>
            SecureTransferAsync(alice, DemoData.AliceAznAccountId, DemoData.BobAznNumber, 10m)));

        var ok = results.Count(r => r.StatusCode == HttpStatusCode.Created);
        var rejected = results.Count(r => r.StatusCode == HttpStatusCode.UnprocessableEntity);
        Log($"Uğurlu: {ok}, rədd edilmiş: {rejected}, Alice: {await BalanceAsync(DemoData.AliceAznAccountId)}");

        Assert.Equal(10, ok);
        Assert.Equal(10, rejected);
        Assert.Equal(0.00m, await BalanceAsync(DemoData.AliceAznAccountId));
        Assert.Equal(150.00m, await BalanceAsync(DemoData.BobAznAccountId));
        await AssertLedgerConsistentAsync();
    }

    [Fact(DisplayName = "RC-04 [TƏHLÜKƏSİZ] Qarşılıqlı paralel köçürmələr (A→B və B→A) — deadlock yoxdur, cəm qorunur")]
    public async Task Secure_OppositeDirections_NoDeadlock()
    {
        var alice = await AliceAsync();
        var bob = await BobAsync();

        var tasks = Enumerable.Range(0, 10).SelectMany(_ => new[]
        {
            SecureTransferAsync(alice, DemoData.AliceAznAccountId, DemoData.BobAznNumber, 5m),
            SecureTransferAsync(bob, DemoData.BobAznAccountId, DemoData.AliceAznNumber, 5m),
        });
        var results = await Task.WhenAll(tasks);

        Assert.All(results, r => Assert.Equal(HttpStatusCode.Created, r.StatusCode));
        var total = await BalanceAsync(DemoData.AliceAznAccountId) + await BalanceAsync(DemoData.BobAznAccountId);
        Log($"20 qarşılıqlı köçürmə, ümumi cəm: {total} AZN (gözlənilən 150)");
        Assert.Equal(150.00m, total);
        await AssertLedgerConsistentAsync();
    }

    [Fact(DisplayName = "RC-05 [BAZA] CHECK (balance >= 0) — tətbiq səhv etsə belə mənfi balans mümkün deyil")]
    public async Task Database_Constraint_PreventsNegativeBalance()
    {
        await using var db = await DbAsync();
        var ex = await Assert.ThrowsAsync<Npgsql.PostgresException>(() =>
            db.ExecuteAsync("UPDATE accounts SET balance = balance - 1000 WHERE id = @id", new { id = DemoData.AliceAznAccountId }));
        Log($"PostgreSQL: {ex.SqlState} {ex.ConstraintName}");
        Assert.Equal("ck_accounts_balance_non_negative", ex.ConstraintName);
    }
}
