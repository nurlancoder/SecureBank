using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Dapper;
using Npgsql;
using SecureBank.Api.Data;
using SecureBank.Tests.Infrastructure;
using Xunit.Abstractions;

namespace SecureBank.Tests;

/// <summary>Maliyyə auditi: hər əməliyyat jurnala düşür, jurnal dəyişdirilə bilməz, dəyişdirilsə aşkarlanır.</summary>
public sealed class AuditTests(SecureBankFactory factory, ITestOutputHelper output)
    : IntegrationTestBase(factory, output)
{
    [Fact(DisplayName = "AUD-01 Uğurlu və rədd edilmiş köçürmələr audit jurnalına yazılır (kim, nə, nə vaxt, IP, nəticə)")]
    public async Task Transfers_AreAudited()
    {
        var alice = await AliceAsync();
        await SecureTransferAsync(alice, DemoData.AliceAznAccountId, DemoData.BobAznNumber, 25m);
        await SecureTransferAsync(alice, DemoData.AliceAznAccountId, DemoData.BobAznNumber, 500m); // vəsait yoxdur

        var auditor = await AuditorAsync();
        var page = await auditor.GetFromJsonAsync<JsonElement>("/api/admin/audit-logs?pageSize=50");
        var actions = page.GetProperty("items").EnumerateArray().Select(i => i.GetProperty("action").GetString()).ToList();
        Log("Audit hərəkətləri: " + string.Join(", ", actions));

        var completed = page.GetProperty("items").EnumerateArray().First(i => i.GetProperty("action").GetString() == "TRANSFER_COMPLETED");
        Assert.Equal("alice", completed.GetProperty("username").GetString());
        Assert.Contains("\"fromBalanceBefore\":\"100.00\"", completed.GetProperty("details").GetString());
        Assert.Contains("TRANSFER_REJECTED", actions);
        Assert.Contains("LOGIN_SUCCESS", actions);
    }

    [Fact(DisplayName = "AUD-02 Hash zənciri bütövdür — /audit-logs/verify: isValid = true")]
    public async Task Chain_IsValid()
    {
        var alice = await AliceAsync();
        await Task.WhenAll(Enumerable.Range(0, 5).Select(_ =>
            SecureTransferAsync(alice, DemoData.AliceAznAccountId, DemoData.BobAznNumber, 1m)));

        var auditor = await AuditorAsync();
        var v = await auditor.GetFromJsonAsync<JsonElement>("/api/admin/audit-logs/verify");
        Log(v.ToString());
        Assert.True(v.GetProperty("isValid").GetBoolean());
        Assert.True(v.GetProperty("checkedEntries").GetInt64() >= 7);
    }

    [Fact(DisplayName = "AUD-03 Audit və ledger cədvəlləri append-only: UPDATE/DELETE baza tərəfindən bloklanır")]
    public async Task AppendOnly_EnforcedByDatabase()
    {
        await (await AliceAsync()).GetAsync("/api/accounts");
        await using var db = await DbAsync();
        var e1 = await Assert.ThrowsAsync<PostgresException>(() => db.ExecuteAsync("UPDATE audit_logs SET success = false"));
        var e2 = await Assert.ThrowsAsync<PostgresException>(() => db.ExecuteAsync("DELETE FROM ledger_entries"));
        Log($"UPDATE audit_logs → {e1.MessageText}; DELETE ledger_entries → {e2.MessageText}");
        Assert.Contains("append-only", e1.MessageText);
        Assert.Contains("append-only", e2.MessageText);
    }

    [Fact(DisplayName = "AUD-04 DB administratoru trigger-i söndürüb məbləği dəyişsə — HMAC zənciri saxtakarlığı aşkarlayır")]
    public async Task Tampering_IsDetected()
    {
        var alice = await AliceAsync();
        await SecureTransferAsync(alice, DemoData.AliceAznAccountId, DemoData.BobAznNumber, 80m);

        await using (var db = await DbAsync())
        {
            await db.ExecuteAsync("ALTER TABLE audit_logs DISABLE TRIGGER trg_audit_logs_append_only");
            await db.ExecuteAsync("UPDATE audit_logs SET details = replace(details, '\"80.00\"', '\"8.00\"') WHERE action = 'TRANSFER_COMPLETED'");
            await db.ExecuteAsync("ALTER TABLE audit_logs ENABLE TRIGGER trg_audit_logs_append_only");
        }

        var auditor = await AuditorAsync();
        var v = await auditor.GetFromJsonAsync<JsonElement>("/api/admin/audit-logs/verify");
        Log(v.ToString());
        Assert.False(v.GetProperty("isValid").GetBoolean());
        Assert.Contains("dəyişdirilib", v.GetProperty("message").GetString());
    }

    [Fact(DisplayName = "AUD-05 Audit sətrinin silinməsi zəncirin qırılması kimi aşkarlanır")]
    public async Task Deletion_IsDetected()
    {
        var alice = await AliceAsync();
        await SecureTransferAsync(alice, DemoData.AliceAznAccountId, DemoData.BobAznNumber, 10m);
        await SecureTransferAsync(alice, DemoData.AliceAznAccountId, DemoData.BobAznNumber, 10m);

        await using (var db = await DbAsync())
        {
            await db.ExecuteAsync("ALTER TABLE audit_logs DISABLE TRIGGER trg_audit_logs_append_only");
            await db.ExecuteAsync("DELETE FROM audit_logs WHERE id = (SELECT min(id) FROM audit_logs WHERE action = 'TRANSFER_COMPLETED')");
            await db.ExecuteAsync("ALTER TABLE audit_logs ENABLE TRIGGER trg_audit_logs_append_only");
        }

        var v = await (await AuditorAsync()).GetFromJsonAsync<JsonElement>("/api/admin/audit-logs/verify");
        Log(v.ToString());
        Assert.False(v.GetProperty("isValid").GetBoolean());
        Assert.Contains("qırılıb", v.GetProperty("message").GetString());
    }

    [Fact(DisplayName = "AUD-06 Double-entry invariantı: hər hesabda balans = Σ kredit − Σ debit")]
    public async Task Ledger_Invariant()
    {
        var alice = await AliceAsync();
        var bob = await BobAsync();
        await Task.WhenAll(
            SecureTransferAsync(alice, DemoData.AliceAznAccountId, DemoData.BobAznNumber, 33.33m),
            SecureTransferAsync(bob, DemoData.BobAznAccountId, DemoData.AliceAznNumber, 12.34m),
            SecureTransferAsync(alice, DemoData.AliceAznAccountId, DemoData.BobAznNumber, 66.67m));
        await AssertLedgerConsistentAsync();
        Assert.Equal(150.00m, await BalanceAsync(DemoData.AliceAznAccountId) + await BalanceAsync(DemoData.BobAznAccountId));
    }
}
