using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using Dapper;
using Npgsql;
using SecureBank.Api.Data;
using Xunit.Abstractions;

namespace SecureBank.Tests.Infrastructure;

[Collection(DatabaseCollection.Name)]
public abstract class IntegrationTestBase(SecureBankFactory factory, ITestOutputHelper output) : IAsyncLifetime
{
    protected SecureBankFactory Factory { get; } = factory;
    protected ITestOutputHelper Output { get; } = output;

    static IntegrationTestBase()
    {
        DefaultTypeMap.MatchNamesWithUnderscores = true;
    }

    /// <summary>Hər testdən əvvəl baza təmiz demo vəziyyətinə qaytarılır (təkrarlana bilən testlər).</summary>
    public async Task InitializeAsync() => await Factory.ResetDatabaseAsync();
    public Task DisposeAsync() => Task.CompletedTask;

    // ---------------- Autentifikasiya ----------------
    protected async Task<HttpClient> LoginAsync(string username, string password)
    {
        var client = Factory.CreateClient();
        var resp = await client.PostAsJsonAsync("/api/auth/login", new { username, password });
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        var token = (await resp.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("accessToken").GetString();
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return client;
    }

    protected Task<HttpClient> AliceAsync() => LoginAsync("alice", DemoData.AlicePassword);
    protected Task<HttpClient> BobAsync() => LoginAsync("bob", DemoData.BobPassword);
    protected Task<HttpClient> AdminAsync() => LoginAsync("admin", DemoData.AdminPassword);
    protected Task<HttpClient> AuditorAsync() => LoginAsync("auditor", DemoData.AuditorPassword);

    // ---------------- Sorğular ----------------
    protected static Task<HttpResponseMessage> SecureTransferAsync(
        HttpClient client, Guid from, string toNumber, decimal amount, string currency = "AZN",
        string? key = null, string? description = "Test köçürmə")
    {
        var req = new HttpRequestMessage(HttpMethod.Post, "/api/transfers")
        {
            Content = JsonContent.Create(new { fromAccountId = from, toAccountNumber = toNumber, amount, currency, description }),
        };
        req.Headers.Add("Idempotency-Key", key ?? Guid.NewGuid().ToString());
        return client.SendAsync(req);
    }

    protected static Task<HttpResponseMessage> RawTransferAsync(HttpClient client, string json, string? key = null)
    {
        var req = new HttpRequestMessage(HttpMethod.Post, "/api/transfers")
        {
            Content = new StringContent(json, Encoding.UTF8, "application/json"),
        };
        if (key is not null) req.Headers.Add("Idempotency-Key", key);
        return client.SendAsync(req);
    }

    protected static Task<HttpResponseMessage> VulnerableTransferAsync(
        HttpClient client, Guid from, string toNumber, decimal amount, string? description = "Zəif köçürmə") =>
        client.PostAsJsonAsync("/api/demo/vulnerable/transfers",
            new { fromAccountId = from, toAccountNumber = toNumber, amount, description });

    protected static async Task<string?> ErrorCodeAsync(HttpResponseMessage resp)
    {
        await resp.Content.LoadIntoBufferAsync(); // cavabı bir neçə dəfə oxumaq üçün
        var json = JsonDocument.Parse(await resp.Content.ReadAsStringAsync()).RootElement;
        return json.TryGetProperty("errorCode", out var code) ? code.GetString() : null;
    }

    // ---------------- Birbaşa baza yoxlamaları ----------------
    protected static async Task<NpgsqlConnection> DbAsync()
    {
        var conn = new NpgsqlConnection(SecureBankFactory.ConnectionString);
        await conn.OpenAsync();
        return conn;
    }

    protected static async Task<decimal> BalanceAsync(Guid accountId)
    {
        await using var db = await DbAsync();
        return await db.ExecuteScalarAsync<decimal>("SELECT balance FROM accounts WHERE id = @accountId", new { accountId });
    }

    protected static async Task<long> CountAsync(string sql, object? args = null)
    {
        await using var db = await DbAsync();
        return await db.ExecuteScalarAsync<long>(sql, args);
    }

    /// <summary>Mühasibat invariantı: hər hesab üçün balans = Σ kredit − Σ debit.</summary>
    protected static async Task AssertLedgerConsistentAsync()
    {
        await using var db = await DbAsync();
        var mismatches = await db.QueryAsync<(Guid Id, decimal Balance, decimal LedgerSum)>("""
            SELECT a.id, a.balance,
                   COALESCE(SUM(CASE WHEN l.entry_type = 'Credit' THEN l.amount ELSE -l.amount END), 0) AS ledger_sum
            FROM accounts a LEFT JOIN ledger_entries l ON l.account_id = a.id
            GROUP BY a.id, a.balance
            HAVING a.balance <> COALESCE(SUM(CASE WHEN l.entry_type = 'Credit' THEN l.amount ELSE -l.amount END), 0)
            """);
        Assert.Empty(mismatches);
    }

    protected void Log(string message) => Output.WriteLine(message);
}
