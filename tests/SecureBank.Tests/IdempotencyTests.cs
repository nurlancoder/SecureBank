using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using SecureBank.Api.Data;
using SecureBank.Tests.Infrastructure;
using Xunit.Abstractions;

namespace SecureBank.Tests;

/// <summary>
/// Idempotency. Ssenari (tapşırıqdan): eyni köçürmənin təkrar göndərilməsi yeni ödəniş yaratmamalıdır
/// (məs. mobil şəbəkə kəsildi, müştəri "Göndər"i yenidən basdı, və ya proxy sorğunu təkrarladı).
/// </summary>
public sealed class IdempotencyTests(SecureBankFactory factory, ITestOutputHelper output)
    : IntegrationTestBase(factory, output)
{
    [Fact(DisplayName = "ID-01 [ZƏİF] Eyni köçürmə 2 dəfə göndərilir — 2 ödəniş yaranır, pul 2 dəfə çıxılır (problem)")]
    public async Task Vulnerable_DuplicateRequest_ChargesTwice()
    {
        var alice = await AliceAsync();

        var r1 = await VulnerableTransferAsync(alice, DemoData.AliceAznAccountId, DemoData.BobAznNumber, 20m, "Kommunal ödəniş");
        var r2 = await VulnerableTransferAsync(alice, DemoData.AliceAznAccountId, DemoData.BobAznNumber, 20m, "Kommunal ödəniş");

        var count = await CountAsync("SELECT count(*) FROM demo_vulnerable_transfers");
        var balance = await BalanceAsync(DemoData.AliceAznAccountId);
        Log($"Cavablar: {(int)r1.StatusCode}, {(int)r2.StatusCode}; yaranan köçürmə sayı: {count}; Alice: {balance} AZN");

        Assert.Equal(2, count);
        Assert.Equal(60.00m, balance); // 100 − 20 − 20: pul iki dəfə çıxılıb
    }

    [Fact(DisplayName = "ID-02 [TƏHLÜKƏSİZ] Eyni Idempotency-Key ilə təkrar sorğu — 1 ödəniş, eyni cavab, Idempotent-Replayed: true")]
    public async Task Secure_SameKey_SingleTransfer()
    {
        var alice = await AliceAsync();
        var key = Guid.NewGuid().ToString();

        var r1 = await SecureTransferAsync(alice, DemoData.AliceAznAccountId, DemoData.BobAznNumber, 20m, key: key);
        var r2 = await SecureTransferAsync(alice, DemoData.AliceAznAccountId, DemoData.BobAznNumber, 20m, key: key);

        var id1 = (await r1.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("id").GetGuid();
        var id2 = (await r2.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("id").GetGuid();
        Log($"1-ci: {(int)r1.StatusCode} id={id1}; 2-ci: {(int)r2.StatusCode} id={id2}, replayed={r2.Headers.Contains("Idempotent-Replayed")}");

        Assert.Equal(HttpStatusCode.Created, r1.StatusCode);
        Assert.Equal(HttpStatusCode.Created, r2.StatusCode);
        Assert.Equal(id1, id2);
        Assert.False(r1.Headers.Contains("Idempotent-Replayed"));
        Assert.Equal("true", r2.Headers.GetValues("Idempotent-Replayed").Single());
        Assert.Equal(1, await CountAsync("SELECT count(*) FROM transfers"));
        Assert.Equal(80.00m, await BalanceAsync(DemoData.AliceAznAccountId));
    }

    [Fact(DisplayName = "ID-03 [TƏHLÜKƏSİZ] Eyni açarla 10 PARALEL sorğu — bazada yalnız 1 köçürmə")]
    public async Task Secure_SameKeyParallel_SingleTransfer()
    {
        var alice = await AliceAsync();
        var key = Guid.NewGuid().ToString();

        var results = await Task.WhenAll(Enumerable.Range(0, 10).Select(_ =>
            SecureTransferAsync(alice, DemoData.AliceAznAccountId, DemoData.BobAznNumber, 20m, key: key)));

        var ids = new HashSet<Guid>();
        foreach (var r in results)
            ids.Add((await r.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("id").GetGuid());

        Log($"Status kodları: {string.Join(",", results.Select(r => (int)r.StatusCode))}; fərqli id sayı: {ids.Count}");
        Assert.All(results, r => Assert.Equal(HttpStatusCode.Created, r.StatusCode));
        Assert.Single(ids);
        Assert.Equal(1, await CountAsync("SELECT count(*) FROM transfers"));
        Assert.Equal(80.00m, await BalanceAsync(DemoData.AliceAznAccountId));
    }

    [Fact(DisplayName = "ID-04 [TƏHLÜKƏSİZ] Eyni açar FƏRQLİ məbləğlə — 422, ikinci köçürmə yaranmır")]
    public async Task Secure_SameKeyDifferentPayload_Rejected()
    {
        var alice = await AliceAsync();
        var key = Guid.NewGuid().ToString();

        var r1 = await SecureTransferAsync(alice, DemoData.AliceAznAccountId, DemoData.BobAznNumber, 20m, key: key);
        var r2 = await SecureTransferAsync(alice, DemoData.AliceAznAccountId, DemoData.BobAznNumber, 90m, key: key);

        Log($"1-ci: {(int)r1.StatusCode}; 2-ci (məbləğ dəyişdirilib): {(int)r2.StatusCode} {await ErrorCodeAsync(r2)}");
        Assert.Equal(HttpStatusCode.Created, r1.StatusCode);
        Assert.Equal(HttpStatusCode.UnprocessableEntity, r2.StatusCode);
        Assert.Equal("idempotency_key_reused", await ErrorCodeAsync(r2));
        Assert.Equal(1, await CountAsync("SELECT count(*) FROM transfers"));
    }

    [Theory(DisplayName = "ID-05 [TƏHLÜKƏSİZ] Idempotency-Key olmadan və ya yanlış formatda — 400")]
    [InlineData(null, "idempotency_key_required")]
    [InlineData("abc", "idempotency_key_invalid")]
    [InlineData("'; DROP TABLE transfers; --", "idempotency_key_invalid")]
    public async Task Secure_MissingOrInvalidKey_Rejected(string? key, string expectedCode)
    {
        var alice = await AliceAsync();
        var json = $$"""{"fromAccountId":"{{DemoData.AliceAznAccountId}}","toAccountNumber":"{{DemoData.BobAznNumber}}","amount":10,"currency":"AZN"}""";

        var r = await RawTransferAsync(alice, json, key);

        Assert.Equal(HttpStatusCode.BadRequest, r.StatusCode);
        Assert.Equal(expectedCode, await ErrorCodeAsync(r));
        Assert.Equal(0, await CountAsync("SELECT count(*) FROM transfers"));
    }

    [Fact(DisplayName = "ID-06 [TƏHLÜKƏSİZ] Admin mədaxili (deposit) də idempotentdir")]
    public async Task Secure_DepositIdempotent()
    {
        var admin = await AdminAsync();
        var key = Guid.NewGuid().ToString();

        async Task<HttpResponseMessage> Deposit()
        {
            var req = new HttpRequestMessage(HttpMethod.Post, $"/api/admin/accounts/{DemoData.BobAznAccountId}/deposits")
            {
                Content = JsonContent.Create(new { amount = 100m, description = "Kassada nağd mədaxil" }),
            };
            req.Headers.Add("Idempotency-Key", key);
            return await admin.SendAsync(req);
        }

        var r = await Task.WhenAll(Deposit(), Deposit(), Deposit());
        Assert.All(r, x => Assert.Equal(HttpStatusCode.Created, x.StatusCode));
        Assert.Equal(150.00m, await BalanceAsync(DemoData.BobAznAccountId)); // 50 + 100, bir dəfə
        await AssertLedgerConsistentAsync();
    }
}
