using System.Net;
using System.Net.Http.Json;
using SecureBank.Api.Data;
using SecureBank.Tests.Infrastructure;
using Xunit.Abstractions;

namespace SecureBank.Tests;

/// <summary>Məbləğin və biznes qaydalarının server tərəfində yoxlanılması.</summary>
public sealed class AmountValidationTests(SecureBankFactory factory, ITestOutputHelper output)
    : IntegrationTestBase(factory, output)
{
    [Fact(DisplayName = "AMT-01 [ZƏİF] Mənfi məbləğ (−30 AZN) — pul ALICIDAN göndərənə keçir (problem)")]
    public async Task Vulnerable_NegativeAmount_StealsMoney()
    {
        var alice = await AliceAsync();
        var r = await VulnerableTransferAsync(alice, DemoData.AliceAznAccountId, DemoData.BobAznNumber, -30m);
        Log($"{(int)r.StatusCode}; Alice: {await BalanceAsync(DemoData.AliceAznAccountId)}, Bob: {await BalanceAsync(DemoData.BobAznAccountId)}");

        Assert.Equal(HttpStatusCode.OK, r.StatusCode);
        Assert.Equal(130.00m, await BalanceAsync(DemoData.AliceAznAccountId));
        Assert.Equal(20.00m, await BalanceAsync(DemoData.BobAznAccountId));
    }

    [Theory(DisplayName = "AMT-02 [TƏHLÜKƏSİZ] Yolverilməz məbləğlər — 400 validasiya xətası")]
    [InlineData("-30")]
    [InlineData("0")]
    [InlineData("0.001")]
    [InlineData("80.555")]
    [InlineData("\"80\"")]          // rəqəm əvəzinə mətn
    [InlineData("1e308")]           // decimal daşması
    public async Task Secure_InvalidAmounts_Rejected(string amountJson)
    {
        var alice = await AliceAsync();
        var json = $$"""{"fromAccountId":"{{DemoData.AliceAznAccountId}}","toAccountNumber":"{{DemoData.BobAznNumber}}","amount":{{amountJson}},"currency":"AZN"}""";

        var r = await RawTransferAsync(alice, json, Guid.NewGuid().ToString());
        Log($"amount={amountJson} → {(int)r.StatusCode} {await ErrorCodeAsync(r)}");

        Assert.Equal(HttpStatusCode.BadRequest, r.StatusCode);
        Assert.Equal(100.00m, await BalanceAsync(DemoData.AliceAznAccountId));
        Assert.Equal(0, await CountAsync("SELECT count(*) FROM transfers"));
    }

    [Fact(DisplayName = "AMT-03 [TƏHLÜKƏSİZ] Bir köçürmə limiti (10 000 AZN) aşılır — 422")]
    public async Task Secure_PerTransferLimit()
    {
        var alice = await AliceAsync();
        var r = await SecureTransferAsync(alice, DemoData.AliceAznAccountId, DemoData.BobAznNumber, 10_000.01m);
        Assert.Equal(HttpStatusCode.UnprocessableEntity, r.StatusCode);
        Assert.Equal("amount_out_of_range", await ErrorCodeAsync(r));
    }

    [Fact(DisplayName = "AMT-04 [TƏHLÜKƏSİZ] Kifayət qədər vəsait yoxdur — 422, balans dəyişmir")]
    public async Task Secure_InsufficientFunds()
    {
        var alice = await AliceAsync();
        var r = await SecureTransferAsync(alice, DemoData.AliceAznAccountId, DemoData.BobAznNumber, 100.01m);
        Assert.Equal(HttpStatusCode.UnprocessableEntity, r.StatusCode);
        Assert.Equal("insufficient_funds", await ErrorCodeAsync(r));
        Assert.Equal(100.00m, await BalanceAsync(DemoData.AliceAznAccountId));
    }

    [Fact(DisplayName = "AMT-05 [TƏHLÜKƏSİZ] Valyuta uyğunsuzluğu (USD hesabdan AZN hesaba) — 422")]
    public async Task Secure_CurrencyMismatch()
    {
        var alice = await AliceAsync();
        var r1 = await SecureTransferAsync(alice, DemoData.AliceUsdAccountId, DemoData.BobAznNumber, 10m, currency: "USD");
        var r2 = await SecureTransferAsync(alice, DemoData.AliceAznAccountId, DemoData.BobAznNumber, 10m, currency: "USD");
        Assert.Equal("currency_mismatch", await ErrorCodeAsync(r1));
        Assert.Equal("currency_mismatch", await ErrorCodeAsync(r2));
    }

    [Fact(DisplayName = "AMT-06 [TƏHLÜKƏSİZ] Eyni hesaba köçürmə — 422")]
    public async Task Secure_SameAccount()
    {
        var alice = await AliceAsync();
        var r = await SecureTransferAsync(alice, DemoData.AliceAznAccountId, DemoData.AliceAznNumber, 10m);
        Assert.Equal(HttpStatusCode.UnprocessableEntity, r.StatusCode);
        Assert.Equal("same_account", await ErrorCodeAsync(r));
    }

    [Fact(DisplayName = "AMT-07 [TƏHLÜKƏSİZ] Gündəlik limit (5 000 AZN) serverdə hesablanır — 422")]
    public async Task Secure_DailyLimit()
    {
        var admin = await AdminAsync();
        var dep = new HttpRequestMessage(HttpMethod.Post, $"/api/admin/accounts/{DemoData.AliceAznAccountId}/deposits")
        {
            Content = JsonContent.Create(new { amount = 9000m, description = "Limit testi üçün mədaxil" }),
        };
        dep.Headers.Add("Idempotency-Key", Guid.NewGuid().ToString());
        Assert.Equal(HttpStatusCode.Created, (await admin.SendAsync(dep)).StatusCode);

        var alice = await AliceAsync();
        var r1 = await SecureTransferAsync(alice, DemoData.AliceAznAccountId, DemoData.BobAznNumber, 4000m);
        var r2 = await SecureTransferAsync(alice, DemoData.AliceAznAccountId, DemoData.BobAznNumber, 1500m);
        Log($"4000 AZN → {(int)r1.StatusCode}; +1500 AZN → {(int)r2.StatusCode} {await ErrorCodeAsync(r2)}");

        Assert.Equal(HttpStatusCode.Created, r1.StatusCode);
        Assert.Equal(HttpStatusCode.UnprocessableEntity, r2.StatusCode);
        Assert.Equal("daily_limit_exceeded", await ErrorCodeAsync(r2));
    }

    [Fact(DisplayName = "AMT-08 [TƏHLÜKƏSİZ] Mass Assignment: sorğuya əlavə sahə (balance, status, fee) — 400")]
    public async Task Secure_UnknownFieldsRejected()
    {
        var alice = await AliceAsync();
        var json = $$"""{"fromAccountId":"{{DemoData.AliceAznAccountId}}","toAccountNumber":"{{DemoData.BobAznNumber}}","amount":10,"currency":"AZN","fee":-50,"status":"Completed"}""";
        var r = await RawTransferAsync(alice, json, Guid.NewGuid().ToString());
        var body = await r.Content.ReadAsStringAsync();
        Log($"{(int)r.StatusCode}: {body}");

        Assert.Equal(HttpStatusCode.BadRequest, r.StatusCode);
        Assert.DoesNotContain("SecureBank.Api", body); // daxili tip adları ifşa olunmur
    }
}
