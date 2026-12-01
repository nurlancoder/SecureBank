using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using SecureBank.Api.Data;
using SecureBank.Tests.Infrastructure;
using Xunit.Abstractions;

namespace SecureBank.Tests;

/// <summary>
/// IDOR (Insecure Direct Object Reference) — üfüqi imtiyaz artımı.
/// Bob Alice-in hesab identifikatorunu bilir (məs. köhnə qəbzdən, URL-dən) və ona müraciət etməyə çalışır.
/// </summary>
public sealed class IdorTests(SecureBankFactory factory, ITestOutputHelper output)
    : IntegrationTestBase(factory, output)
{
    [Fact(DisplayName = "IDOR-01 [ZƏİF] Bob Alice-in hesabını ID ilə oxuyur — balans ifşa olunur (problem)")]
    public async Task Vulnerable_ReadForeignAccount()
    {
        var bob = await BobAsync();
        var r = await bob.GetAsync($"/api/demo/vulnerable/accounts/{DemoData.AliceAznAccountId}");
        var body = await r.Content.ReadAsStringAsync();
        Log($"{(int)r.StatusCode}: {body}");

        Assert.Equal(HttpStatusCode.OK, r.StatusCode);
        Assert.Contains(DemoData.AliceAznNumber, body);
    }

    [Fact(DisplayName = "IDOR-02 [ZƏİF] Bob Alice-in hesabından özünə pul köçürür (problem)")]
    public async Task Vulnerable_TransferFromForeignAccount()
    {
        var bob = await BobAsync();
        var r = await VulnerableTransferAsync(bob, DemoData.AliceAznAccountId, DemoData.BobAznNumber, 90m, "oğurluq");
        Log($"{(int)r.StatusCode}; Alice: {await BalanceAsync(DemoData.AliceAznAccountId)}, Bob: {await BalanceAsync(DemoData.BobAznAccountId)}");

        Assert.Equal(HttpStatusCode.OK, r.StatusCode);
        Assert.Equal(10.00m, await BalanceAsync(DemoData.AliceAznAccountId));
        Assert.Equal(140.00m, await BalanceAsync(DemoData.BobAznAccountId));
    }

    [Fact(DisplayName = "IDOR-03 [TƏHLÜKƏSİZ] Bob Alice-in hesabını və tarixçəsini oxuya bilmir — 404")]
    public async Task Secure_ReadForeignAccount_NotFound()
    {
        var bob = await BobAsync();

        var acc = await bob.GetAsync($"/api/accounts/{DemoData.AliceAznAccountId}");
        var tx = await bob.GetAsync($"/api/accounts/{DemoData.AliceAznAccountId}/transactions");
        var own = await bob.GetAsync($"/api/accounts/{DemoData.BobAznAccountId}");
        Log($"Alice hesabı: {(int)acc.StatusCode}, Alice tarixçəsi: {(int)tx.StatusCode}, öz hesabı: {(int)own.StatusCode}");

        Assert.Equal(HttpStatusCode.NotFound, acc.StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, tx.StatusCode);
        Assert.Equal(HttpStatusCode.OK, own.StatusCode);
        // Mövcud olmayan hesabla eyni cavab — hesabın mövcudluğu ifşa olunmur
        var missing = await bob.GetAsync($"/api/accounts/{Guid.NewGuid()}");
        var missingDetail = (await missing.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("detail").GetString();
        var foreignDetail = (await acc.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("detail").GetString();
        Assert.Equal(HttpStatusCode.NotFound, missing.StatusCode);
        Assert.Equal(missingDetail, foreignDetail);
    }

    [Fact(DisplayName = "IDOR-04 [TƏHLÜKƏSİZ] Bob Alice-in hesabından köçürə bilmir — 404, balans dəyişmir, audit yazılır")]
    public async Task Secure_TransferFromForeignAccount_Rejected()
    {
        var bob = await BobAsync();
        var r = await SecureTransferAsync(bob, DemoData.AliceAznAccountId, DemoData.BobAznNumber, 90m);
        Log($"{(int)r.StatusCode} {await ErrorCodeAsync(r)}; Alice: {await BalanceAsync(DemoData.AliceAznAccountId)}");

        Assert.Equal(HttpStatusCode.NotFound, r.StatusCode);
        Assert.Equal("account_not_found", await ErrorCodeAsync(r));
        Assert.Equal(100.00m, await BalanceAsync(DemoData.AliceAznAccountId));
        Assert.Equal(0, await CountAsync("SELECT count(*) FROM transfers"));
        Assert.Equal(1, await CountAsync(
            "SELECT count(*) FROM audit_logs WHERE action = 'TRANSFER_REJECTED' AND username = 'bob' AND details LIKE '%account_not_found%'"));
    }

    [Fact(DisplayName = "IDOR-05 [TƏHLÜKƏSİZ] Köçürməni yalnız göndərən və alan görür, üçüncü şəxs — 404")]
    public async Task Secure_TransferVisibility()
    {
        var alice = await AliceAsync();
        var created = await SecureTransferAsync(alice, DemoData.AliceAznAccountId, DemoData.BobAznNumber, 15m);
        var id = (await created.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("id").GetGuid();

        // Üçüncü istifadəçi qeydiyyatdan keçir
        var anon = Factory.CreateClient();
        var reg = await anon.PostAsJsonAsync("/api/auth/register", new { username = "carol", fullName = "Carol", password = "Str0ng#Passw0rd!" });
        Assert.Equal(HttpStatusCode.Created, reg.StatusCode);
        var carol = await LoginAsync("carol", "Str0ng#Passw0rd!");
        var bob = await BobAsync();

        var asAlice = await alice.GetAsync($"/api/transfers/{id}");
        var asBob = await bob.GetAsync($"/api/transfers/{id}");
        var asCarol = await carol.GetAsync($"/api/transfers/{id}");
        Log($"Alice: {(int)asAlice.StatusCode}, Bob (alan): {(int)asBob.StatusCode}, Carol: {(int)asCarol.StatusCode}");

        Assert.Equal(HttpStatusCode.OK, asAlice.StatusCode);
        Assert.Equal(HttpStatusCode.OK, asBob.StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, asCarol.StatusCode);
    }

    [Fact(DisplayName = "IDOR-06 [TƏHLÜKƏSİZ] Hesablar siyahısı yalnız öz hesablarını qaytarır")]
    public async Task Secure_ListOnlyOwnAccounts()
    {
        var bob = await BobAsync();
        var list = await bob.GetFromJsonAsync<JsonElement>("/api/accounts");
        var numbers = list.EnumerateArray().Select(a => a.GetProperty("accountNumber").GetString()).ToList();
        Assert.Equal(new[] { DemoData.BobAznNumber }, numbers);
    }
}
