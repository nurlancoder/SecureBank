using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using SecureBank.Api.Data;
using SecureBank.Tests.Infrastructure;
using Xunit.Abstractions;

namespace SecureBank.Tests;

/// <summary>SQL Injection, təhlükəsiz xəta emalı, təhlükəsizlik başlıqları və jurnallaşdırma.</summary>
public sealed class SqlInjectionAndErrorTests(SecureBankFactory factory, ITestOutputHelper output)
    : IntegrationTestBase(factory, output)
{
    private const string InjectionPayload = "%' OR 1=1 --";

    [Fact(DisplayName = "SQLI-01 [ZƏİF] Axtarışa \"%' OR 1=1 --\" — bütün müştərilərin əməliyyatları sızır (problem)")]
    public async Task Vulnerable_SqlInjection_LeaksAllRows()
    {
        var bob = await BobAsync();
        var r = await bob.GetAsync($"/api/demo/vulnerable/accounts/{DemoData.BobAznAccountId}/transactions?search={Uri.EscapeDataString(InjectionPayload)}");
        var rows = await r.Content.ReadFromJsonAsync<JsonElement>();
        var ownCount = await CountAsync("SELECT count(*) FROM ledger_entries WHERE account_id = @id", new { id = DemoData.BobAznAccountId });
        Log($"Bob-un öz yazıları: {ownCount}; injection ilə qaytarılan: {rows.GetArrayLength()}");

        Assert.Equal(HttpStatusCode.OK, r.StatusCode);
        Assert.True(rows.GetArrayLength() > ownCount);
    }

    [Fact(DisplayName = "SQLI-02 [TƏHLÜKƏSİZ] Eyni payload parametr kimi ötürülür — 0 nəticə, sızma yoxdur")]
    public async Task Secure_SqlInjection_NoLeak()
    {
        var bob = await BobAsync();
        var r = await bob.GetAsync($"/api/accounts/{DemoData.BobAznAccountId}/transactions?search={Uri.EscapeDataString(InjectionPayload)}");
        var page = await r.Content.ReadFromJsonAsync<JsonElement>();
        Log($"{(int)r.StatusCode}; totalCount={page.GetProperty("totalCount").GetInt64()}");

        Assert.Equal(HttpStatusCode.OK, r.StatusCode);
        Assert.Equal(0, page.GetProperty("totalCount").GetInt64());
    }

    [Fact(DisplayName = "SQLI-03 [TƏHLÜKƏSİZ] \"'; DROP TABLE accounts; --\" — cədvəl toxunulmaz qalır")]
    public async Task Secure_DropTablePayload_Harmless()
    {
        var bob = await BobAsync();
        var r = await bob.GetAsync($"/api/accounts/{DemoData.BobAznAccountId}/transactions?search={Uri.EscapeDataString("'; DROP TABLE accounts; --")}");
        Assert.Equal(HttpStatusCode.OK, r.StatusCode);
        Assert.Equal(3, await CountAsync("SELECT count(*) FROM accounts"));
    }

    [Fact(DisplayName = "SQLI-04 [TƏHLÜKƏSİZ] LIKE xüsusi simvolları (% və _) literal kimi axtarılır")]
    public async Task Secure_LikeWildcardsEscaped()
    {
        var bob = await BobAsync();
        var all = await bob.GetFromJsonAsync<JsonElement>($"/api/accounts/{DemoData.BobAznAccountId}/transactions?search=%25");
        Assert.Equal(0, all.GetProperty("totalCount").GetInt64());
        var normal = await bob.GetFromJsonAsync<JsonElement>($"/api/accounts/{DemoData.BobAznAccountId}/transactions?search=Açılış");
        Assert.Equal(1, normal.GetProperty("totalCount").GetInt64());
    }

    [Fact(DisplayName = "ERR-01 Gözlənilməz xəta (500) — SQL, stack trace, tip adları cavabda yoxdur; traceId var")]
    public async Task UnhandledError_DoesNotLeakDetails()
    {
        var bob = await BobAsync();
        // Zəif endpoint-də sintaksis xətası yaradırıq — hətta orada da xəta emalı təhlükəsizdir
        var r = await bob.GetAsync($"/api/demo/vulnerable/accounts/{DemoData.BobAznAccountId}/transactions?search={Uri.EscapeDataString("'")}");
        var body = await r.Content.ReadAsStringAsync();
        Log($"{(int)r.StatusCode}: {body}");

        Assert.Equal(HttpStatusCode.InternalServerError, r.StatusCode);
        Assert.Equal("application/problem+json", r.Content.Headers.ContentType?.MediaType);
        foreach (var leak in new[] { "Npgsql", "PostgresException", "syntax", "SELECT", "ledger_entries", " at ", ".cs:line" })
            Assert.DoesNotContain(leak, body, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("traceId", body);
        // Tam detal yalnız server jurnalındadır
        Assert.Contains(Factory.Logs.Messages, m => m.Contains("Unhandled exception") && m.Contains("PostgresException"));
    }

    [Fact(DisplayName = "ERR-02 Pozulmuş JSON — 400, daxili məlumat ifşa olunmur")]
    public async Task MalformedJson_Handled()
    {
        var alice = await AliceAsync();
        var r = await RawTransferAsync(alice, "{\"amount\": 10, ", Guid.NewGuid().ToString());
        var body = await r.Content.ReadAsStringAsync();
        Assert.Equal(HttpStatusCode.BadRequest, r.StatusCode);
        Assert.DoesNotContain("System.Text.Json", body);
        Assert.DoesNotContain("SecureBank.Api", body);
    }

    [Fact(DisplayName = "HDR-01 Təhlükəsizlik başlıqları mövcuddur (nosniff, DENY, CSP, no-store)")]
    public async Task SecurityHeaders_Present()
    {
        var alice = await AliceAsync();
        var r = await alice.GetAsync("/api/accounts");
        Assert.Equal("nosniff", r.Headers.GetValues("X-Content-Type-Options").Single());
        Assert.Equal("DENY", r.Headers.GetValues("X-Frame-Options").Single());
        Assert.Contains("default-src 'none'", r.Headers.GetValues("Content-Security-Policy").Single());
        Assert.True(r.Headers.CacheControl?.NoStore);
        Assert.False(r.Headers.Contains("Server"));
    }

    [Fact(DisplayName = "LOG-01 Parol və JWT token heç vaxt jurnala yazılmır")]
    public async Task Logs_DoNotContainSecrets()
    {
        var client = Factory.CreateClient();
        var resp = await client.PostAsJsonAsync("/api/auth/login", new { username = "alice", password = DemoData.AlicePassword });
        var token = (await resp.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("accessToken").GetString()!;
        await client.PostAsJsonAsync("/api/auth/login", new { username = "alice", password = "WrongSecret#123" });

        var all = string.Join("\n", Factory.Logs.Messages);
        Assert.DoesNotContain(DemoData.AlicePassword, all);
        Assert.DoesNotContain("WrongSecret#123", all);
        Assert.DoesNotContain(token, all);
        Assert.DoesNotContain(token.Split('.')[2], all); // imza hissəsi də
    }

    [Fact(DisplayName = "CFG-01 Production mühitində zəif demo endpoint-lər və Swagger əlçatan deyil — 404")]
    public async Task Production_DisablesDemoAndSwagger()
    {
        await using var prod = new ProductionLikeFactory();
        var client = prod.CreateClient();
        var login = await client.PostAsJsonAsync("/api/auth/login", new { username = "bob", password = DemoData.BobPassword });
        var token = (await login.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("accessToken").GetString();
        client.DefaultRequestHeaders.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", token);

        var demo = await client.GetAsync($"/api/demo/vulnerable/accounts/{DemoData.AliceAznAccountId}");
        var swagger = await client.GetAsync("/swagger/v1/swagger.json");
        Log($"Production: zəif endpoint → {(int)demo.StatusCode}, swagger → {(int)swagger.StatusCode}");

        Assert.Equal(HttpStatusCode.NotFound, demo.StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, swagger.StatusCode);
    }
}
