using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using Dapper;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using SecureBank.Api.Data;
using SecureBank.Tests.Infrastructure;
using Xunit.Abstractions;

namespace SecureBank.Tests;

/// <summary>JWT autentifikasiyası, rol/siyasət əsaslı avtorizasiya, brute-force müdafiəsi, parol saxlanması.</summary>
public sealed class AuthenticationTests(SecureBankFactory factory, ITestOutputHelper output)
    : IntegrationTestBase(factory, output)
{
    private static string CreateToken(string key, string issuer, string audience, DateTime expires, Guid? sub = null, string role = "Customer")
    {
        var now = expires.AddMinutes(-15);
        return new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = issuer,
            Audience = audience,
            IssuedAt = now,
            NotBefore = now,
            Expires = expires,
            SigningCredentials = new SigningCredentials(new SymmetricSecurityKey(Encoding.UTF8.GetBytes(key)), SecurityAlgorithms.HmacSha256),
            Subject = new ClaimsIdentity(new[]
            {
                new Claim("sub", (sub ?? DemoData.AliceId).ToString()),
                new Claim("unique_name", "alice"),
                new Claim("role", role),
            }),
        });
    }

    private async Task<HttpStatusCode> CallWithTokenAsync(string token)
    {
        var client = Factory.CreateClient();
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return (await client.GetAsync("/api/accounts")).StatusCode;
    }

    [Fact(DisplayName = "AUTH-01 Token olmadan qorunan endpoint — 401")]
    public async Task NoToken_Unauthorized()
    {
        var r = await Factory.CreateClient().GetAsync("/api/accounts");
        Assert.Equal(HttpStatusCode.Unauthorized, r.StatusCode);
    }

    [Fact(DisplayName = "AUTH-02 Düzgün token — 200; imzası dəyişdirilmiş token — 401")]
    public async Task TamperedSignature_Unauthorized()
    {
        var valid = CreateToken(SecureBankFactory.SigningKey, SecureBankFactory.Issuer, SecureBankFactory.Audience, DateTime.UtcNow.AddMinutes(10));
        Assert.Equal(HttpStatusCode.OK, await CallWithTokenAsync(valid));

        // Payload-da rolu Admin-ə dəyişirik, imzanı saxlayırıq
        var parts = valid.Split('.');
        var payload = Encoding.UTF8.GetString(Base64UrlEncoder.DecodeBytes(parts[1])).Replace("\"Customer\"", "\"Admin\"");
        var tampered = $"{parts[0]}.{Base64UrlEncoder.Encode(payload)}.{parts[2]}";
        Assert.Equal(HttpStatusCode.Unauthorized, await CallWithTokenAsync(tampered));
    }

    [Fact(DisplayName = "AUTH-03 Başqa açarla imzalanmış token — 401")]
    public async Task WrongKey_Unauthorized()
    {
        var forged = CreateToken("attacker-controlled-key-0123456789-abcdefghij", SecureBankFactory.Issuer, SecureBankFactory.Audience, DateTime.UtcNow.AddMinutes(10));
        Assert.Equal(HttpStatusCode.Unauthorized, await CallWithTokenAsync(forged));
    }

    [Fact(DisplayName = "AUTH-04 Müddəti bitmiş token — 401")]
    public async Task Expired_Unauthorized()
    {
        var expired = CreateToken(SecureBankFactory.SigningKey, SecureBankFactory.Issuer, SecureBankFactory.Audience, DateTime.UtcNow.AddMinutes(-5));
        Assert.Equal(HttpStatusCode.Unauthorized, await CallWithTokenAsync(expired));
    }

    [Fact(DisplayName = "AUTH-05 Yanlış issuer və ya audience — 401")]
    public async Task WrongIssuerOrAudience_Unauthorized()
    {
        var exp = DateTime.UtcNow.AddMinutes(10);
        Assert.Equal(HttpStatusCode.Unauthorized, await CallWithTokenAsync(CreateToken(SecureBankFactory.SigningKey, "https://evil.example", SecureBankFactory.Audience, exp)));
        Assert.Equal(HttpStatusCode.Unauthorized, await CallWithTokenAsync(CreateToken(SecureBankFactory.SigningKey, SecureBankFactory.Issuer, "other-api", exp)));
    }

    [Fact(DisplayName = "AUTH-06 \"alg\": \"none\" (imzasız) token — 401")]
    public async Task AlgNone_Unauthorized()
    {
        static string B64(object o) => Base64UrlEncoder.Encode(JsonSerializer.Serialize(o));
        var exp = DateTimeOffset.UtcNow.AddMinutes(10).ToUnixTimeSeconds();
        var token = $"{B64(new { alg = "none", typ = "JWT" })}.{B64(new { sub = DemoData.AliceId, role = "Admin", iss = SecureBankFactory.Issuer, aud = SecureBankFactory.Audience, exp })}.";
        Assert.Equal(HttpStatusCode.Unauthorized, await CallWithTokenAsync(token));
    }

    [Fact(DisplayName = "AUTH-07 Rol əsaslı avtorizasiya: müştəri audit jurnalına, admin köçürməyə çıxa bilmir — 403")]
    public async Task RoleBasedAuthorization()
    {
        var alice = await AliceAsync();
        var admin = await AdminAsync();
        var auditor = await AuditorAsync();

        Assert.Equal(HttpStatusCode.Forbidden, (await alice.GetAsync("/api/admin/audit-logs")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await auditor.GetAsync("/api/admin/audit-logs")).StatusCode);
        // Vəzifələrin bölgüsü: admin müştəri adından köçürmə edə bilməz, auditor pul əlavə edə bilməz
        Assert.Equal(HttpStatusCode.Forbidden, (await SecureTransferAsync(admin, DemoData.AliceAznAccountId, DemoData.BobAznNumber, 1m)).StatusCode);
        var dep = new HttpRequestMessage(HttpMethod.Post, $"/api/admin/accounts/{DemoData.AliceAznAccountId}/deposits")
        { Content = JsonContent.Create(new { amount = 1000m, description = "icazəsiz" }) };
        dep.Headers.Add("Idempotency-Key", Guid.NewGuid().ToString());
        Assert.Equal(HttpStatusCode.Forbidden, (await auditor.SendAsync(dep)).StatusCode);
    }

    [Fact(DisplayName = "AUTH-08 Qeydiyyatda \"role\": \"Admin\" göndərilir — 400 (Mass Assignment / vertikal imtiyaz)")]
    public async Task Register_CannotSetRole()
    {
        var client = Factory.CreateClient();
        var bad = await client.PostAsJsonAsync("/api/auth/register",
            new { username = "mallory", fullName = "Mallory", password = "Str0ng#Passw0rd!", role = "Admin" });
        Assert.Equal(HttpStatusCode.BadRequest, bad.StatusCode);

        var ok = await client.PostAsJsonAsync("/api/auth/register",
            new { username = "mallory", fullName = "Mallory", password = "Str0ng#Passw0rd!" });
        var user = await ok.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(HttpStatusCode.Created, ok.StatusCode);
        Assert.Equal("Customer", user.GetProperty("role").GetString());
    }

    [Fact(DisplayName = "AUTH-09 Zəif parol qəbul edilmir — 400")]
    public async Task Register_WeakPassword()
    {
        var r = await Factory.CreateClient().PostAsJsonAsync("/api/auth/register",
            new { username = "weak", fullName = "Weak User", password = "12345678" });
        Assert.Equal(HttpStatusCode.BadRequest, r.StatusCode);
    }

    [Fact(DisplayName = "AUTH-10 5 uğursuz girişdən sonra hesab bloklanır; mesaj mövcud olmayan istifadəçi ilə eynidir")]
    public async Task Lockout_AfterFailedAttempts()
    {
        var client = Factory.CreateClient();
        for (var i = 0; i < 5; i++)
            Assert.Equal(HttpStatusCode.Unauthorized,
                (await client.PostAsJsonAsync("/api/auth/login", new { username = "bob", password = $"wrong-{i}" })).StatusCode);

        var correct = await client.PostAsJsonAsync("/api/auth/login", new { username = "bob", password = DemoData.BobPassword });
        var unknown = await client.PostAsJsonAsync("/api/auth/login", new { username = "no_such_user", password = "x" });
        var d1 = (await correct.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("detail").GetString();
        var d2 = (await unknown.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("detail").GetString();
        Log($"Doğru parolla (bloklanmış): {(int)correct.StatusCode} \"{d1}\"; naməlum istifadəçi: {(int)unknown.StatusCode} \"{d2}\"");

        Assert.Equal(HttpStatusCode.Unauthorized, correct.StatusCode);
        Assert.Equal(d1, d2);
    }

    [Fact(DisplayName = "AUTH-11 Parollar PBKDF2 heşi ilə saxlanılır, açıq mətn bazada yoxdur")]
    public async Task Passwords_AreHashed()
    {
        await using var db = await DbAsync();
        var hash = await db.ExecuteScalarAsync<string>("SELECT password_hash FROM users WHERE username = 'alice'");
        Log($"password_hash (ilk 20 simvol): {hash![..20]}...");
        Assert.DoesNotContain(DemoData.AlicePassword, hash);
        Assert.StartsWith("AQAAAA", hash); // ASP.NET Core Identity v3 formatı (PBKDF2)
    }

    [Fact(DisplayName = "AUTH-12 Rate limiting: limitdən artıq giriş cəhdi — 429 + Retry-After")]
    public async Task RateLimit_Login()
    {
        await using var strict = new StrictRateLimitFactory();
        var client = strict.CreateClient();
        var codes = new List<int>();
        HttpResponseMessage? last = null;
        for (var i = 0; i < 5; i++)
        {
            last = await client.PostAsJsonAsync("/api/auth/login", new { username = "nobody", password = "x" });
            codes.Add((int)last.StatusCode);
        }
        Log($"Ardıcıl 5 cəhd (limit=3): {string.Join(", ", codes)}");

        Assert.Equal(new[] { 401, 401, 401, 429, 429 }, codes);
        Assert.True(last!.Headers.Contains("Retry-After"));
    }
}
