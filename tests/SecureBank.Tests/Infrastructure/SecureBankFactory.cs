using System.Collections.Concurrent;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using SecureBank.Api.Data;

namespace SecureBank.Tests.Infrastructure;

/// <summary>
/// Test mühiti: API real PostgreSQL bazası (securebank_test) ilə yaddaşda (TestServer) işə salınır.
/// Bağlantı sətri SECUREBANK_TEST_DB mühit dəyişənindən götürülür.
/// </summary>
public class SecureBankFactory : WebApplicationFactory<Program>
{
    public const string Issuer = "https://securebank.local";
    public const string Audience = "securebank-api";
    public const string SigningKey = "TEST-ONLY-signing-key-9f8e7d6c5b4a3210-not-for-production";
    public const string AuditKey = "TEST-ONLY-audit-hmac-key-0123456789abcdef-not-for-production";

    public static string ConnectionString =>
        Environment.GetEnvironmentVariable("SECUREBANK_TEST_DB")
        ?? "Host=localhost;Port=5432;Database=securebank_test;Username=securebank;Password=DevOnly_ChangeMe_123!";

    public InMemoryLogSink Logs { get; } = new();

    protected virtual IDictionary<string, string> Overrides => new Dictionary<string, string>();

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment("Testing");
        var settings = new Dictionary<string, string>
        {
            ["ConnectionStrings:BankDb"] = ConnectionString,
            ["Jwt:Issuer"] = Issuer,
            ["Jwt:Audience"] = Audience,
            ["Jwt:SigningKey"] = SigningKey,
            ["Audit:HmacKey"] = AuditKey,
            ["DemoMode:EnableVulnerableEndpoints"] = "true",
            ["DemoMode:SeedDemoData"] = "true",
            ["DemoMode:VulnerableDelayMs"] = "300",
            // Funksional testlərdə limitlər yüksəkdir; rate limit ayrıca testdə yoxlanılır.
            ["RateLimiting:LoginPermitLimit"] = "100000",
            ["RateLimiting:TransferPermitLimit"] = "100000",
            ["RateLimiting:GlobalPermitLimit"] = "100000",
        };
        foreach (var (k, v) in Overrides) settings[k] = v;
        foreach (var (k, v) in settings) builder.UseSetting(k, v);

        builder.ConfigureLogging(l => l.AddProvider(Logs));
    }

    public Task ResetDatabaseAsync() => Services.GetRequiredService<DataSeeder>().ResetAsync();
}

/// <summary>Rate limiting testi üçün aşağı limitli ayrıca mühit.</summary>
public sealed class StrictRateLimitFactory : SecureBankFactory
{
    protected override IDictionary<string, string> Overrides => new Dictionary<string, string>
    {
        ["RateLimiting:LoginPermitLimit"] = "3",
        ["RateLimiting:LoginWindowSeconds"] = "60",
        ["RateLimiting:TransferPermitLimit"] = "3",
        ["RateLimiting:TransferWindowSeconds"] = "60",
    };
}

/// <summary>Jurnala yazılan bütün mesajları toplayır — parol/token sızmasını yoxlamaq üçün.</summary>
public sealed class InMemoryLogSink : ILoggerProvider
{
    public ConcurrentQueue<string> Messages { get; } = new();

    public ILogger CreateLogger(string categoryName) => new SinkLogger(this, categoryName);
    public void Dispose() { }

    private sealed class SinkLogger(InMemoryLogSink sink, string category) : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
            sink.Messages.Enqueue($"{logLevel} {category}: {formatter(state, exception)} {exception}");
    }
}

/// <summary>Production konfiqurasiyası (DemoMode parametrləri açıq olsa belə zəif endpoint-lər işləməməlidir).</summary>
public sealed class ProductionLikeFactory : SecureBankFactory
{
    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        base.ConfigureWebHost(builder);
        builder.UseEnvironment("Production");
    }
}

[CollectionDefinition(Name)]
public sealed class DatabaseCollection : ICollectionFixture<SecureBankFactory>
{
    public const string Name = "Database";
}
