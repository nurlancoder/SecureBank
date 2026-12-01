using System.Reflection;
using Dapper;
using Npgsql;

namespace SecureBank.Api.Data;

/// <summary>
/// Sadə miqrasiya mexanizmi: assembly-yə daxil edilmiş SQL skriptlərini ad sırası ilə,
/// hər birini ayrıca tranzaksiyada bir dəfə icra edir. Paralel işə salınmaya qarşı advisory lock istifadə olunur.
/// </summary>
public sealed class DatabaseMigrator(NpgsqlDataSource dataSource, ILogger<DatabaseMigrator> logger)
{
    private const long MigrationLockId = 7_340_001;

    public async Task MigrateAsync(CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await conn.ExecuteAsync("SELECT pg_advisory_lock(@id)", new { id = MigrationLockId });
        try
        {
            await conn.ExecuteAsync("""
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    script_name VARCHAR(200) PRIMARY KEY,
                    applied_at  TIMESTAMPTZ NOT NULL DEFAULT now()
                )
                """);

            var applied = (await conn.QueryAsync<string>("SELECT script_name FROM schema_migrations")).ToHashSet();
            var assembly = Assembly.GetExecutingAssembly();
            var scripts = assembly.GetManifestResourceNames()
                .Where(n => n.EndsWith(".sql", StringComparison.OrdinalIgnoreCase) && n.Contains(".Migrations."))
                .OrderBy(n => n, StringComparer.Ordinal);

            foreach (var resource in scripts)
            {
                var name = resource[(resource.IndexOf(".Migrations.", StringComparison.Ordinal) + ".Migrations.".Length)..];
                if (applied.Contains(name)) continue;

                await using var stream = assembly.GetManifestResourceStream(resource)!;
                using var reader = new StreamReader(stream);
                var sql = await reader.ReadToEndAsync(ct);

                await using var tx = await conn.BeginTransactionAsync(ct);
                await conn.ExecuteAsync(sql, transaction: tx);
                await conn.ExecuteAsync("INSERT INTO schema_migrations (script_name) VALUES (@name)", new { name }, tx);
                await tx.CommitAsync(ct);
                logger.LogInformation("Applied migration {Script}", name);
            }
        }
        finally
        {
            await conn.ExecuteAsync("SELECT pg_advisory_unlock(@id)", new { id = MigrationLockId });
        }
    }
}
