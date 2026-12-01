using System.Text.Json;
using Dapper;
using Microsoft.Extensions.Options;
using Npgsql;
using SecureBank.Api.Domain;
using SecureBank.Api.Dtos;
using SecureBank.Api.Infrastructure;

namespace SecureBank.Api.Services;

public sealed record AuditEntry(
    string Action,
    bool Success,
    Guid? UserId = null,
    string? Username = null,
    string? EntityType = null,
    string? EntityId = null,
    string? IpAddress = null,
    object? Details = null);

/// <summary>
/// Maliyyə audit jurnalı.
/// • Hər yazı əvvəlkinin hash-i ilə zəncirlənir: hash = HMAC-SHA256(key, prev_hash + sətrin məzmunu).
/// • HMAC açarı bazada deyil, konfiqurasiyada saxlanılır — DB-yə çıxışı olan şəxs zənciri yenidən hesablaya bilməz.
/// • Biznes əməliyyatı ilə EYNİ tranzaksiyada yazılır: köçürmə varsa, audit də var (və əksinə).
/// </summary>
public sealed class AuditService(NpgsqlDataSource dataSource, IOptions<AuditOptions> options)
{
    private const long AuditChainLockId = 7_340_002;
    public const string GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000";
    private readonly string _key = options.Value.HmacKey;

    /// <summary>Mövcud tranzaksiya daxilində audit yazısı əlavə edir.</summary>
    public async Task AppendAsync(NpgsqlConnection conn, NpgsqlTransaction tx, AuditEntry e)
    {
        // Zəncirin ardıcıllığını qorumaq üçün qısa müddətli kilid (tranzaksiya bitəndə avtomatik açılır).
        await conn.ExecuteAsync("SELECT pg_advisory_xact_lock(@id)", new { id = AuditChainLockId }, tx);

        var prevHash = await conn.ExecuteScalarAsync<string?>(
            "SELECT hash FROM audit_logs ORDER BY id DESC LIMIT 1", transaction: tx) ?? GenesisHash;

        var log = new AuditLog
        {
            OccurredAt = HashUtil.UtcNowMicros(),
            UserId = e.UserId,
            Username = e.Username,
            Action = e.Action,
            EntityType = e.EntityType,
            EntityId = e.EntityId,
            IpAddress = e.IpAddress,
            Success = e.Success,
            Details = e.Details is null ? null : JsonSerializer.Serialize(e.Details),
            PrevHash = prevHash,
        };
        log.Hash = ComputeHash(log);

        await conn.ExecuteAsync("""
            INSERT INTO audit_logs (occurred_at, user_id, username, action, entity_type, entity_id,
                                    ip_address, success, details, prev_hash, hash)
            VALUES (@OccurredAt, @UserId, @Username, @Action, @EntityType, @EntityId,
                    @IpAddress, @Success, @Details, @PrevHash, @Hash)
            """, log, tx);
    }

    /// <summary>Ayrıca tranzaksiyada audit yazısı (məs. uğursuz giriş cəhdləri üçün).</summary>
    public async Task AppendStandaloneAsync(AuditEntry e, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using var tx = await conn.BeginTransactionAsync(ct);
        await AppendAsync(conn, tx, e);
        await tx.CommitAsync(ct);
    }

    public string ComputeHash(AuditLog log)
    {
        // JSON massivi kanonik və birmənalı formadır (ayırıcı simvol problemi yoxdur).
        var canonical = JsonSerializer.Serialize(new object?[]
        {
            log.PrevHash,
            log.OccurredAt.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss.ffffff'Z'", System.Globalization.CultureInfo.InvariantCulture),
            log.UserId?.ToString(),
            log.Username,
            log.Action,
            log.EntityType,
            log.EntityId,
            log.IpAddress,
            log.Success,
            log.Details,
        });
        return HashUtil.HmacSha256Hex(_key, canonical);
    }

    /// <summary>Bütün zənciri yoxlayır: dəyişdirilmiş və ya silinmiş sətir aşkarlanır.</summary>
    public async Task<AuditVerificationResponse> VerifyChainAsync(CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        var rows = await conn.QueryAsync<AuditLog>("SELECT * FROM audit_logs ORDER BY id");

        var expectedPrev = GenesisHash;
        long checkedCount = 0;
        foreach (var row in rows)
        {
            checkedCount++;
            if (!HashUtil.FixedTimeEquals(row.PrevHash, expectedPrev))
                return new(false, checkedCount, row.Id, $"Zəncir qırılıb: #{row.Id} yazısından əvvəlki sətir silinib və ya dəyişdirilib.");
            if (!HashUtil.FixedTimeEquals(row.Hash, ComputeHash(row)))
                return new(false, checkedCount, row.Id, $"#{row.Id} yazısının məzmunu dəyişdirilib (HMAC uyğun gəlmir).");
            expectedPrev = row.Hash;
        }
        return new(true, checkedCount, null, "Audit jurnalı bütövdür.");
    }

    public async Task<PagedResponse<AuditLogResponse>> GetPageAsync(int page, int pageSize, CancellationToken ct = default)
    {
        await using var conn = await dataSource.OpenConnectionAsync(ct);
        var total = await conn.ExecuteScalarAsync<long>("SELECT count(*) FROM audit_logs");
        var items = await conn.QueryAsync<AuditLogResponse>("""
            SELECT id, occurred_at, user_id, username, action, entity_type, entity_id, ip_address, success, details
            FROM audit_logs ORDER BY id DESC LIMIT @take OFFSET @skip
            """, new { take = pageSize, skip = (page - 1) * pageSize });
        return new(items.ToList(), page, pageSize, total);
    }
}
