using System.Data;
using System.Text.Json;
using System.Text.RegularExpressions;
using Dapper;
using Microsoft.AspNetCore.Mvc;
using Npgsql;
using SecureBank.Api.Domain;
using SecureBank.Api.Infrastructure;

namespace SecureBank.Api.Services;

/// <summary>Biznes əməliyyatının nəticəsi: HTTP status + cavab gövdəsi (uğur və ya ProblemDetails).</summary>
public sealed record OperationOutcome(int StatusCode, object Body, Guid? ResourceId = null)
{
    public static OperationOutcome Created(object body, Guid id) => new(StatusCodes.Status201Created, body, id);
    public static OperationOutcome Ok(object body, Guid? id = null) => new(StatusCodes.Status200OK, body, id);

    public static OperationOutcome Fail(int status, string errorCode, string detail)
    {
        var title = status switch
        {
            404 => "Resurs tapılmadı",
            409 => "Münaqişə",
            422 => "Biznes qaydası pozuldu",
            _ => "Sorğu rədd edildi",
        };
        return new(status, ProblemFactory.Create(status, title, detail, errorCode));
    }

    public bool IsSuccess => StatusCode is >= 200 and < 300;
}

/// <summary>HTTP cavabına çevriləcək idempotent nəticə.</summary>
public sealed record IdempotentResult(int StatusCode, string Body, bool Replayed, Guid? ResourceId);

/// <summary>
/// Idempotency mexanizmi (IETF draft "Idempotency-Key HTTP Header Field" yanaşması):
///  1. Əməliyyatla EYNİ tranzaksiyada (user_id, key) üçün qeyd yaradılır (INSERT … ON CONFLICT DO NOTHING).
///  2. Eyni açarla paralel sorğu gəlsə, PostgreSQL ikinci INSERT-i birincinin tranzaksiyası bitənə qədər gözlədir.
///  3. Açar artıq varsa — əməliyyat YENİDƏN İCRA OLUNMUR, ilk cavab eynilə qaytarılır.
///  4. Eyni açar fərqli sorğu gövdəsi ilə göndərilərsə — 422 (açarın sui-istifadəsi).
/// </summary>
public sealed partial class IdempotencyExecutor(NpgsqlDataSource dataSource, AuditService audit, ILogger<IdempotencyExecutor> logger)
{
    public static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    [GeneratedRegex("^[A-Za-z0-9_-]{16,64}$")]
    private static partial Regex KeyFormat();

    public static void ValidateKey(string? key)
    {
        if (string.IsNullOrWhiteSpace(key))
            throw new BadRequestException("idempotency_key_required", "Idempotency-Key başlığı mütləqdir (məs. yeni UUID).");
        if (!KeyFormat().IsMatch(key))
            throw new BadRequestException("idempotency_key_invalid", "Idempotency-Key 16–64 simvol olmalıdır: hərf, rəqəm, '-' və ya '_'.");
    }

    public async Task<IdempotentResult> ExecuteAsync(
        Guid userId,
        string username,
        string? ip,
        string idempotencyKey,
        string endpoint,
        string requestHash,
        Func<NpgsqlConnection, NpgsqlTransaction, Task<OperationOutcome>> operation,
        CancellationToken ct)
    {
        ValidateKey(idempotencyKey);

        await using var conn = await dataSource.OpenConnectionAsync(ct);
        await using (var tx = await conn.BeginTransactionAsync(IsolationLevel.ReadCommitted, ct))
        {
            var claimed = await conn.ExecuteAsync("""
                INSERT INTO idempotency_records (user_id, idem_key, endpoint, request_hash)
                VALUES (@userId, @idempotencyKey, @endpoint, @requestHash)
                ON CONFLICT (user_id, idem_key) DO NOTHING
                """, new { userId, idempotencyKey, endpoint, requestHash }, tx);

            if (claimed == 1)
            {
                OperationOutcome outcome;
                try
                {
                    outcome = await operation(conn, tx);
                }
                catch (PostgresException ex) when (ex.SqlState is PostgresErrorCodes.DeadlockDetected or PostgresErrorCodes.SerializationFailure)
                {
                    await tx.RollbackAsync(ct);
                    logger.LogWarning("Concurrency conflict ({SqlState}) for user {UserId}", ex.SqlState, userId);
                    throw new ConflictException("concurrency_conflict", "Əməliyyat paralel sorğu ilə toqquşdu. Eyni Idempotency-Key ilə yenidən cəhd edin.");
                }

                var body = JsonSerializer.Serialize(outcome.Body, outcome.Body.GetType(), Json);
                await conn.ExecuteAsync("""
                    UPDATE idempotency_records
                    SET response_status = @status, response_body = @body, resource_id = @resourceId
                    WHERE user_id = @userId AND idem_key = @idempotencyKey
                    """, new { status = outcome.StatusCode, body, resourceId = outcome.ResourceId, userId, idempotencyKey }, tx);

                await tx.CommitAsync(ct);
                return new IdempotentResult(outcome.StatusCode, body, false, outcome.ResourceId);
            }

            await tx.RollbackAsync(ct);
        }

        // Açar artıq istifadə olunub — saxlanılmış cavabı qaytarırıq (əməliyyat təkrar icra olunmur).
        var record = await conn.QuerySingleOrDefaultAsync<IdempotencyRecord>(
            "SELECT * FROM idempotency_records WHERE user_id = @userId AND idem_key = @idempotencyKey",
            new { userId, idempotencyKey });

        if (record is null || record.ResponseStatus is null || record.ResponseBody is null)
            throw new ConflictException("idempotency_in_progress", "Bu açarla əməliyyat hələ emal olunur. Bir azdan yenidən cəhd edin.");

        if (record.Endpoint != endpoint || !HashUtil.FixedTimeEquals(record.RequestHash, requestHash))
        {
            await audit.AppendStandaloneAsync(new AuditEntry("IDEMPOTENCY_KEY_MISUSE", false, userId, username, "IdempotencyKey",
                idempotencyKey, ip, new { endpoint }), ct);
            throw new BusinessRuleException("idempotency_key_reused",
                "Bu Idempotency-Key artıq başqa məzmunlu sorğu üçün istifadə olunub. Yeni əməliyyat üçün yeni açar yaradın.");
        }

        await audit.AppendStandaloneAsync(new AuditEntry("IDEMPOTENT_REPLAY", true, userId, username, "IdempotencyKey",
            idempotencyKey, ip, new { endpoint, originalStatus = record.ResponseStatus, resourceId = record.ResourceId }), ct);

        return new IdempotentResult(record.ResponseStatus.Value, record.ResponseBody, true, record.ResourceId);
    }
}
