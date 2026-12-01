using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using SecureBank.Api.Dtos;
using SecureBank.Api.Security;
using SecureBank.Api.Services;

namespace SecureBank.Api.Controllers;

/// <summary>Pul köçürmələri.</summary>
[Route("api/transfers")]
[Authorize(Policy = AuthPolicies.Customer)]
[Tags("3. Köçürmələr")]
public sealed class TransfersController(TransferService transfers) : ApiControllerBase
{
    /// <summary>Yeni köçürmə (atomar, idempotent, race-condition-a davamlı).</summary>
    /// <remarks>
    /// **Idempotency-Key** başlığı mütləqdir — hər yeni köçürmə üçün yeni UUID yaradın.
    /// Eyni açarla təkrar göndərilən sorğu yeni ödəniş yaratmır, ilk cavab qaytarılır
    /// (`Idempotent-Replayed: true` başlığı ilə).
    ///
    /// Nümunə: alice (100 AZN) → bob, 80 AZN:
    ///
    ///     {
    ///       "fromAccountId": "20000000-0000-0000-0000-000000000001",
    ///       "toAccountNumber": "AZ21SBNK00000000000000000003",
    ///       "amount": 80.00,
    ///       "currency": "AZN",
    ///       "description": "Test köçürmə"
    ///     }
    /// </remarks>
    /// <param name="idempotencyKey">Unikal açar (16–64 simvol), məs. UUID</param>
    /// <param name="request">Köçürmə məlumatları</param>
    /// <param name="ct"></param>
    /// <response code="201">Köçürmə icra olundu</response>
    /// <response code="400">Validasiya xətası (mənfi/sıfır məbləğ, 2-dən çox onluq, açar yoxdur və s.)</response>
    /// <response code="404">Göndərən hesab sizə məxsus deyil və ya alıcı tapılmadı</response>
    /// <response code="422">Kifayət qədər vəsait yoxdur, limit aşılır, valyuta uyğun deyil, açar təkrar istifadə olunub</response>
    /// <response code="429">Çox sayda sorğu</response>
    [HttpPost]
    [EnableRateLimiting(RateLimitPolicies.Transfers)]
    [ProducesResponseType<TransferResponse>(StatusCodes.Status201Created)]
    [ProducesResponseType<ValidationProblemDetails>(StatusCodes.Status400BadRequest)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status404NotFound)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status422UnprocessableEntity)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status429TooManyRequests)]
    public async Task<IActionResult> Create(
        [FromHeader(Name = "Idempotency-Key")] string? idempotencyKey,
        [FromBody] CreateTransferRequest request,
        CancellationToken ct)
    {
        var result = await transfers.CreateTransferAsync(
            User.GetUserId(), User.GetUsername(), ClientIp, idempotencyKey ?? "", request, ct);
        return FromIdempotent(result, "/api/transfers/{0}");
    }

    /// <summary>Köçürmə detalları (yalnız göndərən və ya alan tərəf görə bilər).</summary>
    [HttpGet("{transferId:guid}")]
    [ProducesResponseType<TransferDetailsResponse>(StatusCodes.Status200OK)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status404NotFound)]
    public async Task<ActionResult<TransferDetailsResponse>> Get(Guid transferId, CancellationToken ct) =>
        Ok(await transfers.GetTransferAsync(User.GetUserId(), transferId, ct));
}
