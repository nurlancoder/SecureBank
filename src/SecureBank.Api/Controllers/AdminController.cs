using System.ComponentModel.DataAnnotations;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using SecureBank.Api.Dtos;
using SecureBank.Api.Security;
using SecureBank.Api.Services;

namespace SecureBank.Api.Controllers;

/// <summary>İnzibati əməliyyatlar və maliyyə auditi (rol əsaslı avtorizasiya).</summary>
[Route("api/admin")]
[Tags("4. İnzibati / Audit")]
public sealed class AdminController(AuditService audit, TransferService transfers) : ApiControllerBase
{
    /// <summary>Audit jurnalı (yalnız Admin və Auditor).</summary>
    [HttpGet("audit-logs")]
    [Authorize(Policy = AuthPolicies.AuditReader)]
    [ProducesResponseType<PagedResponse<AuditLogResponse>>(StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status403Forbidden)]
    public async Task<ActionResult<PagedResponse<AuditLogResponse>>> AuditLogs(
        [FromQuery, Range(1, 10_000)] int page = 1,
        [FromQuery, Range(1, 200)] int pageSize = 50,
        CancellationToken ct = default) =>
        Ok(await audit.GetPageAsync(page, pageSize, ct));

    /// <summary>Audit jurnalının bütövlüyünü yoxlayır (HMAC hash zənciri).</summary>
    [HttpGet("audit-logs/verify")]
    [Authorize(Policy = AuthPolicies.AuditReader)]
    [ProducesResponseType<AuditVerificationResponse>(StatusCodes.Status200OK)]
    public async Task<ActionResult<AuditVerificationResponse>> VerifyAudit(CancellationToken ct) =>
        Ok(await audit.VerifyChainAsync(ct));

    /// <summary>Kassada nağd mədaxil — hesabın balansını artırır (yalnız Admin, idempotent).</summary>
    [HttpPost("accounts/{accountId:guid}/deposits")]
    [Authorize(Policy = AuthPolicies.Admin)]
    [ProducesResponseType<DepositResponse>(StatusCodes.Status201Created)]
    [ProducesResponseType(StatusCodes.Status403Forbidden)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status404NotFound)]
    public async Task<IActionResult> Deposit(
        Guid accountId,
        [FromHeader(Name = "Idempotency-Key")] string? idempotencyKey,
        [FromBody] DepositRequest request,
        CancellationToken ct)
    {
        var result = await transfers.DepositAsync(User.GetUserId(), User.GetUsername(), ClientIp,
            idempotencyKey ?? "", accountId, request, ct);
        return FromIdempotent(result);
    }
}
