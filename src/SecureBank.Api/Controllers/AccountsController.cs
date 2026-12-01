using System.ComponentModel.DataAnnotations;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using SecureBank.Api.Dtos;
using SecureBank.Api.Security;
using SecureBank.Api.Services;

namespace SecureBank.Api.Controllers;

/// <summary>Müştərinin öz hesabları və əməliyyat tarixçəsi.</summary>
[Route("api/accounts")]
[Authorize(Policy = AuthPolicies.Customer)]
[Tags("2. Hesablar")]
public sealed class AccountsController(AccountService accounts) : ApiControllerBase
{
    /// <summary>Cari istifadəçinin bütün hesabları.</summary>
    [HttpGet]
    [ProducesResponseType<IReadOnlyList<AccountResponse>>(StatusCodes.Status200OK)]
    public async Task<ActionResult<IReadOnlyList<AccountResponse>>> GetMine(CancellationToken ct) =>
        Ok(await accounts.GetMyAccountsAsync(User.GetUserId(), ct));

    /// <summary>Hesab detalları. Başqasının hesabı üçün 404 qaytarılır (IDOR müdafiəsi).</summary>
    [HttpGet("{accountId:guid}")]
    [ProducesResponseType<AccountResponse>(StatusCodes.Status200OK)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status404NotFound)]
    public async Task<ActionResult<AccountResponse>> Get(Guid accountId, CancellationToken ct) =>
        Ok(await accounts.GetMyAccountAsync(User.GetUserId(), accountId, ct));

    /// <summary>Əməliyyat tarixçəsi (səhifələnmiş), təsvir üzrə təhlükəsiz axtarış ilə.</summary>
    /// <param name="accountId">Hesab ID</param>
    /// <param name="search">Təsvirdə axtarış (parametrli sorğu ilə — SQL Injection mümkün deyil)</param>
    /// <param name="page">Səhifə (1-dən)</param>
    /// <param name="pageSize">Səhifə ölçüsü (1–100)</param>
    /// <param name="ct"></param>
    [HttpGet("{accountId:guid}/transactions")]
    [ProducesResponseType<PagedResponse<LedgerEntryResponse>>(StatusCodes.Status200OK)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status404NotFound)]
    public async Task<ActionResult<PagedResponse<LedgerEntryResponse>>> Transactions(
        Guid accountId,
        [FromQuery, StringLength(50)] string? search,
        [FromQuery, Range(1, 10_000)] int page = 1,
        [FromQuery, Range(1, 100)] int pageSize = 20,
        CancellationToken ct = default) =>
        Ok(await accounts.GetTransactionsAsync(User.GetUserId(), accountId, search, page, pageSize, ct));
}
