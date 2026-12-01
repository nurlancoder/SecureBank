using System.Reflection;
using System.Text;
using System.Text.Json.Serialization;
using System.Threading.RateLimiting;
using Dapper;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using Microsoft.OpenApi.Models;
using Npgsql;
using SecureBank.Api.Data;
using SecureBank.Api.Domain;
using SecureBank.Api.Infrastructure;
using SecureBank.Api.Security;
using SecureBank.Api.Services;

var builder = WebApplication.CreateBuilder(args);

// ---------------------------------------------------------------------------
// 1. Konfiqurasiya və onun başlanğıcda yoxlanılması (fail fast)
//    Məxfi dəyərlər: dotnet user-secrets (Development) və ya mühit dəyişənləri.
// ---------------------------------------------------------------------------
builder.Services.AddOptions<JwtOptions>().Bind(builder.Configuration.GetSection(JwtOptions.Section))
    .ValidateDataAnnotations().ValidateOnStart();
builder.Services.AddOptions<AuditOptions>().Bind(builder.Configuration.GetSection(AuditOptions.Section))
    .ValidateDataAnnotations().ValidateOnStart();
builder.Services.AddOptions<TransferOptions>().Bind(builder.Configuration.GetSection(TransferOptions.Section))
    .ValidateDataAnnotations().ValidateOnStart();
builder.Services.AddOptions<RateLimitOptions>().Bind(builder.Configuration.GetSection(RateLimitOptions.Section))
    .ValidateDataAnnotations().ValidateOnStart();
builder.Services.AddOptions<SecureBank.Api.Infrastructure.LockoutOptions>().Bind(builder.Configuration.GetSection(SecureBank.Api.Infrastructure.LockoutOptions.Section))
    .ValidateDataAnnotations().ValidateOnStart();
builder.Services.AddOptions<DemoOptions>().Bind(builder.Configuration.GetSection(DemoOptions.Section))
    .ValidateDataAnnotations().ValidateOnStart();

var connectionString = builder.Configuration.GetConnectionString("BankDb");
if (string.IsNullOrWhiteSpace(connectionString))
    throw new InvalidOperationException("ConnectionStrings:BankDb konfiqurasiya edilməyib (user-secrets və ya mühit dəyişəni).");

var jwt = builder.Configuration.GetSection(JwtOptions.Section).Get<JwtOptions>() ?? new JwtOptions();
if (string.IsNullOrWhiteSpace(jwt.SigningKey) || jwt.SigningKey.Length < 32)
    throw new InvalidOperationException("Jwt:SigningKey ən azı 32 simvol olmalıdır və appsettings.json-da saxlanılmamalıdır.");

// ---------------------------------------------------------------------------
// 2. Verilənlər bazası (Npgsql + Dapper, yalnız parametrli sorğular)
// ---------------------------------------------------------------------------
DefaultTypeMap.MatchNamesWithUnderscores = true;
builder.Services.AddSingleton(_ => new NpgsqlDataSourceBuilder(connectionString).Build());
builder.Services.AddSingleton(TimeProvider.System);
builder.Services.AddSingleton<IPasswordHasher<User>, PasswordHasher<User>>(); // PBKDF2-HMAC-SHA512, 100 000 iterasiya
builder.Services.AddSingleton<DatabaseMigrator>();
builder.Services.AddSingleton<DataSeeder>();
builder.Services.AddSingleton<ITokenService, TokenService>();
builder.Services.AddScoped<AuditService>();
builder.Services.AddScoped<IdempotencyExecutor>();
builder.Services.AddScoped<AuthService>();
builder.Services.AddScoped<AccountService>();
builder.Services.AddScoped<TransferService>();

// ---------------------------------------------------------------------------
// 3. Autentifikasiya (JWT) və avtorizasiya (rol + siyasət + resurs)
// ---------------------------------------------------------------------------
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(o =>
    {
        o.MapInboundClaims = false;                 // "sub", "role" claim adları olduğu kimi qalır
        o.RequireHttpsMetadata = !builder.Environment.IsDevelopment() && !builder.Environment.IsEnvironment("Testing");
        o.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = jwt.Issuer,
            ValidateAudience = true,
            ValidAudience = jwt.Audience,
            ValidateLifetime = true,
            RequireExpirationTime = true,
            RequireSignedTokens = true,
            ValidateIssuerSigningKey = true,
            IssuerSigningKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(jwt.SigningKey)),
            ValidAlgorithms = [SecurityAlgorithms.HmacSha256], // "alg": "none" və alqoritm dəyişdirmə hücumlarına qarşı
            ClockSkew = TimeSpan.FromSeconds(30),
            NameClaimType = "unique_name",
            RoleClaimType = "role",
        };
    });

builder.Services.AddAuthorizationBuilder()
    .SetFallbackPolicy(new Microsoft.AspNetCore.Authorization.AuthorizationPolicyBuilder()
        .RequireAuthenticatedUser().Build())        // default: hər şey qorunur, açıq endpoint-lər [AllowAnonymous]
    .AddPolicy(AuthPolicies.Customer, p => p.RequireAuthenticatedUser().RequireRole(Roles.Customer))
    .AddPolicy(AuthPolicies.AuditReader, p => p.RequireAuthenticatedUser().RequireRole(Roles.Admin, Roles.Auditor))
    .AddPolicy(AuthPolicies.Admin, p => p.RequireAuthenticatedUser().RequireRole(Roles.Admin));

// ---------------------------------------------------------------------------
// 4. Rate Limiting (brute-force və sui-istifadəyə qarşı)
// ---------------------------------------------------------------------------
var rl = builder.Configuration.GetSection(RateLimitOptions.Section).Get<RateLimitOptions>() ?? new RateLimitOptions();
builder.Services.AddRateLimiter(o =>
{
    o.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    o.OnRejected = async (ctx, ct) =>
    {
        if (ctx.Lease.TryGetMetadata(MetadataName.RetryAfter, out var retry))
            ctx.HttpContext.Response.Headers.RetryAfter = ((int)retry.TotalSeconds).ToString();
        var problem = ProblemFactory.Create(429, "Çox sayda sorğu", "Sorğu limiti aşıldı. Bir qədər sonra yenidən cəhd edin.", "rate_limited");
        ctx.HttpContext.Response.ContentType = "application/problem+json";
        await ctx.HttpContext.Response.WriteAsJsonAsync(problem, (System.Text.Json.JsonSerializerOptions?)null, "application/problem+json", ct);
    };

    // Giriş: IP üzrə sabit pəncərə
    o.AddPolicy(RateLimitPolicies.Login, http => RateLimitPartition.GetFixedWindowLimiter(
        http.Connection.RemoteIpAddress?.ToString() ?? "unknown",
        _ => new FixedWindowRateLimiterOptions
        {
            PermitLimit = rl.LoginPermitLimit,
            Window = TimeSpan.FromSeconds(rl.LoginWindowSeconds),
            QueueLimit = 0,
        }));

    // Köçürmələr: istifadəçi üzrə sürüşən pəncərə
    o.AddPolicy(RateLimitPolicies.Transfers, http => RateLimitPartition.GetSlidingWindowLimiter(
        http.User.FindFirst("sub")?.Value ?? http.Connection.RemoteIpAddress?.ToString() ?? "unknown",
        _ => new SlidingWindowRateLimiterOptions
        {
            PermitLimit = rl.TransferPermitLimit,
            Window = TimeSpan.FromSeconds(rl.TransferWindowSeconds),
            SegmentsPerWindow = 6,
            QueueLimit = 0,
        }));

    // Qlobal limit (IP üzrə) — DoS-a qarşı əsas qoruma
    o.GlobalLimiter = PartitionedRateLimiter.Create<HttpContext, string>(http => RateLimitPartition.GetFixedWindowLimiter(
        http.Connection.RemoteIpAddress?.ToString() ?? "unknown",
        _ => new FixedWindowRateLimiterOptions { PermitLimit = rl.GlobalPermitLimit, Window = TimeSpan.FromMinutes(1), QueueLimit = 0 }));
});

// ---------------------------------------------------------------------------
// 5. MVC, ciddi JSON (naməlum sahələr rədd edilir — Mass Assignment), xəta emalı
// ---------------------------------------------------------------------------
builder.Services.AddControllers()
    .AddJsonOptions(o =>
    {
        o.JsonSerializerOptions.UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow;
        // Web defaults "80" (mətn) dəyərini rəqəm kimi qəbul edir — ciddi rejim tip qarışıqlığına yol vermir.
        o.JsonSerializerOptions.NumberHandling = JsonNumberHandling.Strict;
        o.JsonSerializerOptions.MaxDepth = 16;
        o.JsonSerializerOptions.Converters.Add(new JsonStringEnumConverter());
    });
builder.Services.Configure<ApiBehaviorOptions>(o =>
{
    // Model validasiya xətaları üçün standart ValidationProblemDetails + errorCode
    o.InvalidModelStateResponseFactory = ctx =>
    {
        // JSON parser mesajları daxili .NET tip adlarını ifşa edir — onları ümumi mesajla əvəz edirik.
        var errors = new Dictionary<string, string[]>();
        var hasJsonErrors = ctx.ModelState.Keys.Any(k => k.StartsWith('$'));
        foreach (var (key, entry) in ctx.ModelState)
        {
            if (entry.Errors.Count == 0) continue;
            if (key.StartsWith('$'))
                errors[key] = ["Yolverilməz, naməlum və ya düzgün formatda olmayan sahə."];
            else if (!(hasJsonErrors && key is "request" or ""))
                errors[key] = entry.Errors.Select(e => string.IsNullOrEmpty(e.ErrorMessage) ? "Yanlış dəyər." : e.ErrorMessage).ToArray();
        }
        var problem = new ValidationProblemDetails(errors)
        {
            Status = 400,
            Title = "Validasiya xətası",
            Type = "https://httpstatuses.io/400",
        };
        problem.Extensions["errorCode"] = "validation_failed";
        problem.Extensions["traceId"] = ctx.HttpContext.TraceIdentifier;
        return new BadRequestObjectResult(problem) { ContentTypes = { "application/problem+json" } };
    };
});
builder.Services.AddExceptionHandler<GlobalExceptionHandler>();
builder.Services.AddProblemDetails();

builder.WebHost.ConfigureKestrel(k =>
{
    k.AddServerHeader = false;
    k.Limits.MaxRequestBodySize = 64 * 1024; // API üçün 64 KB kifayətdir
});

builder.Services.AddHsts(o =>
{
    o.MaxAge = TimeSpan.FromDays(365);
    o.IncludeSubDomains = true;
});

// ---------------------------------------------------------------------------
// 6. Swagger / OpenAPI (JWT dəstəyi ilə)
// ---------------------------------------------------------------------------
builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen(c =>
{
    c.SwaggerDoc("v1", new OpenApiInfo
    {
        Title = "SecureBank API",
        Version = "v1",
        Description = "Təhlükəsiz bank hesabları və pul köçürmələri API-si — Təhlükəsiz proqramlaşdırma, fərdi fəaliyyət (mövzu 2).\n\n" +
                      "Race Condition, TOCTOU, atomar tranzaksiyalar, Idempotency, IDOR müdafiəsi, server tərəfində məbləğ yoxlaması və maliyyə auditi.",
    });
    c.AddSecurityDefinition("Bearer", new OpenApiSecurityScheme
    {
        Name = "Authorization",
        Type = SecuritySchemeType.Http,
        Scheme = "bearer",
        BearerFormat = "JWT",
        In = ParameterLocation.Header,
        Description = "POST /api/auth/login ilə alınan access token-i daxil edin (\"Bearer\" sözü olmadan).",
    });
    c.AddSecurityRequirement(new OpenApiSecurityRequirement
    {
        { new OpenApiSecurityScheme { Reference = new OpenApiReference { Type = ReferenceType.SecurityScheme, Id = "Bearer" } }, Array.Empty<string>() },
    });
    var xml = Path.Combine(AppContext.BaseDirectory, $"{Assembly.GetExecutingAssembly().GetName().Name}.xml");
    if (File.Exists(xml)) c.IncludeXmlComments(xml);
    // Qruplar nömrə sırası ilə: 1. Autentifikasiya, 2. Hesablar, ...
    c.OrderActionsBy(a => (a.ActionDescriptor.EndpointMetadata.OfType<TagsAttribute>().FirstOrDefault()?.Tags.FirstOrDefault() ?? "z") + "/" + a.RelativePath);
});

var app = builder.Build();

// ---------------------------------------------------------------------------
// 7. Verilənlər bazası miqrasiyası və (yalnız Dev/Test) demo məlumatlar
// ---------------------------------------------------------------------------
using (var scope = app.Services.CreateScope())
{
    await scope.ServiceProvider.GetRequiredService<DatabaseMigrator>().MigrateAsync();
    var demo = scope.ServiceProvider.GetRequiredService<IOptions<DemoOptions>>().Value;
    if (demo.SeedDemoData && (app.Environment.IsDevelopment() || app.Environment.IsEnvironment("Testing")))
        await scope.ServiceProvider.GetRequiredService<DataSeeder>().SeedIfEmptyAsync();
}

// ---------------------------------------------------------------------------
// 8. HTTP pipeline (sıra vacibdir)
// ---------------------------------------------------------------------------
app.UseExceptionHandler();
app.UseMiddleware<SecurityHeadersMiddleware>();
if (!app.Environment.IsDevelopment() && !app.Environment.IsEnvironment("Testing"))
    app.UseHsts();
app.UseHttpsRedirection();

if (app.Environment.IsDevelopment() || app.Environment.IsEnvironment("Testing"))
{
    // Swagger yalnız inkişaf/test mühitində — Production-da API strukturu ifşa edilmir.
    app.UseSwagger();
    app.UseSwaggerUI(c =>
    {
        c.SwaggerEndpoint("/swagger/v1/swagger.json", "SecureBank API v1");
        c.DocumentTitle = "SecureBank API";
        c.EnablePersistAuthorization();
    });
}

app.UseAuthentication();
app.UseMiddleware<RequestLoggingMiddleware>();
app.UseRateLimiter();
app.UseAuthorization();

app.MapControllers();
app.MapGet("/health", () => Results.Ok(new { status = "ok" })).AllowAnonymous().ExcludeFromDescription();

app.Run();

/// <summary>Inteqrasiya testləri (WebApplicationFactory) üçün.</summary>
public partial class Program;
