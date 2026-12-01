namespace SecureBank.Api.Infrastructure;

/// <summary>
/// Gözlənilən (idarə olunan) xətalar. Mesajları istifadəçiyə göstərmək təhlükəsizdir —
/// heç bir daxili məlumat (SQL, stack trace, server yolu) ehtiva etmir.
/// </summary>
public class AppException : Exception
{
    public int StatusCode { get; }
    public string Title { get; }
    public string ErrorCode { get; }

    public AppException(int statusCode, string errorCode, string title, string detail)
        : base(detail)
    {
        StatusCode = statusCode;
        ErrorCode = errorCode;
        Title = title;
    }
}

public sealed class NotFoundException(string detail)
    : AppException(StatusCodes.Status404NotFound, "not_found", "Resurs tapılmadı", detail);

public sealed class BadRequestException(string errorCode, string detail)
    : AppException(StatusCodes.Status400BadRequest, errorCode, "Yanlış sorğu", detail);

public sealed class UnauthorizedException(string detail)
    : AppException(StatusCodes.Status401Unauthorized, "unauthorized", "Autentifikasiya uğursuz oldu", detail);

public sealed class ConflictException(string errorCode, string detail)
    : AppException(StatusCodes.Status409Conflict, errorCode, "Münaqişə", detail);

public sealed class BusinessRuleException(string errorCode, string detail)
    : AppException(StatusCodes.Status422UnprocessableEntity, errorCode, "Biznes qaydası pozuldu", detail);
