using System.ComponentModel.DataAnnotations;

namespace SecureBank.Api.Dtos;

/// <summary>Məbləğdə ən çox N onluq rəqəm (qəpik) ola bilər: 80.555 rədd edilir.</summary>
[AttributeUsage(AttributeTargets.Property)]
public sealed class MaxDecimalPlacesAttribute(int places) : ValidationAttribute
{
    public override bool IsValid(object? value) =>
        value is not decimal d || decimal.Round(d, places) == d;

    public override string FormatErrorMessage(string name) =>
        $"{name} ən çox {places} onluq rəqəmdən ibarət ola bilər.";
}

/// <summary>Guid.Empty dəyərini rədd edir (sahə göndərilməyibsə default 0000... olur).</summary>
[AttributeUsage(AttributeTargets.Property)]
public sealed class NotEmptyGuidAttribute : ValidationAttribute
{
    public override bool IsValid(object? value) => value is Guid g && g != Guid.Empty;

    public override string FormatErrorMessage(string name) => $"{name} boş ola bilməz.";
}

/// <summary>Parol siyasəti: 10–128 simvol, böyük və kiçik hərf, rəqəm və xüsusi simvol.</summary>
[AttributeUsage(AttributeTargets.Property)]
public sealed class StrongPasswordAttribute : ValidationAttribute
{
    public override bool IsValid(object? value)
    {
        if (value is not string p) return false;
        return p.Length is >= 10 and <= 128
               && p.Any(char.IsUpper)
               && p.Any(char.IsLower)
               && p.Any(char.IsDigit)
               && p.Any(c => !char.IsLetterOrDigit(c));
    }

    public override string FormatErrorMessage(string name) =>
        "Parol 10–128 simvol olmalı, böyük və kiçik hərf, rəqəm və xüsusi simvol ehtiva etməlidir.";
}
