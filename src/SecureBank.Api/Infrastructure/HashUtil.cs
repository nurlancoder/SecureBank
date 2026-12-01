using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace SecureBank.Api.Infrastructure;

public static class HashUtil
{
    public static string Sha256Hex(string value) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(value))).ToLowerInvariant();

    public static string HmacSha256Hex(string key, string value) =>
        Convert.ToHexString(HMACSHA256.HashData(Encoding.UTF8.GetBytes(key), Encoding.UTF8.GetBytes(value))).ToLowerInvariant();

    /// <summary>Sabit zamanlı müqayisə (timing attack-a qarşı).</summary>
    public static bool FixedTimeEquals(string a, string b) =>
        CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(a), Encoding.UTF8.GetBytes(b));

    public static string Money(decimal value) => value.ToString("0.00", CultureInfo.InvariantCulture);

    /// <summary>PostgreSQL timestamptz mikrosaniyə dəqiqliyi saxlayır — .NET tick-lərini ona uyğunlaşdırırıq.</summary>
    public static DateTime UtcNowMicros()
    {
        var ticks = DateTime.UtcNow.Ticks;
        return new DateTime(ticks - ticks % 10, DateTimeKind.Utc);
    }
}
