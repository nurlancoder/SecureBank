<#
.SYNOPSIS
  SecureBank API üçün məxfi konfiqurasiyanı (JWT açarı, audit HMAC açarı, DB bağlantısı)
  dotnet user-secrets vasitəsilə təyin edir. Açarlar kriptoqrafik təsadüfi yaradılır.
  Məxfi dəyərlər layihə qovluğunda deyil, istifadəçi profilində saxlanılır və Git-ə düşmür.

.EXAMPLE
  ./scripts/setup-secrets.ps1
  ./scripts/setup-secrets.ps1 -DbPassword "MənimParolum!"
#>
param(
    [string]$DbPassword
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$project = Join-Path $root "src/SecureBank.Api"

function New-RandomKey([int]$bytes = 48) {
    $buffer = New-Object byte[] $bytes
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $rng.GetBytes($buffer)
    $rng.Dispose()
    return [Convert]::ToBase64String($buffer)
}

if (-not $DbPassword) {
    $envFile = Join-Path $root ".env"
    if (Test-Path $envFile) {
        $line = Get-Content $envFile | Where-Object { $_ -match '^POSTGRES_PASSWORD=' } | Select-Object -First 1
        if ($line) { $DbPassword = $line.Substring("POSTGRES_PASSWORD=".Length) }
    }
}
if (-not $DbPassword) { throw "DB parolu tapılmadı. .env faylı yaradın (.env.example-dan) və ya -DbPassword verin." }

Write-Host "user-secrets təyin olunur ($project)..." -ForegroundColor Cyan
dotnet user-secrets init --project $project | Out-Null
dotnet user-secrets set "Jwt:SigningKey" (New-RandomKey) --project $project | Out-Null
dotnet user-secrets set "Audit:HmacKey" (New-RandomKey) --project $project | Out-Null
dotnet user-secrets set "ConnectionStrings:BankDb" "Host=localhost;Port=5432;Database=securebank;Username=securebank;Password=$DbPassword" --project $project | Out-Null

Write-Host "Hazırdır. Təyin olunmuş açarlar (dəyərlər göstərilmir):" -ForegroundColor Green
dotnet user-secrets list --project $project | ForEach-Object { ($_ -split '=')[0] }
