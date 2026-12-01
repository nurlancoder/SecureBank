<#
.SYNOPSIS
  Təqdimat üçün canlı nümayiş: Race Condition və Idempotency.
  Eyni anda iki 80 AZN-lik köçürmə (hesabda 100 AZN) əvvəl ZƏİF, sonra TƏHLÜKƏSİZ endpoint-ə göndərilir.

.NOTES
  Əvvəlcə API işə salınmalıdır:  dotnet run --project src/SecureBank.Api --launch-profile https
  Windows PowerShell 5.1 və PowerShell 7 ilə işləyir.
#>
param([string]$BaseUrl = "https://localhost:7180")

$ErrorActionPreference = "Stop"
Add-Type -AssemblyName System.Net.Http
$http = New-Object System.Net.Http.HttpClient
$http.BaseAddress = [Uri]$BaseUrl

$AliceAzn = "20000000-0000-0000-0000-000000000001"
$BobNumber = "AZ21SBNK00000000000000000003"

function Send-Json([string]$method, [string]$path, $body, [string]$token, [string]$idemKey) {
    $req = New-Object System.Net.Http.HttpRequestMessage([System.Net.Http.HttpMethod]::new($method), $path)
    if ($token) { $req.Headers.Authorization = New-Object System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", $token) }
    if ($idemKey) { $req.Headers.Add("Idempotency-Key", $idemKey) }
    if ($null -ne $body) {
        $req.Content = New-Object System.Net.Http.StringContent(($body | ConvertTo-Json -Compress), [Text.Encoding]::UTF8, "application/json")
    }
    return $http.SendAsync($req)
}

function Get-Token([string]$user, [string]$pass) {
    $r = (Send-Json "POST" "/api/auth/login" @{ username = $user; password = $pass }).Result
    return ($r.Content.ReadAsStringAsync().Result | ConvertFrom-Json).accessToken
}

function Show-Balances([string]$aliceToken, [string]$bobToken) {
    $a = ((Send-Json "GET" "/api/accounts" $null $aliceToken).Result.Content.ReadAsStringAsync().Result | ConvertFrom-Json) | Where-Object { $_.currency -eq "AZN" }
    $b = ((Send-Json "GET" "/api/accounts" $null $bobToken).Result.Content.ReadAsStringAsync().Result | ConvertFrom-Json)
    Write-Host ("   Balanslar → Alice: {0} AZN | Bob: {1} AZN | Cəm: {2} AZN" -f $a.balance, $b.balance, ($a.balance + $b.balance))
}

# Hər istifadəçi üçün bir dəfə daxil oluruq (giriş endpoint-i rate limit ilə qorunur).
$adminToken = Get-Token "admin" "Admin#Demo2026"
$alice = Get-Token "alice" "Alice#Demo2026"
$bob = Get-Token "bob" "Bob#Demo2026!"

function Reset-Demo {
    (Send-Json "POST" "/api/demo/reset" $null $adminToken).Result | Out-Null
}

$transfer = @{ fromAccountId = $AliceAzn; toAccountNumber = $BobNumber; amount = 80.00; currency = "AZN"; description = "Canlı demo" }

# ------------------------------------------------------------------ 1. ZƏİF
Reset-Demo
Write-Host "`n[1] ZƏİF endpoint: 100 AZN hesabdan EYNİ ANDA 2 × 80 AZN" -ForegroundColor Red
$vulnBody = @{ fromAccountId = $AliceAzn; toAccountNumber = $BobNumber; amount = 80.00; description = "Canlı demo" }
$t1 = Send-Json "POST" "/api/demo/vulnerable/transfers" $vulnBody $alice
$t2 = Send-Json "POST" "/api/demo/vulnerable/transfers" $vulnBody $alice
[System.Threading.Tasks.Task]::WaitAll(@($t1, $t2))
Write-Host ("   Cavablar: {0}, {1}  ← hər ikisi uğurlu!" -f [int]$t1.Result.StatusCode, [int]$t2.Result.StatusCode)
Write-Host "   2 × 80 = 160 AZN 'köçürüldü', hesabda isə cəmi 100 AZN var idi (lost update)" -ForegroundColor Red
Show-Balances $alice $bob

# ------------------------------------------------------------------ 2. TƏHLÜKƏSİZ
Reset-Demo
Write-Host "`n[2] TƏHLÜKƏSİZ endpoint: eyni ssenari" -ForegroundColor Green
$t1 = Send-Json "POST" "/api/transfers" $transfer $alice ([guid]::NewGuid().ToString())
$t2 = Send-Json "POST" "/api/transfers" $transfer $alice ([guid]::NewGuid().ToString())
[System.Threading.Tasks.Task]::WaitAll(@($t1, $t2))
Write-Host ("   Cavablar: {0}, {1}  ← yalnız biri uğurlu (201), digəri 422 insufficient_funds" -f [int]$t1.Result.StatusCode, [int]$t2.Result.StatusCode)
Show-Balances $alice $bob

# ------------------------------------------------------------------ 3. IDEMPOTENCY
Reset-Demo
Write-Host "`n[3] Idempotency: eyni köçürmə eyni açarla 3 dəfə göndərilir" -ForegroundColor Cyan
$key = [guid]::NewGuid().ToString()
$small = @{ fromAccountId = $AliceAzn; toAccountNumber = $BobNumber; amount = 20.00; currency = "AZN"; description = "Kommunal" }
1..3 | ForEach-Object {
    $r = (Send-Json "POST" "/api/transfers" $small $alice $key).Result
    $replayed = if ($r.Headers.Contains("Idempotent-Replayed")) { "təkrar cavab (yeni ödəniş YOX)" } else { "yeni ödəniş" }
    $id = ($r.Content.ReadAsStringAsync().Result | ConvertFrom-Json).id
    Write-Host ("   #{0}: {1} id={2} → {3}" -f $_, [int]$r.StatusCode, $id, $replayed)
}
Show-Balances $alice $bob
Write-Host ""
