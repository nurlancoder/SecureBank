# SecureBank API — Təhlükəsiz bank hesabları və pul köçürmələri

**Fənn:** Təhlükəsiz proqramlaşdırma · **Fərdi fəaliyyət, mövzu 2**
**Tələbə:** Nurlan Məmmədli · **Qrup:** 1153A

ASP.NET Core 8 Web API + PostgreSQL + Dapper. Müştəri hesablarını görür, pul köçürür və əməliyyat tarixçəsini alır.
Layihənin məqsədi **Race Condition, TOCTOU, Idempotency, IDOR** və maliyyə auditi problemlərini əvvəlcə
**zəif implementasiyada praktik göstərmək**, sonra müdafiə mexanizmini tətbiq edib **testlərlə sübut etməkdir**.

> Tapşırıqdakı ssenari: hesabda 100 AZN var, eyni anda 80 AZN-lik iki köçürmə göndərilir.
> Yalnız biri uğurlu olmalı, balans mənfi olmamalıdır. Eyni köçürmənin təkrar göndərilməsi yeni ödəniş yaratmamalıdır.
> **Nəticə:** 59/59 təhlükəsizlik və inteqrasiya testi uğurludur (real PostgreSQL üzərində).

## Threat modeling

Dərsdə keçilmiş metodologiya ilə: Threat Modeling Manifestosunun dörd sualı və altı addımlı proses.

| Addım | Nəticə | Fayl |
|---|---|---|
| 1. Sistem və aktivlər | 7 aktiv | Hesabat, 4.1 |
| 2. Sistemin modeli (DFD) | Səviyyə 0 və 1: 6 proses, 5 anbar, 20 axın, 2 etibar sərhədi | [`dfd-level0.png`](docs/diagrams/dfd-level0.png), [`dfd-level1.png`](docs/diagrams/dfd-level1.png) |
| 3. Təhdidlər (STRIDE-per-element) | 21 təhdid | Hesabat, 5.2–5.3 |
| 4. Risk (Ehtimal × Təsir) | 12 yüksək, 8 orta, 1 aşağı | [`risk-matrix.png`](docs/diagrams/risk-matrix.png) |
| 5. Müdafiə | Hər təhdid üçün mexanizm | Hesabat, 5.5 |
| 6. Yoxlama | Hər təhdid testlə əlaqələndirilib | `tests/` |

DFD notasiyası: proses — dairə, məlumat anbarı — iki paralel xətt, xarici obyekt — kvadrat, axın — ox, etibar sərhədi — qırıq xətt ([`dfd-legend.png`](docs/diagrams/dfd-legend.png)).

---

## Mündəricat
1. [Texnologiyalar](#texnologiyalar)
2. [Quraşdırma və işə salma](#quraşdırma-və-işə-salma)
3. [Demo istifadəçilər](#demo-istifadəçilər)
4. [API endpoint-ləri](#api-endpoint-ləri)
5. [Təhlükəsizlik mexanizmləri](#təhlükəsizlik-mexanizmləri)
6. [Zəif vs təhlükəsiz — nümayiş](#zəif-vs-təhlükəsiz--nümayiş)
7. [Testlər](#testlər)
8. [Layihənin strukturu](#layihənin-strukturu)
9. [Məxfi konfiqurasiya](#məxfi-konfiqurasiya)
10. [Asılılıqların təhlükəsizlik yoxlaması](#asılılıqların-təhlükəsizlik-yoxlaması)

---

## Texnologiyalar

| Komponent | Seçim |
|---|---|
| Platforma | .NET 8 (LTS), ASP.NET Core Web API |
| Verilənlər bazası | PostgreSQL 16 |
| Məlumatlara müraciət | Dapper 2.1 + Npgsql 8 (yalnız parametrli SQL) |
| Autentifikasiya | JWT Bearer (HMAC-SHA256), 15 dəq ömür |
| Parol heşləmə | ASP.NET Core Identity `PasswordHasher` (PBKDF2-HMAC-SHA512, 100 000 iterasiya) |
| Sənədləşdirmə | Swagger / OpenAPI 3 (Swashbuckle) |
| Testlər | xUnit + `WebApplicationFactory` + real PostgreSQL |
| CI | GitHub Actions + Dependabot |

## Quraşdırma və işə salma

### Tələblər
- [.NET 8 SDK](https://dotnet.microsoft.com/download/dotnet/8.0)
- [Docker Desktop](https://www.docker.com/products/docker-desktop/) **və ya** lokal PostgreSQL 14+
- (istəyə görə) Visual Studio 2022 / Rider / VS Code

### 1. Depunu klonlayın
```bash
git clone https://github.com/nurlancoder/SecureBank.git
cd SecureBank
```

### 2. Verilənlər bazasını işə salın
```bash
cp .env.example .env          # Windows: copy .env.example .env  — sonra parolu dəyişin
docker compose up -d          # PostgreSQL: securebank + securebank_test bazaları
```
> Docker yoxdursa: PostgreSQL-də `securebank` istifadəçisi, `securebank` və `securebank_test` bazalarını yaradın.

### 3. Məxfi açarları təyin edin (bir dəfə)
```powershell
./scripts/setup-secrets.ps1   # Windows PowerShell
```
```bash
./scripts/setup-secrets.sh    # Linux / macOS
```
Skript JWT və audit HMAC açarlarını **kriptoqrafik təsadüfi** yaradır və `dotnet user-secrets`-ə yazır
(layihə qovluğunda deyil, istifadəçi profilində — Git-ə düşmür).

### 4. HTTPS sertifikatı və işə salma
```bash
dotnet dev-certs https --trust
dotnet run --project src/SecureBank.Api --launch-profile https
```
Swagger avtomatik açılır: **https://localhost:7180/swagger**

İlk işə salınmada SQL miqrasiyaları avtomatik tətbiq olunur və (yalnız Development-də) demo məlumatlar yazılır.

### 5. Testlər
```bash
dotnet test
```
Testlər `securebank_test` bazasından istifadə edir. Fərqli bağlantı üçün: `SECUREBANK_TEST_DB` mühit dəyişəni.

## Demo istifadəçilər
Yalnız Development/Testing mühitində yaradılır.

| İstifadəçi | Parol | Rol | Hesablar |
|---|---|---|---|
| `alice` | `Alice#Demo2026` | Customer | `AZ21SBNK00000000000000000001` — 100 AZN; `…0002` — 50 USD |
| `bob` | `Bob#Demo2026!` | Customer | `AZ21SBNK00000000000000000003` — 50 AZN |
| `admin` | `Admin#Demo2026` | Admin | — (kassa mədaxili, demo sıfırlama) |
| `auditor` | `Auditor#Demo2026` | Auditor | — (audit jurnalı, yalnız oxu) |

Alice-in AZN hesabının ID-si: `20000000-0000-0000-0000-000000000001`.

**Swagger-də sınaq:** `POST /api/auth/login` → `accessToken`-i kopyalayın → **Authorize** → token-i yapışdırın.

## API endpoint-ləri

| Metod | Yol | Kim | Təsvir |
|---|---|---|---|
| POST | `/api/auth/register` | anonim | Qeydiyyat (rol həmişə Customer) |
| POST | `/api/auth/login` | anonim | JWT alma (rate limit + lockout) |
| GET | `/api/auth/me` | autentifikasiya | Cari istifadəçi |
| GET | `/api/accounts` | Customer | Öz hesabları |
| GET | `/api/accounts/{id}` | Customer | Hesab detalları (yalnız sahibi) |
| GET | `/api/accounts/{id}/transactions?search=&page=&pageSize=` | Customer | Tarixçə, təhlükəsiz axtarış |
| POST | `/api/transfers` + `Idempotency-Key` | Customer | Köçürmə (atomar, idempotent) |
| GET | `/api/transfers/{id}` | Customer | Köçürmə (göndərən/alan) |
| POST | `/api/admin/accounts/{id}/deposits` + `Idempotency-Key` | Admin | Kassa mədaxili |
| GET | `/api/admin/audit-logs` | Admin, Auditor | Audit jurnalı |
| GET | `/api/admin/audit-logs/verify` | Admin, Auditor | HMAC zəncirinin yoxlanması |
| POST | `/api/demo/reset` | Admin | Demo məlumatlarını sıfırla (yalnız Dev) |
| * | `/api/demo/vulnerable/...` | autentifikasiya | ⚠ **Qəsdən zəif** versiyalar (yalnız Dev/Test) |

Bütün xətalar **RFC 7807 ProblemDetails** formatındadır və `errorCode` + `traceId` ehtiva edir.

## Təhlükəsizlik mexanizmləri

### Mövzuya aid (Race Condition, TOCTOU, Idempotency, IDOR, məbləğ, audit)

| Problem | Müdafiə | Harada | Test |
|---|---|---|---|
| **Race Condition / TOCTOU** | Tranzaksiya daxilində `SELECT … FOR UPDATE` (hər iki hesab, id sırası ilə — deadlock yoxdur); yoxlama və silinmə eyni kilid altında | `TransferService` | RC-02, RC-03, RC-04 |
| **Atomar əməliyyat** | `UPDATE … SET balance = balance - @amount WHERE balance >= @amount`; köçürmə + 2 ledger + audit + idempotency — bir tranzaksiya | `TransferService` | RC-02, AUD-06 |
| **Mənfi balans** | DB-də `CHECK (balance >= 0)` — son müdafiə xətti | `001_initial_schema.sql` | RC-05 |
| **Idempotency** | `Idempotency-Key` mütləqdir; `(user_id, key)` PK; `INSERT … ON CONFLICT DO NOTHING` eyni tranzaksiyada; təkrar sorğuya ilk cavab qaytarılır; fərqli gövdə ilə → 422 | `IdempotencyExecutor` | ID-02…ID-06 |
| **IDOR** | Hər sorğuda `owner_id = sub` (JWT); yad hesab = 404 (mövcudluq ifşa olunmur) | `AccountService`, `TransferService` | IDOR-03…06 |
| **Məbləğin server yoxlaması** | `> 0`, maks. 2 onluq, 10 000 AZN/köçürmə, 5 000 AZN/gün, valyuta uyğunluğu, eyni hesab qadağası; ciddi JSON (rəqəm mətn kimi qəbul edilmir) | DTO + `TransferService` | AMT-01…08 |
| **Maliyyə auditi** | Hər əməliyyat (uğurlu/rədd) audit-ə; HMAC-SHA256 hash zənciri; trigger ilə append-only; double-entry ledger | `AuditService`, `002_append_only_audit.sql` | AUD-01…06 |

### Ümumi tələblər

| Tələb | Həll |
|---|---|
| JWT autentifikasiya | İmza, issuer, audience, lifetime yoxlanılır; yalnız HS256 (`alg: none` rədd); 15 dəq |
| Avtorizasiya | Fallback policy (default hər şey qorunur), rol + siyasət + resurs əsaslı |
| Giriş verilənlərinin yoxlanılması | DataAnnotations + xüsusi atributlar; naməlum JSON sahələri → 400 |
| DTO / Mass Assignment | Giriş DTO-larında `role`, `balance`, `ownerId`, `status` yoxdur; `UnmappedMemberHandling.Disallow` |
| SQL Injection | Dapper parametrləri; LIKE simvolları escape; heç bir sətir birləşdirmə |
| Təhlükəsiz xəta emalı | `IExceptionHandler` → ProblemDetails; stack trace/SQL yalnız server jurnalında |
| Jurnallaşdırma | Strukturlaşdırılmış log; parol, token, query string yazılmır (LOG-01) |
| Brute force | IP üzrə rate limit (5/dəq), 5 uğursuz cəhd → 15 dəq lockout, user enumeration yoxdur |
| Məxfi konfiqurasiya | user-secrets / env; başlanğıcda yoxlama (açar < 32 simvol → tətbiq başlamır) |
| HTTPS | `UseHttpsRedirection`, HSTS (Production), Kestrel server başlığı söndürülüb |
| Təhlükəsizlik başlıqları | nosniff, X-Frame-Options DENY, CSP, Referrer-Policy, Cache-Control: no-store |
| Asılılıqlar | `dotnet list package --vulnerable` (CI), Dependabot, tranzitiv paket pinləri |

## Zəif vs təhlükəsiz — nümayiş

API işləyərkən (Development):
```powershell
./scripts/race-demo.ps1
```
Gözlənilən nəticə:
```
[1] ZƏİF endpoint: 100 AZN hesabdan EYNİ ANDA 2 × 80 AZN
   Cavablar: 200, 200  ← hər ikisi uğurlu!
   2 × 80 = 160 AZN 'köçürüldü', hesabda isə cəmi 100 AZN var idi (lost update)
[2] TƏHLÜKƏSİZ endpoint: eyni ssenari
   Cavablar: 201, 422  ← yalnız biri uğurlu
   Balanslar → Alice: 20.00 AZN | Bob: 130.00 AZN
[3] Idempotency: eyni açarla 3 dəfə
   #1: 201 → yeni ödəniş;  #2, #3: 201 → təkrar cavab (yeni ödəniş YOX)
```
Əl ilə sınaq üçün: [`docs/demo.http`](docs/demo.http) (VS 2022 / Rider / VS Code REST Client).

Eyni ssenari **Swagger UI** üzərindən də addım-addım yoxlanılıb — ekran görüntüləri [`docs/screenshots/swagger/`](docs/screenshots/swagger/):

| Addım | Əməliyyat | Nəticə |
|---|---|---|
| a–b | `POST /api/auth/login` (alice) + Authorize | 200, JWT token |
| c | `GET /api/accounts` | 200 — 100 AZN + 50 USD |
| d | `POST /api/transfers` (yeni `Idempotency-Key`) | 201 Created |
| e | Eyni sorğu, eyni açar | 201 + `Idempotent-Replayed: true`, balans bir dəfə azaldı (90.00) |
| f | `amount: -5` | 400 ProblemDetails |
| g | Bob-un hesabı Alice ilə | 404 (IDOR) |
| h | Tokensiz `GET /api/accounts` | 401 |
| i | Admin → `audit-logs/verify` | `isValid: true` |
| j | Admin → `POST /api/demo/reset` | 200, balanslar bərpa olundu |

> ⚠ `/api/demo/vulnerable/*` endpoint-ləri **yalnız** `Development`/`Testing` mühitində və
> `DemoMode:EnableVulnerableEndpoints=true` olduqda işləyir. Production-da 404 qaytarır (test CFG-01).

## Testlər

59 test, 11 qrup. Hər zəiflik üçün əvvəl **[ZƏİF]** test problemi göstərir, sonra **[TƏHLÜKƏSİZ]** test onun aradan qalxdığını sübut edir.

| Qrup | Say | Nəyi yoxlayır |
|---|---|---|
| RC — Race Condition | 5 | paralel köçürmələr, stress (20 paralel), deadlock, DB CHECK |
| ID — Idempotency | 8 | təkrar sorğu, 10 paralel eyni açar, fərqli gövdə, açar formatı |
| IDOR | 6 | yad hesabı oxumaq/köçürmək, köçürmə görünürlüyü |
| AMT — Məbləğ | 13 | mənfi/sıfır/kəsr, limitlər, valyuta, mass assignment |
| AUTH | 12 | JWT saxtalaşdırma, müddət, `alg:none`, RBAC, lockout, rate limit |
| SQLI | 4 | injection payload-ları |
| ERR / HDR / LOG / CFG | 5 | xəta emalı, başlıqlar, log-da sirr yoxdur, Production konfiqurasiyası |
| AUD — Audit | 6 | jurnal yazıları, HMAC zənciri, saxtakarlıq/silinmə aşkarlanması |

## Layihənin strukturu
```
SecureBank/
├── src/SecureBank.Api/
│   ├── Controllers/        # Auth, Accounts, Transfers, Admin, VulnerableDemo (⚠)
│   ├── Services/           # TransferService, IdempotencyExecutor, AuditService, AuthService, AccountService
│   ├── Data/Migrations/    # 001_initial_schema.sql, 002_append_only_audit.sql, 003_demo_vulnerable_table.sql
│   ├── Dtos/               # giriş/çıxış modelləri və validasiya atributları
│   ├── Security/           # TokenService, siyasətlər, təhlükəsizlik başlıqları, request log
│   ├── Infrastructure/     # xəta emalı, konfiqurasiya modelləri, hash köməkçiləri
│   └── Program.cs          # konfiqurasiya, JWT, rate limiting, pipeline
├── tests/SecureBank.Tests/ # 59 inteqrasiya və təhlükəsizlik testi
├── db/                     # docker init skripti, least-privilege SQL
├── docs/                   # DFD, ER diaqramı, demo.http
├── scripts/                # setup-secrets, race-demo
├── docker-compose.yml
└── .github/                # CI workflow, Dependabot
```

## Məxfi konfiqurasiya

`appsettings.json`-da **heç bir sirr yoxdur** (boş dəyərlər). Lazım olanlar:

| Açar | Mənbə (Dev) | Mənbə (Prod) |
|---|---|---|
| `ConnectionStrings:BankDb` | user-secrets | mühit dəyişəni `ConnectionStrings__BankDb` / secret manager |
| `Jwt:SigningKey` (≥ 32 simvol) | user-secrets | mühit dəyişəni / Key Vault |
| `Audit:HmacKey` (≥ 32 simvol) | user-secrets | mühit dəyişəni / Key Vault (DB-dən ayrı!) |

Açar çatışmırsa və ya qısadırsa, tətbiq **başlamır** (fail fast). Production üçün minimal imtiyazlı DB rolu: [`db/least-privilege.sql`](db/least-privilege.sql).

## Asılılıqların təhlükəsizlik yoxlaması
```bash
dotnet list package --vulnerable --include-transitive
```
Yoxlama zamanı tapılan və aradan qaldırılan risklər (`SecureBank.Api.csproj`):
- `System.Formats.Asn1` 5.0.0 (tranzitiv) — **CVE-2024-38095** (DoS) → 8.0.2-yə pinləndi.
- `Microsoft.IdentityModel.*` — bütün paketlər eyni 7.7.3 versiyasına bərabərləşdirildi (**CVE-2024-21319** < 7.1.2).
- `Npgsql` 8.0.6 — **CVE-2024-32655** (8.0.3-də düzəldilib) təsir etmir.

CI hər push-da və həftəlik bu yoxlamanı icra edir; Dependabot yeni yamaqlar üçün PR açır.
