#!/usr/bin/env bash
# SecureBank API üçün məxfi konfiqurasiyanı dotnet user-secrets ilə təyin edir (Linux / macOS).
# İstifadə:  ./scripts/setup-secrets.sh [db_parolu]
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PROJECT="$ROOT/src/SecureBank.Api"

DB_PASSWORD="${1:-}"
if [[ -z "$DB_PASSWORD" && -f "$ROOT/.env" ]]; then
  DB_PASSWORD="$(grep -E '^POSTGRES_PASSWORD=' "$ROOT/.env" | head -1 | cut -d= -f2-)"
fi
[[ -z "$DB_PASSWORD" ]] && { echo "DB parolu tapılmadı (.env və ya arqument)"; exit 1; }

key() { openssl rand -base64 48 | tr -d '\n'; }

dotnet user-secrets init --project "$PROJECT" >/dev/null
dotnet user-secrets set "Jwt:SigningKey" "$(key)" --project "$PROJECT" >/dev/null
dotnet user-secrets set "Audit:HmacKey" "$(key)" --project "$PROJECT" >/dev/null
dotnet user-secrets set "ConnectionStrings:BankDb" \
  "Host=localhost;Port=5432;Database=securebank;Username=securebank;Password=$DB_PASSWORD" --project "$PROJECT" >/dev/null

echo "Hazırdır. Təyin olunmuş açarlar:"
dotnet user-secrets list --project "$PROJECT" | cut -d= -f1
