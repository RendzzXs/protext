#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="/var/www/pterodactyl"
STAMP="$(date +%Y%m%d-%H%M%S)"
BACKUP="/root/renclouds-guardian-v5-backup-${STAMP}"
MIDDLEWARE="$ROOT/app/Http/Middleware/RenCloudsGuardianV5.php"
PREV_MW_V4="$ROOT/app/Http/Middleware/RenCloudsGuardianV4.php"
PREV_MW_V3="$ROOT/app/Http/Middleware/RenCloudsGuardianV3.php"

echo "=============================================="
echo "       REN CLOUDS GUARDIAN V5 INSTALLER"
echo "       Pterodactyl 1.11.x (Strict Ownership)"
echo "=============================================="

if [[ $EUID -ne 0 ]]; then
    echo "[ERROR] Jalankan sebagai root."
    exit 1
fi

cd "$ROOT" || {
    echo "[ERROR] Direktori panel tidak ditemukan: $ROOT"
    exit 1
}

FILES=(
    app/Providers/RouteServiceProvider.php
    app/Http/Controllers/Admin/Servers/ServerController.php
    app/Http/Controllers/Api/Application/Servers/ServerController.php
    app/Http/Controllers/Api/Application/Users/UserController.php
)

for f in "${FILES[@]}"; do
    [[ -f "$f" ]] || {
        echo "[ERROR] File tidak ditemukan: $f"
        exit 1
    }
done

mkdir -p "$BACKUP"

echo "[1/7] Membuat backup..."
tar -czf "$BACKUP/panel-files.tar.gz" "${FILES[@]}" 2>/dev/null

for mw in "$MIDDLEWARE" "$PREV_MW_V4" "$PREV_MW_V3"; do
    base="$(basename "$mw")"
    if [[ -f "$mw" ]]; then
        cp -a "$mw" "$BACKUP/${base}.bak"
        touch "$BACKUP/${base}.existed"
    fi
done

echo "[OK] Backup tersimpan di: $BACKUP"

rollback() {
    echo
    echo "[ROLLBACK] Memulihkan file..."
    tar -xzf "$BACKUP/panel-files.tar.gz" -C "$ROOT"

    for mw in "$MIDDLEWARE" "$PREV_MW_V4" "$PREV_MW_V3"; do
        base="$(basename "$mw")"
        if [[ -f "$BACKUP/${base}.existed" ]]; then
            cp -a "$BACKUP/${base}.bak" "$mw"
        else
            rm -f "$mw"
        fi
    done

    cd "$ROOT"
    php artisan optimize:clear || true
    echo "[ROLLBACK] Selesai."
}

trap 'rollback' ERR

echo "[2/7] Membuat middleware RenCloudsGuardianV5..."

cat > "$MIDDLEWARE" <<'PHP'
<?php

namespace Pterodactyl\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Log;
use Pterodactyl\Models\Server;
use Symfony\Component\HttpFoundation\Response;

class RenCloudsGuardianV5
{
    private const OWNER_ID = 1;

    public function handle(Request $request, Closure $next): Response
    {
        $actor = $request->user();

        if (!$actor || !$actor->root_admin) {
            return $this->deny($request, 'Administrator access required.');
        }

        // Owner ID 1 selalu memiliki akses penuh.
        if ((int) $actor->id === self::OWNER_ID) {
            return $next($request);
        }

        $path    = trim($request->path(), '/');
        $method  = strtoupper($request->method());
        $actorId = (int) $actor->id;

        /*
         * ADMIN PANEL (/admin/...)
         */
        if (str_starts_with($path, 'admin/')) {
            $adminPath = substr($path, 6);

            // Dashboard admin.
            if ($adminPath === '' && in_array($method, ['GET', 'HEAD'], true)) {
                return $next($request);
            }

            // Lock Allocations & Nodes (baik GET maupun aksi lain -> tampilkan HTML 403).
            if (preg_match('#^(allocations|nodes)(?:/.*)?$#', $adminPath)) {
                return $this->denyHtml($request, 'Akses Allocations dan Nodes dibatasi oleh sistem keamanan.');
            }

            // Daftar server: hanya server milik admin yang bersangkutan.
            if ($adminPath === 'servers' && in_array($method, ['GET', 'HEAD'], true)) {
                return $next($request);
            }

            // Buat server baru: diizinkan, paksa owner_id ke admin aktif.
            if ($adminPath === 'servers/new') {
                if (in_array($method, ['GET', 'POST'], true)) {
                    if ($method === 'POST') {
                        $request->merge(['owner_id' => $actorId]);
                    }

                    return $next($request);
                }

                return $this->deny($request, 'Aksi ini dibatasi oleh sistem keamanan.');
            }

            // Buka / kelola server spesifik: HANYA boleh jika milik sendiri ($server->owner_id === $actorId).
            if (preg_match('#^servers/view/([0-9]+)(?:/(.*))?$#', $adminPath, $match)) {
                $serverId = (int) $match[1];

                $server = Server::query()->find($serverId);
                if (!$server) {
                    return $this->deny($request, 'Server tidak ditemukan.');
                }

                if ((int) $server->owner_id !== $actorId) {
                    return $this->deny($request, 'Anda hanya dapat membuka server milik Anda sendiri.');
                }

                // Cegah pemindahan owner_id ke user lain saat update.
                if (in_array($method, ['PATCH', 'PUT', 'POST'], true)) {
                    $request->merge(['owner_id' => $actorId]);
                }

                return $next($request);
            }

            // ADD NEW USER: diizinkan untuk admin lain.
            if ($adminPath === 'users/new') {
                if (in_array($method, ['GET', 'POST'], true)) {
                    if ($method === 'POST') {
                        $request->merge(['root_admin' => false]);
                    }

                    return $next($request);
                }

                return $this->deny($request, 'Aksi ini dibatasi oleh sistem keamanan.');
            }

            // Lihat / edit akun sendiri saja.
            if (preg_match('#^users/view/([0-9]+)$#', $adminPath, $match)) {
                if ((int) $match[1] !== $actorId) {
                    return $this->deny($request, 'Anda tidak dapat mengelola user lain.');
                }

                if ($method === 'PATCH') {
                    $request->merge(['root_admin' => (bool) $actor->root_admin]);
                }

                if (in_array($method, ['GET', 'HEAD', 'PATCH'], true)) {
                    return $next($request);
                }

                return $this->deny($request, 'Aksi ini dibatasi oleh sistem keamanan.');
            }

            return $this->deny($request, 'Aksi ini dibatasi oleh sistem keamanan.');
        }

        /*
         * APPLICATION API (/api/application/...) - Diizinkan untuk admin lain dengan batas kepemilikan.
         */
        if (str_starts_with($path, 'api/application/')) {
            $apiPath = substr($path, strlen('api/application/'));

            // Kunci Allocations & Nodes API -> tampilkan HTML 403 sesuai permintaan.
            if (preg_match('#^(allocations|nodes)(?:/.*)?$#', $apiPath)) {
                return $this->denyHtml($request, 'Akses Allocations dan Nodes dibatasi oleh sistem keamanan.');
            }

            // Server API: GET list (terfilter milik sendiri) atau POST create (paksa milik sendiri).
            if ($apiPath === 'servers') {
                if (in_array($method, ['GET', 'HEAD'], true)) {
                    return $next($request);
                }

                if ($method === 'POST') {
                    $request->merge([
                        'user'     => $actorId,
                        'owner_id' => $actorId,
                    ]);

                    return $next($request);
                }

                return $this->deny($request, 'Operasi server API tidak diizinkan.');
            }

            // Server via external_id: hanya jika milik sendiri.
            if (preg_match('#^servers/external/([^/]+)$#', $apiPath, $match)) {
                $server = Server::query()->where('external_id', $match[1])->first();
                if (!$server) {
                    return $this->deny($request, 'Server tidak ditemukan.');
                }

                if ((int) $server->owner_id !== $actorId) {
                    return $this->deny($request, 'Anda hanya dapat mengakses server milik Anda sendiri.');
                }

                if (in_array($method, ['PATCH', 'PUT', 'POST'], true)) {
                    $request->merge(['user' => $actorId]);
                }

                return $next($request);
            }

            // Operasi server spesifik ID: HANYA jika milik sendiri.
            if (preg_match('#^servers/([0-9]+)(?:/(.*))?$#', $apiPath, $match)) {
                $serverId = (int) $match[1];

                $server = Server::query()->find($serverId);
                if (!$server) {
                    return $this->deny($request, 'Server tidak ditemukan.');
                }

                if ((int) $server->owner_id !== $actorId) {
                    return $this->deny($request, 'Anda hanya dapat mengakses server milik Anda sendiri.');
                }

                if (in_array($method, ['PATCH', 'PUT', 'POST'], true)) {
                    $request->merge(['user' => $actorId]);
                }

                return $next($request);
            }

            // User API: GET atau POST user baru (non-root_admin).
            if ($apiPath === 'users') {
                if (in_array($method, ['GET', 'HEAD'], true)) {
                    return $next($request);
                }

                if ($method === 'POST') {
                    $request->merge(['root_admin' => false]);

                    return $next($request);
                }

                return $this->deny($request, 'Operasi user API dibatasi.');
            }

            // User spesifik API: hanya diri sendiri.
            if (preg_match('#^users/([0-9]+)$#', $apiPath, $match)) {
                if ((int) $match[1] !== $actorId) {
                    return $this->deny($request, 'Anda tidak dapat mengelola user lain.');
                }

                if (in_array($method, ['PATCH', 'PUT'], true)) {
                    $request->merge(['root_admin' => (bool) $actor->root_admin]);
                }

                if (in_array($method, ['GET', 'HEAD', 'PATCH', 'PUT'], true)) {
                    return $next($request);
                }

                return $this->deny($request, 'Operasi user API dibatasi.');
            }

            return $next($request);
        }

        return $next($request);
    }

    private function denyHtml(Request $request, string $reason): Response
    {
        $this->writeAuditLog($request, $reason);

        $html = <<<'HTML'
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>403 - REN CLOUDS</title>
<style>
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;
background:#070b16;color:#eaf2ff;font-family:Arial,sans-serif;padding:20px}
.panel{width:100%;max-width:520px;text-align:center;padding:42px 28px;
border:1px solid #1e3a60;border-radius:22px;background:#0d1628;
box-shadow:0 20px 80px #0008}
.logo{font-size:14px;letter-spacing:5px;color:#38bdf8;font-weight:800}
.code{font-size:76px;font-weight:900;margin:24px 0 8px;color:#60a5fa}
h1{font-size:21px;letter-spacing:2px;margin:0 0 18px}
p{color:#a9b9d0;line-height:1.7}
.line{height:1px;background:#1e3a60;margin:28px 0}
.footer{font-size:11px;letter-spacing:2px;color:#64748b}
</style>
</head>
<body>
<div class="panel">
<div class="logo">REN CLOUDS</div>
<div class="code">403</div>
<h1>ACCESS DENIED</h1>
<p>Aksi ini dibatasi oleh sistem keamanan.</p>
<div class="line"></div>
<p class="footer">PROTECTED BY RENDZZ</p>
<p class="footer">REN CLOUDS SECURITY SYSTEM</p>
</div>
</body>
</html>
HTML;

        return response($html, 403)->header('Content-Type', 'text/html; charset=UTF-8');
    }

    private function deny(Request $request, string $reason): Response
    {
        $this->writeAuditLog($request, $reason);

        if ($request->expectsJson() || str_starts_with($request->path(), 'api/')) {
            return response()->json([
                'errors' => [[
                    'code'   => 'AccessDeniedHttpException',
                    'status' => '403',
                    'detail' => $reason,
                ]],
            ], 403);
        }

        return $this->denyHtml($request, $reason);
    }

    private function writeAuditLog(Request $request, string $reason): void
    {
        Log::warning('RENClouds Guardian V5: Access denied', [
            'user_id' => optional($request->user())->id,
            'method'  => $request->method(),
            'path'    => $request->path(),
            'ip'      => $request->ip(),
            'reason'  => $reason,
        ]);
    }
}
PHP

echo "[3/7] Memasang middleware pada RouteServiceProvider..."

python3 - <<'PY'
from pathlib import Path
import re

root = Path("/var/www/pterodactyl")
file = root / "app/Providers/RouteServiceProvider.php"
text = file.read_text()

v5_class = "\\Pterodactyl\\Http\\Middleware\\RenCloudsGuardianV5::class"

# Bersihkan referensi versi lama jika ada
for old_mw in [
    "\\Pterodactyl\\Http\\Middleware\\RenCloudsGuardianV4::class",
    "\\Pterodactyl\\Http\\Middleware\\RenCloudsGuardianV3::class",
]:
    text = text.replace(f", {old_mw}", "")
    text = text.replace(old_mw, "")

admin_base = "['auth.session', RequireTwoFactorAuthentication::class, AdminAuthenticate::class]"
admin_v5 = f"['auth.session', RequireTwoFactorAuthentication::class, AdminAuthenticate::class, {v5_class}]"

api_base = "['application-api', 'throttle:api.application']"
api_v5 = f"['application-api', 'throttle:api.application', {v5_class}]"

if admin_v5 not in text:
    if text.count(admin_base) != 1:
        raise RuntimeError("Admin middleware insertion point tidak cocok.")
    text = text.replace(admin_base, admin_v5, 1)

if api_v5 not in text:
    if text.count(api_base) != 1:
        raise RuntimeError("Application API middleware insertion point tidak cocok.")
    text = text.replace(api_base, api_v5, 1)

file.write_text(text)
print("[OK] Middleware admin dan Application API terdaftar ke V5.")
PY

echo "[4/7] Menyelaraskan query Server & User (hanya milik sendiri untuk ID != 1)..."

python3 - <<'PY'
from pathlib import Path

root = Path("/var/www/pterodactyl")

# 1. Admin Server Controller: selain ID 1 hanya lihat server miliknya sendiri
admin_srv = root / "app/Http/Controllers/Admin/Servers/ServerController.php"
txt_admin_srv = admin_srv.read_text()

clean_admin_srv = "Server::query()->with('node', 'user', 'allocation')"
guarded_admin_srv = "Server::query()->when((int) \$request->user()->id !== 1, fn (\$query) => \$query->where('owner_id', \$request->user()->id))->with('node', 'user', 'allocation')"

if guarded_admin_srv not in txt_admin_srv:
    if txt_admin_srv.count(clean_admin_srv) != 1:
        raise RuntimeError("Lokasi query Admin ServerController tidak cocok.")
    txt_admin_srv = txt_admin_srv.replace(clean_admin_srv, guarded_admin_srv, 1)
    admin_srv.write_text(txt_admin_srv)

# 2. Application API Server Controller: selain ID 1 hanya lihat server miliknya sendiri
api_srv = root / "app/Http/Controllers/Api/Application/Servers/ServerController.php"
txt_api_srv = api_srv.read_text()

clean_api_srv = "QueryBuilder::for(Server::query())"
guarded_api_srv = "QueryBuilder::for(Server::query()->when((int) request()->user()->id !== 1, fn (\$query) => \$query->where('owner_id', request()->user()->id)))"

if guarded_api_srv not in txt_api_srv:
    if txt_api_srv.count(clean_api_srv) != 1:
        raise RuntimeError("Lokasi query API ServerController tidak cocok.")
    txt_api_srv = txt_api_srv.replace(clean_api_srv, guarded_api_srv, 1)
    api_srv.write_text(txt_api_srv)

# 3. Application API User Controller: selain ID 1 hanya lihat dirinya sendiri
api_usr = root / "app/Http/Controllers/Api/Application/Users/UserController.php"
txt_api_usr = api_usr.read_text()

clean_api_usr = "QueryBuilder::for(User::query())"
guarded_api_usr = "QueryBuilder::for(User::query()->when((int) request()->user()?->id !== 1, fn (\$query) => \$query->where('id', request()->user()?->id)))"

if guarded_api_usr not in txt_api_usr:
    if txt_api_usr.count(clean_api_usr) != 1:
        raise RuntimeError("Lokasi query API UserController tidak cocok.")
    txt_api_usr = txt_api_usr.replace(clean_api_usr, guarded_api_usr, 1)
    api_usr.write_text(txt_api_usr)

print("[OK] Query Server & User sudah disesuaikan.")
PY

echo "[5/7] Validasi sintaks PHP..."
PHP_FILES=(
    "$MIDDLEWARE"
    "$ROOT/app/Providers/RouteServiceProvider.php"
    "$ROOT/app/Http/Controllers/Admin/Servers/ServerController.php"
    "$ROOT/app/Http/Controllers/Api/Application/Servers/ServerController.php"
    "$ROOT/app/Http/Controllers/Api/Application/Users/UserController.php"
)

for f in "${PHP_FILES[@]}"; do
    php -l "$f" >/dev/null
done
echo "[OK] Semua file PHP valid."

echo "[6/7] Membersihkan cache Laravel..."
php artisan optimize:clear

echo "[7/7] Memeriksa route..."
php artisan route:list --path=admin/servers >/dev/null
php artisan route:list --path=api/application/servers >/dev/null

trap - ERR

echo
echo "=============================================="
echo " REN CLOUDS GUARDIAN V5 BERHASIL TERPASANG"
echo "=============================================="
echo "Backup : $BACKUP"
echo "Owner  : User ID 1 (Akses penuh)"
echo "Admin (ID 2+):"
echo "  - Bisa ADD NEW USER & CREATE SERVER"
echo "  - Bisa pakai APPLICATION API (terbatas server sendiri)"
echo "  - HANYA bisa buka/kelola server miliknya sendiri"
echo "  - ALLOCATIONS & NODES dikunci -> tampil HTML 403"
echo "=============================================="
