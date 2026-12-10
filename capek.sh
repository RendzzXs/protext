#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="/var/www/pterodactyl"
STAMP="$(date +%Y%m%d-%H%M%S)"
BACKUP="/root/renclouds-guardian-v4-backup-${STAMP}"
MIDDLEWARE="$ROOT/app/Http/Middleware/RenCloudsGuardianV4.php"
LEGACY_MIDDLEWARE="$ROOT/app/Http/Middleware/RenCloudsGuardianV3.php"
GUARDIAN_TAG="RENCLOUDS_GUARDIAN_V4"

echo "=============================================="
echo "       REN CLOUDS GUARDIAN V4 INSTALLER"
echo "    Pterodactyl 1.11.x (Hardened & Idempotent)"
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

echo "[1/8] Membuat backup snapshot..."
tar -czf "$BACKUP/panel-files.tar.gz" "${FILES[@]}" 2>/dev/null

for mw in "$MIDDLEWARE" "$LEGACY_MIDDLEWARE"; do
    base="$(basename "$mw")"
    if [[ -f "$mw" ]]; then
        cp -a "$mw" "$BACKUP/${base}.bak"
        touch "$BACKUP/${base}.existed"
    fi
done

echo "[OK] Backup tersimpan di: $BACKUP"

rollback() {
    echo
    echo "[ROLLBACK] Terjadi kesalahan, memulihkan file..."
    tar -xzf "$BACKUP/panel-files.tar.gz" -C "$ROOT"

    for mw in "$MIDDLEWARE" "$LEGACY_MIDDLEWARE"; do
        base="$(basename "$mw")"
        if [[ -f "$BACKUP/${base}.existed" ]]; then
            cp -a "$BACKUP/${base}.bak" "$mw"
        else
            rm -f "$mw"
        fi
    done

    cd "$ROOT"
    php artisan optimize:clear || true
    echo "[ROLLBACK] Pemulihan selesai."
}

trap 'rollback' ERR

echo "[2/8] Menulis middleware RenCloudsGuardianV4..."

cat > "$MIDDLEWARE" <<'PHP'
<?php

namespace Pterodactyl\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Log;
use Pterodactyl\Models\Server;
use Symfony\Component\HttpFoundation\Response;

class RenCloudsGuardianV4
{
    private const OWNER_ID = 1;

    /**
     * Subpath di /admin/servers/view/{id}/... yang khusus Owner.
     */
    private const OWNER_ONLY_SUBPATHS = [
        'delete',
        'manage/transfer',
        'manage/reinstall',
        'settings',
        'database',
        'mounts',
    ];

    /**
     * Subpath di /api/application/servers/{id}/... yang khusus Owner.
     */
    private const OWNER_ONLY_API_SUBPATHS = [
        'rebuild',
        'reinstall',
        'suspend',
        'unsuspend',
    ];

    public function handle(Request $request, Closure $next): Response
    {
        $actor = $request->user();

        if (!$actor || !$actor->root_admin) {
            return $this->deny($request, 'Administrator access required.');
        }

        // Owner utama (ID 1) memiliki akses penuh.
        if ((int) $actor->id === self::OWNER_ID) {
            return $next($request);
        }

        $path    = trim($request->path(), '/');
        $method  = strtoupper($request->method());
        $actorId = (int) $actor->id;

        /*
         * 1. ADMIN PANEL (/admin/...)
         */
        if (str_starts_with($path, 'admin/')) {
            $adminPath = substr($path, 6);

            // Dashboard admin.
            if ($adminPath === '' && in_array($method, ['GET', 'HEAD'], true)) {
                return $next($request);
            }

            // Daftar server: admin boleh lihat semua.
            if ($adminPath === 'servers' && in_array($method, ['GET', 'HEAD'], true)) {
                return $next($request);
            }

            // Buat server baru: paksa owner_id ke admin yang sedang login.
            if ($adminPath === 'servers/new') {
                if (in_array($method, ['GET', 'POST'], true)) {
                    if ($method === 'POST') {
                        $request->merge(['owner_id' => $actorId]);
                    }

                    return $next($request);
                }

                return $this->deny($request, 'Invalid server creation method.');
            }

            // Detail & edit server tertentu.
            if (preg_match('#^servers/view/([0-9]+)(?:/(.*))?$#', $adminPath, $match)) {
                $serverId = (int) $match[1];
                $subPath  = trim($match[2] ?? '', '/');

                $server = Server::query()->find($serverId);
                if (!$server) {
                    return $this->deny($request, 'Server tidak ditemukan.');
                }

                foreach (self::OWNER_ONLY_SUBPATHS as $blocked) {
                    if ($subPath === $blocked || str_starts_with($subPath, $blocked . '/')) {
                        return $this->deny($request, "Aksi '{$blocked}' hanya untuk Owner.");
                    }
                }

                // Kunci kepemilikan & alokasi inti saat update detail/build.
                if (in_array($method, ['PATCH', 'PUT', 'POST'], true)) {
                    $request->merge([
                        'owner_id' => $server->owner_id,
                    ]);

                    if ($subPath === 'build') {
                        $request->merge([
                            'allocation_id' => $server->allocation_id,
                        ]);
                    }
                }

                return $next($request);
            }

            // Admin hanya boleh melihat & mengedit profilnya sendiri (tanpa promosi root_admin).
            if (preg_match('#^users/view/([0-9]+)$#', $adminPath, $match)) {
                if ((int) $match[1] !== $actorId) {
                    return $this->deny($request, 'Anda tidak diizinkan mengelola user lain.');
                }

                if ($method === 'PATCH') {
                    $request->merge([
                        'root_admin' => (bool) $actor->root_admin,
                    ]);
                }

                if (in_array($method, ['GET', 'HEAD', 'PATCH'], true)) {
                    return $next($request);
                }

                return $this->deny($request, 'Aksi user ini dibatasi untuk Owner.');
            }

            // Resource infrastruktur: hanya read-only.
            if (preg_match('#^(nodes|locations|nests|eggs|allocations|mounts|databases)(?:/.*)?$#', $adminPath)) {
                if (in_array($method, ['GET', 'HEAD'], true)) {
                    return $next($request);
                }

                return $this->deny($request, 'Perubahan konfigurasi global hanya untuk Owner.');
            }

            return $this->deny($request, 'Fitur administrasi ini hanya untuk Owner.');
        }

        /*
         * 2. APPLICATION API (/api/application/...)
         */
        if (str_starts_with($path, 'api/application/')) {
            $apiPath = substr($path, strlen('api/application/'));

            // Koleksi server API.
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

            // Server berdasarkan external_id.
            if (preg_match('#^servers/external/([^/]+)$#', $apiPath, $match)) {
                if (!in_array($method, ['GET', 'HEAD'], true)) {
                    return $this->deny($request, 'Mutasi via external_id dibatasi untuk Owner.');
                }

                $server = Server::query()->where('external_id', $match[1])->first();
                if (!$server) {
                    return $this->deny($request, 'Server tidak ditemukan.');
                }

                return $next($request);
            }

            // Operasi spesifik server ID.
            if (preg_match('#^servers/([0-9]+)(?:/(.*))?$#', $apiPath, $match)) {
                $serverId = (int) $match[1];
                $subPath  = trim($match[2] ?? '', '/');

                $server = Server::query()->find($serverId);
                if (!$server) {
                    return $this->deny($request, 'Server tidak ditemukan.');
                }

                if ($method === 'DELETE') {
                    return $this->deny($request, 'Hapus server via API hanya untuk Owner.');
                }

                foreach (self::OWNER_ONLY_API_SUBPATHS as $blocked) {
                    if ($subPath === $blocked || str_starts_with($subPath, $blocked . '/')) {
                        return $this->deny($request, "Endpoint API '{$blocked}' hanya untuk Owner.");
                    }
                }

                if ($subPath === 'details' && in_array($method, ['PATCH', 'PUT'], true)) {
                    $request->merge(['user' => $server->owner_id]);
                }

                if ($subPath === 'build' && in_array($method, ['PATCH', 'PUT'], true)) {
                    $request->merge(['allocation' => $server->allocation_id]);
                }

                return $next($request);
            }

            // Koleksi user API.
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

            // User spesifik via API.
            if (preg_match('#^users/([0-9]+)$#', $apiPath, $match)) {
                if ((int) $match[1] !== $actorId) {
                    return $this->deny($request, 'Anda tidak diizinkan mengubah user lain via API.');
                }

                if ($method === 'DELETE') {
                    return $this->deny($request, 'Hapus user via API hanya untuk Owner.');
                }

                if (in_array($method, ['PATCH', 'PUT'], true)) {
                    $request->merge([
                        'root_admin' => (bool) $actor->root_admin,
                    ]);
                    $request->request->remove('password');
                }

                if (in_array($method, ['GET', 'HEAD', 'PATCH', 'PUT'], true)) {
                    return $next($request);
                }

                return $this->deny($request, 'Operasi user API tidak diizinkan.');
            }

            // Metadata API: read-only.
            if (preg_match('#^(nodes|locations|nests|eggs|allocations)(?:/.*)?$#', $apiPath)) {
                if (in_array($method, ['GET', 'HEAD'], true)) {
                    return $next($request);
                }

                return $this->deny($request, 'Metadata API hanya dapat dibaca oleh Admin.');
            }

            return $this->deny($request, 'Akses Application API dibatasi oleh Guardian.');
        }

        return $next($request);
    }

    private function deny(Request $request, string $reason): Response
    {
        $user = $request->user();

        $context = [
            'user_id'    => $user?->id,
            'email'      => $user?->email,
            'method'     => $request->method(),
            'path'       => $request->path(),
            'ip'         => $request->ip(),
            'user_agent' => substr((string) $request->userAgent(), 0, 180),
            'reason'     => $reason,
        ];

        Log::warning('RENClouds Guardian V4: Access denied', $context);

        try {
            $auditLine = '[' . now()->toDateTimeString() . '] ' . json_encode($context, JSON_UNESCAPED_SLASHES) . PHP_EOL;
            @file_put_contents(storage_path('logs/renclouds-guardian.log'), $auditLine, FILE_APPEND | LOCK_EX);
        } catch (\Throwable) {
            // Abaikan kegagalan tulis file audit terpisah agar response tetap keluar.
        }

        if ($request->expectsJson() || str_starts_with($request->path(), 'api/')) {
            return response()->json([
                'errors' => [[
                    'code'   => 'AccessDeniedHttpException',
                    'status' => '403',
                    'detail' => $reason,
                ]],
            ], 403);
        }

        $safeReason = htmlspecialchars($reason, ENT_QUOTES, 'UTF-8');

        $html = <<<HTML
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>403 - REN CLOUDS GUARDIAN</title>
<style>
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;
background:radial-gradient(circle at top,#112240 0%,#060a14 70%);color:#eaf2ff;
font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;padding:20px}
.panel{width:100%;max-width:500px;text-align:center;padding:40px 28px;
border:1px solid rgba(56,189,248,0.25);border-radius:24px;
background:rgba(13,22,40,0.82);backdrop-filter:blur(14px);
box-shadow:0 24px 80px rgba(0,0,0,0.65)}
.badge{display:inline-block;font-size:11px;letter-spacing:3px;color:#38bdf8;
font-weight:700;padding:6px 12px;border-radius:999px;
background:rgba(56,189,248,0.1);border:1px solid rgba(56,189,248,0.22)}
.code{font-size:74px;font-weight:900;line-height:1;margin:22px 0 10px;color:#60a5fa}
h1{font-size:20px;letter-spacing:2px;margin:0 0 14px;text-transform:uppercase}
p{color:#a9b9d0;line-height:1.65;margin:0}
.reason{margin-top:12px;font-size:13px;color:#93c5fd}
.line{height:1px;background:rgba(148,163,184,0.16);margin:26px 0}
.footer{font-size:11px;letter-spacing:2px;color:#64748b;margin-top:4px}
</style>
</head>
<body>
<div class="panel">
<span class="badge">REN CLOUDS GUARDIAN V4</span>
<div class="code">403</div>
<h1>Access Denied</h1>
<p>Aksi ini dibatasi oleh kebijakan keamanan panel.</p>
<p class="reason">{$safeReason}</p>
<div class="line"></div>
<p class="footer">PROTECTED BY RENDZZ</p>
<p class="footer">REN CLOUDS SECURITY SYSTEM</p>
</div>
</body>
</html>
HTML;

        return response($html, 403)->header('Content-Type', 'text/html; charset=UTF-8');
    }
}
PHP

echo "[3/8] Memasang middleware pada RouteServiceProvider (idempotent)..."

python3 - <<'PY'
from pathlib import Path

root = Path("/var/www/pterodactyl")
route_file = root / "app/Providers/RouteServiceProvider.php"
text = route_file.read_text()

v4_class = "\\Pterodactyl\\Http\\Middleware\\RenCloudsGuardianV4::class"
v3_class = "\\Pterodactyl\\Http\\Middleware\\RenCloudsGuardianV3::class"

# Ganti referensi V3 jika pernah terpasang sebelumnya
if v3_class in text:
    text = text.replace(f", {v3_class}", "")
    text = text.replace(v3_class, v4_class)

admin_base = "['auth.session', RequireTwoFactorAuthentication::class, AdminAuthenticate::class]"
admin_guarded = f"['auth.session', RequireTwoFactorAuthentication::class, AdminAuthenticate::class, {v4_class}]"

api_base = "['application-api', 'throttle:api.application']"
api_guarded = f"['application-api', 'throttle:api.application', {v4_class}]"

if admin_guarded not in text:
    if text.count(admin_base) != 1:
        raise RuntimeError("Titik penyisipan middleware admin tidak ditemukan atau ambigu.")
    text = text.replace(admin_base, admin_guarded, 1)

if api_guarded not in text:
    if text.count(api_base) != 1:
        raise RuntimeError("Titik penyisipan middleware Application API tidak ditemukan atau ambigu.")
    text = text.replace(api_base, api_guarded, 1)

route_file.write_text(text)
print("[OK] RouteServiceProvider siap dengan RenCloudsGuardianV4.")
PY

echo "[4/8] Menyelaraskan query Server & User (idempotent)..."

python3 - <<'PY'
from pathlib import Path

root = Path("/var/www/pterodactyl")

# 1. Admin Server Controller: tampilkan semua server tanpa filter owner_id
admin_srv_path = root / "app/Http/Controllers/Admin/Servers/ServerController.php"
admin_srv_text = admin_srv_path.read_text()
v3_admin_srv = "Server::query()->when((int) $request->user()->id !== 1, fn ($query) => $query->where('owner_id', $request->user()->id))->with('node', 'user', 'allocation')"
clean_admin_srv = "Server::query()->with('node', 'user', 'allocation')"

if v3_admin_srv in admin_srv_text:
    admin_srv_text = admin_srv_text.replace(v3_admin_srv, clean_admin_srv)
if clean_admin_srv not in admin_srv_text:
    raise RuntimeError("Query Admin ServerController tidak sesuai ekspektasi.")
admin_srv_path.write_text(admin_srv_text)

# 2. Application API Server Controller: tampilkan semua server tanpa filter owner_id
api_srv_path = root / "app/Http/Controllers/Api/Application/Servers/ServerController.php"
api_srv_text = api_srv_path.read_text()
v3_api_srv = "QueryBuilder::for(Server::query()->when((int) request()->user()->id !== 1, fn ($query) => $query->where('owner_id', request()->user()->id)))"
clean_api_srv = "QueryBuilder::for(Server::query())"

if v3_api_srv in api_srv_text:
    api_srv_text = api_srv_text.replace(v3_api_srv, clean_api_srv)
if clean_api_srv not in api_srv_text:
    raise RuntimeError("Query API ServerController tidak sesuai ekspektasi.")
api_srv_path.write_text(api_srv_text)

# 3. Application API User Controller: batasi non-Owner hanya melihat dirinya sendiri
api_usr_path = root / "app/Http/Controllers/Api/Application/Users/UserController.php"
api_usr_text = api_usr_path.read_text()
clean_api_usr = "QueryBuilder::for(User::query())"
guarded_api_usr = "QueryBuilder::for(User::query()->when((int) request()->user()?->id !== 1, fn ($query) => $query->where('id', request()->user()?->id)))"
v3_api_usr = "QueryBuilder::for(User::query()->when((int) $request->user()->id !== 1, fn ($query) => $query->where('id', $request->user()->id)))"

if v3_api_usr in api_usr_text:
    api_usr_text = api_usr_text.replace(v3_api_usr, guarded_api_usr)
elif clean_api_usr in api_usr_text and guarded_api_usr not in api_usr_text:
    api_usr_text = api_usr_text.replace(clean_api_usr, guarded_api_usr, 1)
elif guarded_api_usr not in api_usr_text:
    raise RuntimeError("Query API UserController tidak sesuai ekspektasi.")

api_usr_path.write_text(api_usr_text)
print("[OK] Query Server & User berhasil distandarkan.")
PY

echo "[5/8] Validasi sintaks PHP..."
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
echo "[OK] Semua file PHP lolos syntax check."

echo "[6/8] Membersihkan cache & memeriksa route..."
php artisan optimize:clear
php artisan route:list --path=admin/servers >/dev/null
php artisan route:list --path=api/application/servers >/dev/null
echo "[OK] Cache bersih & route valid."

echo "[7/8] Mereload service web & queue (jika aktif)..."
for svc in php8.3-fpm nginx; do
    if systemctl is-active --quiet "$svc" 2>/dev/null; then
        systemctl reload "$svc" || systemctl restart "$svc"
        echo "[OK] Reloaded $svc"
    fi
done

if systemctl is-active --quiet pteroq 2>/dev/null; then
    systemctl restart pteroq
    echo "[OK] Restarted pteroq"
fi

echo "[8/8] Menyiapkan audit log..."
touch "$ROOT/storage/logs/renclouds-guardian.log"
chown www-data:www-data "$ROOT/storage/logs/renclouds-guardian.log" 2>/dev/null || true

trap - ERR

echo
echo "=============================================="
echo " REN CLOUDS GUARDIAN V4 BERHASIL TERPASANG"
echo "=============================================="
echo "Backup      : $BACKUP"
echo "Owner (ID 1): Akses penuh tanpa batas"
echo "Admin (ID 2+): Bisa lihat & edit server siapa pun,"
echo "              tapi diblokir 403 untuk delete/transfer/"
echo "              reinstall/settings/ubah owner/kelola user lain"
echo "Audit Log   : $ROOT/storage/logs/renclouds-guardian.log"
echo
echo "Rollback cepat:"
echo "  cd $ROOT && tar -xzf $BACKUP/panel-files.tar.gz -C $ROOT && php artisan optimize:clear"
echo "=============================================="
