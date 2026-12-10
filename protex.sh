#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="/var/www/pterodactyl"
STAMP="$(date +%Y%m%d-%H%M%S)"
BACKUP="/root/renclouds-guardian-v3-backup-${STAMP}"
MIDDLEWARE="$ROOT/app/Http/Middleware/RenCloudsGuardianV3.php"
echo "=============================================="
echo "       REN CLOUDS GUARDIAN V3 INSTALLER"
echo "       Pterodactyl 1.11.x"
echo "=============================================="
if [[ $EUID -ne 0 ]]; then
    echo "[ERROR] Jalankan sebagai root."
    exit 1
fi
cd "$ROOT" || {
    echo "[ERROR] Panel tidak ditemukan: $ROOT"
    exit 1
}
FILES=(
    app/Providers/RouteServiceProvider.php
    app/Http/Controllers/Admin/Servers/ServerController.php
    app/Http/Controllers/Api/Application/Servers/ServerController.php
    app/Http/Controllers/Admin/UserController.php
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
tar -czf "$BACKUP/panel-files.tar.gz" \
    "${FILES[@]}" \
    2>/dev/null
if [[ -f "$MIDDLEWARE" ]]; then
    cp -a "$MIDDLEWARE" "$BACKUP/previous-middleware.php"
    touch "$BACKUP/middleware-existed"
fi
echo "[OK] Backup: $BACKUP"
rollback() {
    echo
    echo "[ROLLBACK] Memulihkan file..."
    tar -xzf "$BACKUP/panel-files.tar.gz" -C "$ROOT"
    if [[ -f "$BACKUP/middleware-existed" ]]; then
        cp -a "$BACKUP/previous-middleware.php" "$MIDDLEWARE"
    else
        rm -f "$MIDDLEWARE"
    fi
    cd "$ROOT"
    php artisan optimize:clear || true
    echo "[ROLLBACK] Selesai."
}
trap 'rollback' ERR
echo "[2/7] Membuat middleware Guardian..."
cat > "$MIDDLEWARE" <<'PHP'
<?php
namespace Pterodactyl\Http\Middleware;
use Closure;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Log;
use Pterodactyl\Models\Server;
use Pterodactyl\Models\User;
use Symfony\Component\HttpFoundation\Response;
class RenCloudsGuardianV3
{
    public function handle(Request $request, Closure $next): Response
    {
        $actor = $request->user();
        if (!$actor || !$actor->root_admin) {
            return $this->deny($request, 'Administrator access required.');
        }
        // Owner ID 1 selalu memiliki akses penuh.
        if ((int) $actor->id === 1) {
            return $next($request);
        }
        $path = trim($request->path(), '/');
        $method = strtoupper($request->method());
        $actorId = (int) $actor->id;
        /*
         * ADMIN PANEL
         */
        if (str_starts_with($path, 'admin/')) {
            $adminPath = substr($path, 6);
            // Dashboard.
            if ($adminPath === '' && $method === 'GET') {
                return $next($request);
            }
            // Daftar server milik sendiri.
            if ($adminPath === 'servers' && $method === 'GET') {
                return $next($request);
            }
            // Pembuatan server: pemilik dipaksa menjadi akun aktif.
            if ($adminPath === 'servers/new') {
                if (in_array($method, ['GET', 'POST'], true)) {
                    if ($method === 'POST') {
                        $request->merge(['owner_id' => $actorId]);
                    }
                    return $next($request);
                }
                return $this->deny($request, 'Invalid server creation action.');
            }
            // Server hanya boleh diakses pemiliknya.
            if (preg_match('#^servers/view/([0-9]+)(?:/.*)?$#', $adminPath, $match)) {
                if (!$this->ownsServer((int) $match[1], $actorId)) {
                    return $this->deny($request, 'Server ini bukan milik akun Anda.');
                }
                // Perubahan owner_id tidak diperbolehkan.
                if ($method === 'PATCH' && str_ends_with($adminPath, '/details')) {
                    $request->merge(['owner_id' => $actorId]);
                }
                // Transfer server hanya untuk Owner.
                if (str_ends_with($adminPath, '/manage/transfer')) {
                    return $this->deny($request, 'Only the REN CLOUDS Owner can transfer servers.');
                }
                return $next($request);
            }
            // Admin hanya boleh melihat dan memperbarui akunnya sendiri.
            if (preg_match('#^users/view/([0-9]+)$#', $adminPath, $match)) {
                if ((int) $match[1] !== $actorId) {
                    return $this->deny($request, 'You cannot manage another user.');
                }
                if ($method === 'PATCH') {
                    $request->merge(['root_admin' => (bool) $actor->root_admin]);
                }
                if (in_array($method, ['GET', 'PATCH'], true)) {
                    return $next($request);
                }
                return $this->deny($request, 'User deletion is restricted to Owner.');
            }
            // Informasi node dan konfigurasi hanya boleh dibaca.
            if (preg_match('#^(nodes|locations|nests|eggs|allocations|mounts)(?:/.*)?$#', $adminPath)) {
                if ($method === 'GET' || $method === 'HEAD') {
                    return $next($request);
                }
                return $this->deny($request, 'Global configuration is Owner-only.');
            }
            // User management, global settings, dan fitur admin lainnya.
            return $this->deny($request, 'This administration feature is Owner-only.');
        }
        /*
         * APPLICATION API
         */
        if (str_starts_with($path, 'api/application/')) {
            $apiPath = substr($path, strlen('api/application/'));
            // Server API.
            if ($apiPath === 'servers') {
                if ($method === 'GET') {
                    return $next($request);
                }
                if ($method === 'POST') {
                    $request->merge([
                        'user' => $actorId,
                        'owner_id' => $actorId,
                    ]);
                    return $next($request);
                }
                return $this->deny($request, 'Invalid server API operation.');
            }
            // Server melalui external_id.
            if (preg_match('#^servers/external/([^/]+)$#', $apiPath, $match)) {
                $server = Server::query()
                    ->where('external_id', $match[1])
                    ->first();
                if (!$server || (int) $server->owner_id !== $actorId) {
                    return $this->deny($request, 'Server ini bukan milik akun Anda.');
                }
                return $next($request);
            }
            // Semua operasi server harus melewati pemeriksaan kepemilikan.
            if (preg_match('#^servers/([0-9]+)(?:/.*)?$#', $apiPath, $match)) {
                if (!$this->ownsServer((int) $match[1], $actorId)) {
                    return $this->deny($request, 'Server ini bukan milik akun Anda.');
                }
                // Cegah transfer server melalui API details.
                if (str_ends_with($apiPath, '/details')) {
                    $request->merge(['user' => $actorId]);
                }
                return $next($request);
            }
            // User API.
            if ($apiPath === 'users') {
                if ($method === 'GET') {
                    return $next($request);
                }
                if ($method === 'POST') {
                    $request->merge(['root_admin' => false]);
                    return $next($request);
                }
                return $this->deny($request, 'User operation restricted.');
            }
            if (preg_match('#^users/([0-9]+)$#', $apiPath, $match)) {
                if ((int) $match[1] !== $actorId) {
                    return $this->deny($request, 'You cannot manage another user.');
                }
                if ($method === 'PATCH') {
                    $request->merge([
                        'root_admin' => (bool) $actor->root_admin,
                    ]);
                    return $next($request);
                }
                if ($method === 'GET') {
                    return $next($request);
                }
                return $this->deny($request, 'User deletion is restricted to Owner.');
            }
            // Metadata API: read-only.
            if (preg_match('#^(nodes|locations|nests|eggs|allocations)(?:/.*)?$#', $apiPath)) {
                if ($method === 'GET' || $method === 'HEAD') {
                    return $next($request);
                }
                return $this->deny($request, 'Global configuration is Owner-only.');
            }
            return $this->deny($request, 'Application API operation restricted.');
        }
        return $next($request);
    }
    private function ownsServer(int $serverId, int $actorId): bool
    {
        $server = Server::query()->find($serverId);
        return $server !== null && (int) $server->owner_id === $actorId;
    }
    private function deny(Request $request, string $reason): Response
    {
        Log::warning('RENClouds Guardian V3: Access denied', [
            'user_id' => optional($request->user())->id,
            'method' => $request->method(),
            'path' => $request->path(),
            'ip' => $request->ip(),
            'reason' => $reason,
        ]);
        if ($request->expectsJson() || str_starts_with($request->path(), 'api/')) {
            return response()->json([
                'errors' => [[
                    'code' => 'AccessDeniedHttpException',
                    'status' => '403',
                    'detail' => $reason,
                ]],
            ], 403);
        }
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
<p>Server ini bukan milik akun Anda.</p>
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
echo "[3/7] Memasang middleware pada route..."
python3 <<'PY'
from pathlib import Path
root = Path("/var/www/pterodactyl")
file = root / "app/Providers/RouteServiceProvider.php"
text = file.read_text()
old_admin = "['auth.session', RequireTwoFactorAuthentication::class, AdminAuthenticate::class])"
new_admin = "['auth.session', RequireTwoFactorAuthentication::class, AdminAuthenticate::class, \\\\Pterodactyl\\\\Http\\\\Middleware\\\\RenCloudsGuardianV3::class])"
old_api = "['application-api', 'throttle:api.application'])"
new_api = "['application-api', 'throttle:api.application', \\\\Pterodactyl\\\\Http\\\\Middleware\\\\RenCloudsGuardianV3::class])"
if text.count(old_admin) != 1:
    raise RuntimeError("Admin middleware insertion point tidak cocok.")
if text.count(old_api) != 1:
    raise RuntimeError("Application API middleware insertion point tidak cocok.")
text = text.replace(old_admin, new_admin)
text = text.replace(old_api, new_api)
file.write_text(text)
print("[OK] Middleware admin dan Application API terdaftar.")
PY
echo "[4/7] Membatasi daftar server admin..."
python3 <<'PY'
from pathlib import Path
root = Path("/var/www/pterodactyl")
changes = {
    "app/Http/Controllers/Admin/Servers/ServerController.php": (
        "Server::query()->with('node', 'user', 'allocation')",
        "Server::query()->when((int) $request->user()->id !== 1, fn ($query) => $query->where('owner_id', $request->user()->id))->with('node', 'user', 'allocation')",
    ),
    "app/Http/Controllers/Api/Application/Servers/ServerController.php": (
        "QueryBuilder::for(Server::query())",
        "QueryBuilder::for(Server::query()->when((int) request()->user()->id !== 1, fn ($query) => $query->where('owner_id', request()->user()->id)))",
    ),
    "app/Http/Controllers/Api/Application/Users/UserController.php": (
        "QueryBuilder::for(User::query())",
        "QueryBuilder::for(User::query()->when((int) $request->user()->id !== 1, fn ($query) => $query->where('id', $request->user()->id)))",
    ),
}
for name, (old, new) in changes.items():
    file = root / name
    content = file.read_text()
    if content.count(old) != 1:
        raise RuntimeError(f"Lokasi patch tidak cocok: {name}")
    file.write_text(content.replace(old, new))
print("[OK] Query server dan user API dibatasi.")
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
    php -l "$f"
done
echo "[6/7] Membersihkan cache Laravel..."
php artisan optimize:clear
echo "[7/7] Memeriksa route..."
php artisan route:list --path=admin/servers >/dev/null
php artisan route:list --path=api/application/servers >/dev/null
trap - ERR
echo
echo "=============================================="
echo " REN CLOUDS GUARDIAN V3 TERPASANG"
echo "=============================================="
echo "Backup : $BACKUP"
echo "Owner  : User ID 1"
echo "Admin  : User ID 2+"
echo "Audit  : storage/logs/laravel.log"
echo
echo "PENTING:"
echo "1. Backup tersimpan di atas."
echo "2. Periksa halaman login dan dashboard."
echo "3. Uji dengan akun admin non-owner."
echo "4. Jangan hapus backup sebelum pengujian."
echo
echo "Rollback manual:"
echo "cd $ROOT"
echo "tar -xzf $BACKUP/panel-files.tar.gz -C $ROOT"
echo "php artisan optimize:clear"
echo "=============================================="
