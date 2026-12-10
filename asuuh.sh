#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="/var/www/pterodactyl"
STAMP="$(date +%Y%m%d-%H%M%S)"
BACKUP="/root/renclouds-guardian-v7-backup-${STAMP}"
MIDDLEWARE="$ROOT/app/Http/Middleware/RenCloudsGuardianV7.php"

echo "=============================================="
echo "       REN CLOUDS GUARDIAN V7 INSTALLER"
echo "       Strict Ownership + Client API Guard"
echo "=============================================="

[[ $EUID -eq 0 ]] || { echo "[ERROR] Jalankan sebagai root."; exit 1; }
cd "$ROOT" || { echo "[ERROR] $ROOT tidak ditemukan."; exit 1; }

FILES=(
    app/Providers/RouteServiceProvider.php
    app/Http/Controllers/Admin/Servers/ServerController.php
    app/Http/Controllers/Api/Application/Servers/ServerController.php
    app/Http/Controllers/Api/Application/Users/UserController.php
    app/Http/Controllers/Api/Client/Servers/ServerController.php
)

for f in "${FILES[@]}"; do
    [[ -f "$f" ]] || { echo "[ERROR] File tidak ditemukan: $f"; exit 1; }
done

mkdir -p "$BACKUP"
echo "[1/8] Membuat backup..."
tar -czf "$BACKUP/panel-files.tar.gz" "${FILES[@]}" 2>/dev/null
echo "[OK] Backup: $BACKUP"

rollback() {
    echo; echo "[ROLLBACK] Memulihkan..."
    tar -xzf "$BACKUP/panel-files.tar.gz" -C "$ROOT"
    cd "$ROOT"
    php artisan optimize:clear || true
    echo "[ROLLBACK] Selesai."
}
trap 'rollback' ERR

# =========================================================
# [2/8] MIDDLEWARE V7
# =========================================================
echo "[2/8] Membuat middleware V7..."

cat > "$MIDDLEWARE" <<'PHP'
<?php

namespace Pterodactyl\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Log;
use Pterodactyl\Models\Server;
use Symfony\Component\HttpFoundation\Response;

class RenCloudsGuardianV7
{
    private const OWNER_ID = 1;

    public function handle(Request $request, Closure $next): Response
    {
        $actor = $request->user();
        if (!$actor || !$actor->root_admin) {
            return $this->deny($request, 'Administrator access required.');
        }

        // Owner (ID 1) → full access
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
            $p = substr($path, 6);

            if ($p === '' && in_array($method, ['GET', 'HEAD'], true)) {
                return $next($request);
            }

            // LOCK Allocations
            if (preg_match('#^allocations(?:/.*)?$#', $p)) {
                return $this->denyHtml($request, 'Akses Allocations dibatasi oleh sistem keamanan.');
            }

            // LOCK Nodes (kecuali endpoint allocation untuk create server)
            if (preg_match('#^nodes(?:/([0-9]+))?/allocations$#', $p, $m) && in_array($method, ['GET', 'HEAD'], true)) {
                return $next($request);
            }
            if (preg_match('#^nodes(?:/.*)?$#', $p)) {
                return $this->denyHtml($request, 'Akses Nodes dibatasi oleh sistem keamanan.');
            }

            // Daftar Server
            if ($p === 'servers' && in_array($method, ['GET', 'HEAD'], true)) {
                return $next($request);
            }

            // CREATE SERVER
            if ($p === 'servers/new') {
                if (in_array($method, ['GET', 'POST'], true)) {
                    if ($method === 'POST') {
                        $request->merge(['owner_id' => $actorId]);
                    }
                    return $next($request);
                }
                return $this->deny($request, 'Aksi ini dibatasi.');
            }

            // VIEW/KELOLA SERVER (ANTI THEFT)
            if (preg_match('#^servers/view/([0-9]+)(?:/(.*))?$#', $p, $m)) {
                $server = Server::query()->find((int) $m[1]);
                if (!$server) {
                    return $this->deny($request, 'Server tidak ditemukan.');
                }
                if ((int) $server->owner_id !== $actorId) {
                    return $this->denyHtml($request, 'Anda hanya dapat membuka server milik Anda sendiri.');
                }
                if (in_array($method, ['PATCH', 'PUT', 'POST'], true)) {
                    $request->merge(['owner_id' => $actorId]);
                }
                return $next($request);
            }

            // ADD NEW USER
            if ($p === 'users/new') {
                if (in_array($method, ['GET', 'POST'], true)) {
                    if ($method === 'POST') {
                        $request->merge(['root_admin' => false]);
                    }
                    return $next($request);
                }
                return $this->deny($request, 'Aksi ini dibatasi.');
            }

            // USER SELF
            if (preg_match('#^users/view/([0-9]+)$#', $p, $m)) {
                if ((int) $m[1] !== $actorId) {
                    return $this->deny($request, 'Anda tidak dapat mengelola user lain.');
                }
                if ($method === 'PATCH') {
                    $request->merge(['root_admin' => (bool) $actor->root_admin]);
                }
                if (in_array($method, ['GET', 'HEAD', 'PATCH'], true)) {
                    return $next($request);
                }
                return $this->deny($request, 'Aksi ini dibatasi.');
            }

            // API KEY (IZINKAN untuk admin ID 2+)
            if (preg_match('#^api(?:/.*)?$#', $p)) {
                if (in_array($method, ['GET', 'POST', 'DELETE'], true)) {
                    return $next($request);
                }
            }

            return $this->denyHtml($request, 'Aksi ini dibatasi oleh sistem keamanan.');
        }

        /*
         * APPLICATION API (/api/application/...)
         */
        if (str_starts_with($path, 'api/application/')) {
            $p = substr($path, strlen('api/application/'));

            // LOCK Allocations & Nodes API
            if (preg_match('#^(allocations|nodes)(?:/.*)?$#', $p)) {
                return $this->deny($request, 'Akses Allocations dan Nodes dibatasi oleh sistem keamanan.');
            }

            // Servers API
            if ($p === 'servers') {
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

            // Server via external_id
            if (preg_match('#^servers/external/([^/]+)$#', $p, $m)) {
                $server = Server::query()->where('external_id', $m[1])->first();
                if (!$server) return $this->deny($request, 'Server tidak ditemukan.');
                if ((int) $server->owner_id !== $actorId) {
                    return $this->deny($request, 'Anda hanya dapat mengakses server milik Anda sendiri.');
                }
                if (in_array($method, ['PATCH', 'PUT', 'POST'], true)) {
                    $request->merge(['user' => $actorId]);
                }
                return $next($request);
            }

            // Server spesifik ID
            if (preg_match('#^servers/([0-9]+)(?:/(.*))?$#', $p, $m)) {
                $server = Server::query()->find((int) $m[1]);
                if (!$server) return $this->deny($request, 'Server tidak ditemukan.');
                if ((int) $server->owner_id !== $actorId) {
                    return $this->deny($request, 'Anda hanya dapat mengakses server milik Anda sendiri.');
                }
                if (in_array($method, ['PATCH', 'PUT', 'POST'], true)) {
                    $request->merge(['user' => $actorId]);
                }
                return $next($request);
            }

            // User API
            if ($p === 'users') {
                if (in_array($method, ['GET', 'HEAD'], true)) return $next($request);
                if ($method === 'POST') {
                    $request->merge(['root_admin' => false]);
                    return $next($request);
                }
                return $this->deny($request, 'Operasi user API dibatasi.');
            }

            if (preg_match('#^users/([0-9]+)$#', $p, $m)) {
                if ((int) $m[1] !== $actorId) {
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

        /*
         * CLIENT API (/api/client/...)
         * BLOKIR TOTAL untuk admin ID 2+ yang bukan subuser/pemilik
         */
        if (str_starts_with($path, 'api/client/')) {
            $p = substr($path, strlen('api/client/'));

            // Izinkan resource non-server (misal: account, api-keys)
            if (!preg_match('#^servers/([^/]+)#', $p, $m)) {
                return $next($request);
            }

            $uuid = $m[1];
            $server = Server::query()->where('uuid', $uuid)->orWhere('uuidShort', $uuid)->first();
            
            if (!$server) {
                return $this->deny($request, 'Server tidak ditemukan.');
            }

            if ((int) $server->owner_id !== $actorId) {
                return $this->denyHtml($request, 'Anda hanya dapat membuka server milik Anda sendiri.');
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
<p>𝗣𝗘𝗡𝗖𝗨𝗥𝗜 𝗚𝗔𝗧𝗔𝗨 𝗠𝗔𝗟𝗨<br>𝗣𝗥𝗢𝗧𝗘𝗖𝗧 𝗕𝗬 𝗥𝗘𝗡𝗗𝗭𝗭</p>
<div class="line"></div>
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
        Log::warning('RENClouds Guardian V7: Access denied', [
            'user_id' => optional($request->user())->id,
            'method'  => $request->method(),
            'path'    => $request->path(),
            'ip'      => $request->ip(),
            'reason'  => $reason,
        ]);
    }
}
PHP

# =========================================================
# [3/8] DAFTARKAN MIDDLEWARE
# =========================================================
echo "[3/8] Memasang middleware pada RouteServiceProvider..."

python3 - <<'PY'
from pathlib import Path

root = Path("/var/www/pterodactyl")
file = root / "app/Providers/RouteServiceProvider.php"
text = file.read_text()

v7_class = "\\Pterodactyl\\Http\\Middleware\\RenCloudsGuardianV7::class"

for old_mw in [
    "\\Pterodactyl\\Http\\Middleware\\RenCloudsGuardianV6::class",
    "\\Pterodactyl\\Http\\Middleware\\RenCloudsGuardianV5::class",
    "\\Pterodactyl\\Http\\Middleware\\RenCloudsGuardianV4::class",
    "\\Pterodactyl\\Http\\Middleware\\RenCloudsGuardianV3::class",
]:
    text = text.replace(f", {old_mw}", "")
    text = text.replace(old_mw, "")

admin_base = "['auth.session', RequireTwoFactorAuthentication::class, AdminAuthenticate::class]"
admin_v7 = f"['auth.session', RequireTwoFactorAuthentication::class, AdminAuthenticate::class, {v7_class}]"

api_base = "['application-api', 'throttle:api.application']"
api_v7 = f"['application-api', 'throttle:api.application', {v7_class}]"

client_base = "['client-api', 'throttle:api.client']"
client_v7 = f"['client-api', 'throttle:api.client', {v7_class}]"

if admin_v7 not in text:
    if text.count(admin_base) != 1:
        raise RuntimeError("Admin middleware insertion point tidak cocok.")
    text = text.replace(admin_base, admin_v7, 1)

if api_v7 not in text:
    if text.count(api_base) != 1:
        raise RuntimeError("Application API middleware insertion point tidak cocok.")
    text = text.replace(api_base, api_v7, 1)

if client_v7 not in text and client_base in text:
    text = text.replace(client_base, client_v7, 1)

file.write_text(text)
print("[OK] Middleware admin, application-api, & client-api terdaftar ke V7.")
PY

# =========================================================
# [4/8] UPDATE QUERY CONTROLLER
# =========================================================
echo "[4/8] Menyelaraskan query Server & User..."

python3 - <<'PY'
from pathlib import Path

root = Path("/var/www/pterodactyl")

admin_srv = root / "app/Http/Controllers/Admin/Servers/ServerController.php"
txt_admin_srv = admin_srv.read_text()
clean_admin_srv = "Server::query()->with('node', 'user', 'allocation')"
guarded_admin_srv = "Server::query()->when((int) request()->user()->id !== 1, fn ($query) => $query->where('owner_id', request()->user()->id))->with('node', 'user', 'allocation')"
if guarded_admin_srv not in txt_admin_srv:
    if txt_admin_srv.count(clean_admin_srv) != 1:
        raise RuntimeError("Lokasi query Admin ServerController tidak cocok.")
    txt_admin_srv = txt_admin_srv.replace(clean_admin_srv, guarded_admin_srv, 1)
    admin_srv.write_text(txt_admin_srv)

api_srv = root / "app/Http/Controllers/Api/Application/Servers/ServerController.php"
txt_api_srv = api_srv.read_text()
clean_api_srv = "QueryBuilder::for(Server::query())"
guarded_api_srv = "QueryBuilder::for(Server::query()->when((int) request()->user()->id !== 1, fn ($query) => $query->where('owner_id', request()->user()->id)))"
if guarded_api_srv not in txt_api_srv:
    if txt_api_srv.count(clean_api_srv) != 1:
        raise RuntimeError("Lokasi query API ServerController tidak cocok.")
    txt_api_srv = txt_api_srv.replace(clean_api_srv, guarded_api_srv, 1)
    api_srv.write_text(txt_api_srv)

api_usr = root / "app/Http/Controllers/Api/Application/Users/UserController.php"
txt_api_usr = api_usr.read_text()
clean_api_usr = "QueryBuilder::for(User::query())"
guarded_api_usr = "QueryBuilder::for(User::query()->when((int) request()->user()?->id !== 1, fn ($query) => $query->where('id', request()->user()?->id)))"
if guarded_api_usr not in txt_api_usr:
    if txt_api_usr.count(clean_api_usr) != 1:
        raise RuntimeError("Lokasi query API UserController tidak cocok.")
    txt_api_usr = txt_api_usr.replace(clean_api_usr, guarded_api_usr, 1)
    api_usr.write_text(txt_api_usr)

print("[OK] Query Server & User sudah disesuaikan.")
PY

# =========================================================
# [5/8] PATCH CLIENT SERVER CONTROLLER (Anti Intip Console)
# =========================================================
echo "[5/8] Menambal Client API ServerController (Anti Intip)..."

cat > "$ROOT/app/Http/Controllers/Api/Client/Servers/ServerController.php" <<'PHP'
<?php

namespace Pterodactyl\Http\Controllers\Api\Client\Servers;

use Illuminate\Support\Facades\Auth;
use Pterodactyl\Models\Server;
use Pterodactyl\Transformers\Api\Client\ServerTransformer;
use Pterodactyl\Services\Servers\GetUserPermissionsService;
use Pterodactyl\Http\Controllers\Api\Client\ClientApiController;
use Pterodactyl\Http\Requests\Api\Client\Servers\GetServerRequest;

class ServerController extends ClientApiController
{
    public function __construct(private GetUserPermissionsService $permissionsService)
    {
        parent::__construct();
    }

    public function index(GetServerRequest $request, Server $server): array
    {
        $authUser = Auth::user();

        if ($authUser->id !== 1 && (int) $server->owner_id !== (int) $authUser->id) {
            abort(403, '𝗣𝗘𝗡𝗖𝗨𝗥𝗜 𝗚𝗔𝗧𝗔𝗨 𝗠𝗔𝗟𝗨 𝗣𝗥𝗢𝗧𝗘𝗖𝗧 𝗕𝗬 𝗥𝗘𝗡𝗗𝗭𝗭');
        }

        return $this->fractal->item($server)
            ->transformWith($this->getTransformer(ServerTransformer::class))
            ->addMeta([
                'is_server_owner' => $request->user()->id === $server->owner_id,
                'user_permissions' => $this->permissionsService->handle($server, $request->user()),
            ])
            ->toArray();
    }
}
PHP

# =========================================================
# [6/8] VALIDASI
# =========================================================
echo "[6/8] Validasi sintaks PHP..."
for f in \
    "$MIDDLEWARE" \
    "$ROOT/app/Providers/RouteServiceProvider.php" \
    "$ROOT/app/Http/Controllers/Admin/Servers/ServerController.php" \
    "$ROOT/app/Http/Controllers/Api/Application/Servers/ServerController.php" \
    "$ROOT/app/Http/Controllers/Api/Application/Users/UserController.php" \
    "$ROOT/app/Http/Controllers/Api/Client/Servers/ServerController.php"
do
    php -l "$f" >/dev/null
done
echo "[OK] Semua file PHP valid."

# =========================================================
# [7/8] CLEAR CACHE
# =========================================================
echo "[7/8] Membersihkan cache Laravel..."
php artisan optimize:clear >/dev/null
php artisan route:clear >/dev/null
php artisan config:clear >/dev/null
php artisan view:clear >/dev/null

# =========================================================
# [8/8] SELESAI
# =========================================================
trap - ERR

echo
echo "=============================================="
echo " REN CLOUDS GUARDIAN V7 BERHASIL TERPASANG"
echo "=============================================="
echo "Backup : $BACKUP"
echo "Owner  : User ID 1 (Full Access)"
echo "Admin (ID 2+):"
echo "  - Bisa ADD NEW USER & CREATE SERVER ✅"
echo "  - Bisa CREATE API KEY ✅"
echo "  - Application API hanya untuk server sendiri ✅"
echo "  - Client API (Console/File/DB) server orang lain → 403 HTML ❌"
echo "  - Intip Console = PENDEK (Anti Maling) 🛡️"
echo "  - Allocations & Nodes dikunci total 🔒"
echo "=============================================="
