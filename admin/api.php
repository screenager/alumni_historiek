<?php
/**
 * Admin API for concertData.json
 * Dual mode:
 * - WordPress mode when wp-load.php is available
 * - Standalone mode with local password file/session auth otherwise
 */

ini_set('display_errors', '0');
ini_set('log_errors', '1');

function tryLoadWordPress(): bool {
    if (defined('ABSPATH') && function_exists('wp_get_current_user')) {
        return true;
    }

    $dir = __DIR__;
    for ($i = 0; $i < 8; $i++) {
        $candidate = $dir . '/wp-load.php';
        if (file_exists($candidate)) {
            require_once $candidate;
            return defined('ABSPATH') && function_exists('wp_get_current_user');
        }
        $dir = dirname($dir);
    }

    return false;
}

$IS_WP_MODE = tryLoadWordPress();
define('ALUMNI_HISTORIEK_ADMIN_API', true);
require_once __DIR__ . '/media.php';

if (!$IS_WP_MODE) {
    ini_set('session.cookie_httponly', '1');
    ini_set('session.cookie_samesite', 'Strict');
    ini_set('session.use_strict_mode', '1');
    if (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') {
        ini_set('session.cookie_secure', '1');
    }
    session_start();
}

function ensureDir(string $path): void {
    if (is_dir($path)) {
        return;
    }
    if (function_exists('wp_mkdir_p')) {
        wp_mkdir_p($path);
        return;
    }
    mkdir($path, 0755, true);
}

function storageInfo(bool $isWpMode): array {
    if ($isWpMode) {
        $mode = get_option('alumni_historiek_storage_mode', 'plugin');

        if ($mode === 'uploads') {
            $uploads = wp_upload_dir();
            $baseDir = trailingslashit($uploads['basedir']) . 'alumni-historiek';
            $baseUrl = trailingslashit($uploads['baseurl']) . 'alumni-historiek';
            return [
                'base_dir' => $baseDir,
                'concerts_url' => $baseUrl . '/concerts',
                'data_file' => $baseDir . '/concertData.json',
                'concerts_dir' => $baseDir . '/concerts',
                'private_dir' => $baseDir . '/private',
            ];
        }
    }

    $baseDir = dirname(__DIR__);
    return [
        'base_dir' => $baseDir,
        'concerts_url' => null,
        'data_file' => $baseDir . '/concertData.json',
        'concerts_dir' => $baseDir . '/concerts',
        'private_dir' => $baseDir . '/private',
    ];
}

function latestPostcardsFilename(string $baseDir): ?string {
    $candidates = glob(rtrim($baseDir, '/\\') . '/postcards*.html');
    if (!is_array($candidates) || $candidates === []) {
        return null;
    }

    $latestFilename = null;
    $latestVersion = -1;

    foreach ($candidates as $path) {
        $filename = basename($path);
        if (preg_match('/^postcards(\d+)\.html$/', $filename, $matches) !== 1) {
            continue;
        }

        $version = (int) $matches[1];
        if ($version > $latestVersion) {
            $latestVersion = $version;
            $latestFilename = $filename;
        }
    }

    if ($latestFilename !== null) {
        return $latestFilename;
    }

    return file_exists(rtrim($baseDir, '/\\') . '/postcards.html') ? 'postcards.html' : null;
}

function pluginBaseUrlFromApiRequest(): string {
    if (function_exists('plugins_url')) {
        return trailingslashit(plugins_url('', dirname(__DIR__) . '/alumni-historiek.php'));
    }

    $scheme = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') ? 'https' : 'http';
    $host = $_SERVER['HTTP_HOST'] ?? 'localhost';
    $scriptName = (string) ($_SERVER['SCRIPT_NAME'] ?? '/admin/api.php');
    $adminDir = rtrim(str_replace('\\', '/', dirname($scriptName)), '/');
    $pluginDir = preg_replace('#/admin$#', '', $adminDir) ?: '';

    return $scheme . '://' . $host . rtrim($pluginDir, '/') . '/';
}

function publicPageUrls(bool $isWpMode): array {
    $baseDir = dirname(__DIR__);
    $latest = latestPostcardsFilename($baseDir);
    $pluginBaseUrl = pluginBaseUrlFromApiRequest();
    $fallbackUrl = $latest !== null ? $pluginBaseUrl . $latest : rtrim($pluginBaseUrl, '/') . '/index.html';

    if ($isWpMode && function_exists('home_url')) {
        return [
            'publicPageUrl' => home_url('/historiek'),
            'fallbackPublicPageUrl' => $fallbackUrl,
        ];
    }

    return [
        'publicPageUrl' => '../index.html',
        'fallbackPublicPageUrl' => '../index.html',
    ];
}

$storage = storageInfo($IS_WP_MODE);
ensureDir($storage['concerts_dir']);
ensureDir($storage['private_dir']);

define('AUDIT_LOG', $storage['private_dir'] . '/audit.log');
define('DATA_FILE', $storage['data_file']);
define('CONCERTS_DIR', $storage['concerts_dir']);
define('PASSWD_FILE', $storage['private_dir'] . '/passwd');
define('RATE_LIMIT_FILE', $storage['private_dir'] . '/rate_limits.json');
define('MAX_LOGIN_ATTEMPTS', 5);
define('RATE_LIMIT_WINDOW', 900);

function generateVideoPosterWithFfmpeg(string $videoPath, string $posterPath): bool {
    if (!function_exists('exec')) {
        return false;
    }

    $ffmpegPath = '';
    $whichOutput = [];
    $whichStatus = 1;
    @exec('command -v ffmpeg 2>/dev/null', $whichOutput, $whichStatus);
    if ($whichStatus === 0 && !empty($whichOutput[0])) {
        $ffmpegPath = trim((string) $whichOutput[0]);
    }
    if ($ffmpegPath === '') {
        return false;
    }

    $command = escapeshellarg($ffmpegPath)
        . ' -nostdin -y -ss 0.2 -i ' . escapeshellarg($videoPath)
        . ' -frames:v 1 -vf ' . escapeshellarg('scale=640:-2')
        . ' -q:v 3 ' . escapeshellarg($posterPath) . ' 2>&1';
    $output = [];
    $status = 1;
    @exec($command, $output, $status);

    return $status === 0 && is_file($posterPath) && filesize($posterPath) > 0;
}

function persistVideoPosters(array $videos, string $concertFolder): ?array {
    foreach ($videos as &$video) {
        if (!is_array($video)) {
            continue;
        }
        if (!empty($video['poster'])) {
            unset($video['posterData']);
            continue;
        }

        if (!preg_match('/^videos\/video(\d+)\.[a-z0-9]+$/i', (string) ($video['src'] ?? ''), $srcMatches)
            || !preg_match('/^[a-z0-9_]+$/i', $concertFolder)) {
            return null;
        }

        $videoPath = CONCERTS_DIR . '/' . $concertFolder . '/' . $video['src'];
        if (!is_file($videoPath)) {
            return null;
        }

        $posterFilename = 'video' . $srcMatches[1] . '_poster.jpg';
        $posterPath = CONCERTS_DIR . '/' . $concertFolder . '/videos/' . $posterFilename;
        ensureDir(dirname($posterPath));

        if (!empty($video['posterData'])) {
            $posterData = (string) $video['posterData'];
            if (!preg_match('/^data:image\/jpeg;base64,([A-Za-z0-9+\/=]+)$/', $posterData, $matches)
                || strlen($matches[1]) > 5000000) {
                return null;
            }
            $imageBytes = base64_decode($matches[1], true);
            if ($imageBytes === false || strlen($imageBytes) < 4 || !str_starts_with($imageBytes, "\xFF\xD8\xFF")) {
                return null;
            }
            if (file_put_contents($posterPath, $imageBytes, LOCK_EX) === false) {
                return null;
            }
        } elseif (!generateVideoPosterWithFfmpeg($videoPath, $posterPath)) {
            return null;
        }

        $video['poster'] = 'videos/' . $posterFilename;
        unset($video['posterData']);
    }
    unset($video);

    return $videos;
}

function sanitizeBackgroundImage(string $image): string {
    return in_array($image, ['aula_wideshot', 'pinnochio'], true) ? $image : 'aula_wideshot';
}

function backgroundSettings(): array {
    global $IS_WP_MODE;

    if ($IS_WP_MODE) {
        return [
            'background_image' => sanitizeBackgroundImage((string) get_option('alumni_historiek_theme_bg_image', 'aula_wideshot')),
        ];
    }

    $data = loadData();
    $settings = $data['settings'] ?? [];
    if (!is_array($settings)) {
        $settings = [];
    }

    return [
        'background_image' => sanitizeBackgroundImage((string) ($settings['background_image'] ?? 'aula_wideshot')),
    ];
}

function saveBackgroundSettings(array $settings): void {
    global $IS_WP_MODE;

    $backgroundImage = sanitizeBackgroundImage((string) ($settings['background_image'] ?? 'aula_wideshot'));
    if ($IS_WP_MODE) {
        update_option('alumni_historiek_theme_bg_image', $backgroundImage);
        return;
    }

    $data = loadData();
    $data['settings'] = is_array($data['settings'] ?? null) ? $data['settings'] : [];
    $data['settings']['background_image'] = $backgroundImage;
    saveData($data);
}

function auditLog(string $user, string $action, string $detail = ''): void {
    global $IS_WP_MODE;
    $ts = $IS_WP_MODE && function_exists('current_time') ? current_time('mysql') : date('Y-m-d H:i:s');
    $ip = $_SERVER['REMOTE_ADDR'] ?? 'unknown';
    $line = "[$ts] user=$user ip=$ip action=$action $detail\n";
    file_put_contents(AUDIT_LOG, $line, FILE_APPEND | LOCK_EX);
}

function jsonResponse(array $data, int $code = 200): void {
    global $IS_WP_MODE;
    if ($IS_WP_MODE && function_exists('status_header')) {
        status_header($code);
    } else {
        http_response_code($code);
    }
    header('Content-Type: application/json; charset=utf-8');
    if ($IS_WP_MODE && function_exists('wp_json_encode')) {
        echo wp_json_encode($data, JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT);
    } else {
        echo json_encode($data, JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT);
    }
    exit;
}

function requireAuth(): string {
    global $IS_WP_MODE;

    if ($IS_WP_MODE) {
        if (!is_user_logged_in()) {
            jsonResponse(['error' => 'Niet ingelogd in WordPress'], 401);
        }
        if (!current_user_can('manage_options')) {
            jsonResponse(['error' => 'Onvoldoende rechten'], 403);
        }
        $user = wp_get_current_user();
        return $user->user_login ?: 'wp-user';
    }

    if (empty($_SESSION['admin_user'])) {
        jsonResponse(['error' => 'Niet ingelogd'], 401);
    }
    return (string) $_SESSION['admin_user'];
}

function loadData(): array {
    $raw = @file_get_contents(DATA_FILE);
    $decoded = json_decode($raw ?: '', true);

    if (!is_array($decoded)) {
        return [
            'header' => ['h1' => '', 'swipe_hint' => '', 'flip_hint' => ''],
            'settings' => ['background_image' => 'aula_wideshot'],
            'concerts' => [],
        ];
    }

    if (!array_key_exists('concerts', $decoded)) {
        return [
            'header' => ['h1' => '', 'swipe_hint' => '', 'flip_hint' => ''],
            'settings' => ['background_image' => 'aula_wideshot'],
            'concerts' => $decoded,
        ];
    }

    if (!isset($decoded['header']) || !is_array($decoded['header'])) {
        $decoded['header'] = ['h1' => '', 'swipe_hint' => '', 'flip_hint' => ''];
    }

    if (!isset($decoded['settings']) || !is_array($decoded['settings'])) {
        $decoded['settings'] = ['background_image' => 'aula_wideshot'];
    } else {
        $decoded['settings']['background_image'] = sanitizeBackgroundImage((string) ($decoded['settings']['background_image'] ?? 'aula_wideshot'));
    }

    return $decoded;
}

function loadConcerts(): array {
    $data = loadData();
    return $data['concerts'] ?? [];
}

function saveConcerts(array $concerts): void {
    $data = loadData();
    $data['concerts'] = $concerts;
    saveData($data);
}

function saveData(array $data): void {
    global $IS_WP_MODE;

    if ($IS_WP_MODE && function_exists('wp_json_encode')) {
        $json = wp_json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT);
    } else {
        $json = json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT);
    }

    $json = preg_replace_callback(
        '/\{\s*"thumb":\s*"([^"]*)"\,\s*"full":\s*"([^"]*)"(?:\,\s*"alt":\s*"([^"]*)")?\s*\}/s',
        function ($m) {
            $line = '{ "thumb": "' . $m[1] . '", "full": "' . $m[2] . '"';
            if (!empty($m[3])) {
                $line .= ', "alt": "' . $m[3] . '"';
            }
            return $line . ' }';
        },
        (string) $json
    );

    $json = rtrim((string) $json) . "\n";
    file_put_contents(DATA_FILE, $json, LOCK_EX);
}

function generateStandaloneCsrfToken(): string {
    if (empty($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }
    return (string) $_SESSION['csrf_token'];
}

function verifyCsrf(): void {
    global $IS_WP_MODE;

    if ($IS_WP_MODE) {
        $nonce = $_SERVER['HTTP_X_WP_NONCE'] ?? $_POST['_wpnonce'] ?? '';
        if (!wp_verify_nonce($nonce, 'alumni_historiek_api')) {
            jsonResponse(['error' => 'Ongeldige nonce — herlaad de pagina'], 403);
        }
        return;
    }

    $token = $_SERVER['HTTP_X_WP_NONCE']
        ?? $_SERVER['HTTP_X_CSRF_TOKEN']
        ?? $_POST['csrf_token']
        ?? '';

    if (empty($_SESSION['csrf_token']) || !hash_equals((string) $_SESSION['csrf_token'], (string) $token)) {
        jsonResponse(['error' => 'Ongeldige CSRF-token — herlaad de pagina'], 403);
    }
}

function requireCsrf(): void {
    if ($_SERVER['REQUEST_METHOD'] === 'POST') {
        verifyCsrf();
    }
}

function loadPasswd(): array {
    $users = [];
    if (!file_exists(PASSWD_FILE)) {
        return $users;
    }

    $lines = file(PASSWD_FILE, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
    if (!is_array($lines)) {
        return $users;
    }

    foreach ($lines as $line) {
        [$user, $hash] = explode(':', $line, 2);
        $users[trim($user)] = trim($hash);
    }
    return $users;
}

function getRateLimits(): array {
    if (!file_exists(RATE_LIMIT_FILE)) {
        return [];
    }
    $data = json_decode((string) file_get_contents(RATE_LIMIT_FILE), true);
    return is_array($data) ? $data : [];
}

function saveRateLimits(array $data): void {
    file_put_contents(RATE_LIMIT_FILE, json_encode($data), LOCK_EX);
}

function checkRateLimit(string $ip): void {
    $limits = getRateLimits();
    $now = time();

    foreach ($limits as $k => $entry) {
        if ($now - (int) ($entry['first'] ?? 0) > RATE_LIMIT_WINDOW) {
            unset($limits[$k]);
        }
    }
    saveRateLimits($limits);

    if (isset($limits[$ip]) && (int) ($limits[$ip]['count'] ?? 0) >= MAX_LOGIN_ATTEMPTS) {
        $remaining = RATE_LIMIT_WINDOW - ($now - (int) $limits[$ip]['first']);
        auditLog('(rate_limited)', 'login_blocked', "ip=$ip remaining={$remaining}s");
        jsonResponse(['error' => 'Te veel pogingen. Probeer opnieuw over ' . ceil($remaining / 60) . ' minuten.'], 429);
    }
}

function recordFailedLogin(string $ip): void {
    $limits = getRateLimits();
    $now = time();

    if (!isset($limits[$ip]) || ($now - (int) $limits[$ip]['first']) > RATE_LIMIT_WINDOW) {
        $limits[$ip] = ['count' => 1, 'first' => $now];
    } else {
        $limits[$ip]['count'] = ((int) $limits[$ip]['count']) + 1;
    }

    saveRateLimits($limits);
}

function clearRateLimit(string $ip): void {
    $limits = getRateLimits();
    unset($limits[$ip]);
    saveRateLimits($limits);
}

$method = $_SERVER['REQUEST_METHOD'];
$action = $_GET['action'] ?? '';

header('X-Content-Type-Options: nosniff');

switch ($action) {
    case 'login':
        if ($IS_WP_MODE) {
            jsonResponse(['error' => 'Gebruik WordPress login via /wp-admin'], 405);
        }

        if ($method !== 'POST') {
            jsonResponse(['error' => 'POST vereist'], 405);
        }

        $ip = $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';
        checkRateLimit($ip);

        $input = json_decode((string) file_get_contents('php://input'), true);
        $username = trim((string) ($input['username'] ?? ''));
        $password = (string) ($input['password'] ?? '');

        $users = loadPasswd();
        if (!isset($users[$username]) || !password_verify($password, $users[$username])) {
            recordFailedLogin($ip);
            auditLog($username ?: '(unknown)', 'login_failed');
            jsonResponse(['error' => 'Ongeldige gebruikersnaam of wachtwoord'], 401);
        }

        clearRateLimit($ip);
        session_regenerate_id(true);
        $_SESSION['admin_user'] = $username;
        $token = generateStandaloneCsrfToken();
        auditLog($username, 'login_success');
        jsonResponse(['ok' => true, 'user' => $username, 'csrf_token' => $token, 'mode' => 'standalone']);
        break;

    case 'logout':
        if ($IS_WP_MODE) {
            jsonResponse(['ok' => true]);
        }

        $user = $_SESSION['admin_user'] ?? '(unknown)';
        auditLog((string) $user, 'logout');
        session_destroy();
        jsonResponse(['ok' => true]);
        break;

    case 'status':
        $publicUrls = publicPageUrls($IS_WP_MODE);
        $concertsBaseUrl = $storage['concerts_url'];
        if ($IS_WP_MODE) {
            if (is_user_logged_in() && current_user_can('manage_options')) {
                $user = wp_get_current_user();
                jsonResponse([
                    'loggedIn' => true,
                    'user' => $user->user_login,
                    'csrf_token' => wp_create_nonce('alumni_historiek_api'),
                    'mode' => 'wordpress',
                    'publicPageUrl' => $publicUrls['publicPageUrl'],
                    'fallbackPublicPageUrl' => $publicUrls['fallbackPublicPageUrl'],
                    'concertsBaseUrl' => $concertsBaseUrl,
                ]);
            }
            jsonResponse([
                'loggedIn' => false,
                'mode' => 'wordpress',
                'publicPageUrl' => $publicUrls['publicPageUrl'],
                'fallbackPublicPageUrl' => $publicUrls['fallbackPublicPageUrl'],
                'concertsBaseUrl' => $concertsBaseUrl,
            ]);
        }

        if (!empty($_SESSION['admin_user'])) {
            jsonResponse([
                'loggedIn' => true,
                'user' => $_SESSION['admin_user'],
                'csrf_token' => generateStandaloneCsrfToken(),
                'mode' => 'standalone',
                'publicPageUrl' => $publicUrls['publicPageUrl'],
                'fallbackPublicPageUrl' => $publicUrls['fallbackPublicPageUrl'],
                'concertsBaseUrl' => $concertsBaseUrl,
            ]);
        }
        jsonResponse([
            'loggedIn' => false,
            'mode' => 'standalone',
            'publicPageUrl' => $publicUrls['publicPageUrl'],
            'fallbackPublicPageUrl' => $publicUrls['fallbackPublicPageUrl'],
            'concertsBaseUrl' => $concertsBaseUrl,
        ]);
        break;

    case 'list':
        requireAuth();
        $data = loadData();
        $data['settings'] = backgroundSettings();
        jsonResponse($data);
        break;

    case 'media_list':
        if ($method !== 'GET') jsonResponse(['error' => 'GET vereist'], 405);
        requireAuth();
        try {
            $files = alumni_historiek_media_inventory($storage);
            $media_base_url = $IS_WP_MODE
                ? alumni_historiek_storage_info()['base_url'] . '/concerts'
                : '../concerts';
            foreach ($files as &$file) {
                $file['url'] = alumni_historiek_media_url($media_base_url, $file['filename']);
            }
            unset($file);
        } catch (RuntimeException $error) {
            jsonResponse(['error' => $error->getMessage()], 500);
        }
        jsonResponse(['files' => array_values($files)]);
        break;

    case 'media_delete_bulk':
        if ($method !== 'POST') jsonResponse(['error' => 'POST vereist'], 405);
        $user = requireAuth();
        requireCsrf();
        $input = json_decode((string) file_get_contents('php://input'), true);
        if (!is_array($input) || !is_array($input['files'] ?? null)) {
            jsonResponse(['error' => 'Een bestandsselectie is vereist'], 400);
        }
        try {
            $result = alumni_historiek_delete_media_batch($storage, $input['files']);
        } catch (RuntimeException $error) {
            jsonResponse(['error' => $error->getMessage()], 409);
        }
        foreach ($result['deleted'] as $path) {
            auditLog($user, 'delete_orphaned_media', 'file=' . json_encode($path));
        }
        jsonResponse($result);
        break;

    case 'media_delete':
        if ($method !== 'POST') jsonResponse(['error' => 'POST vereist'], 405);
        $user = requireAuth();
        requireCsrf();
        $input = json_decode((string) file_get_contents('php://input'), true);
        if (!is_array($input) || !is_string($input['file'] ?? null) || $input['file'] === '') {
            jsonResponse(['error' => 'Een bestandsnaam is vereist'], 400);
        }
        try {
            alumni_historiek_delete_orphaned_media($storage, $input['file']);
        } catch (RuntimeException $error) {
            jsonResponse(['error' => $error->getMessage()], 409);
        }
        auditLog($user, 'delete_orphaned_media', 'file=' . json_encode($input['file']));
        jsonResponse(['ok' => true]);
        break;

    case 'update_header':
        if ($method !== 'POST') jsonResponse(['error' => 'POST vereist'], 405);
        $user = requireAuth();
        requireCsrf();

        $input = json_decode((string) file_get_contents('php://input'), true);
        $header = $input['header'] ?? null;
        if ($header === null) jsonResponse(['error' => 'header vereist'], 400);

        $data = loadData();
        $data['header'] = $header;
        saveData($data);

        auditLog($user, 'update_header', 'h1=' . ($header['h1'] ?? ''));
        jsonResponse(['ok' => true]);
        break;

    case 'update_settings':
        if ($method !== 'POST') jsonResponse(['error' => 'POST vereist'], 405);
        $user = requireAuth();
        requireCsrf();

        $input = json_decode((string) file_get_contents('php://input'), true);
        $settings = $input['settings'] ?? null;
        if (!is_array($settings)) jsonResponse(['error' => 'settings vereist'], 400);

        saveBackgroundSettings($settings);

        auditLog($user, 'update_settings', 'background_image=' . sanitizeBackgroundImage((string) ($settings['background_image'] ?? 'aula_wideshot')));
        jsonResponse(['ok' => true, 'settings' => backgroundSettings()]);
        break;

    case 'get':
        requireAuth();
        $index = $_GET['index'] ?? null;
        if ($index === null) jsonResponse(['error' => 'Index ontbreekt'], 400);
        $concerts = loadConcerts();
        if (!isset($concerts[(int) $index])) jsonResponse(['error' => 'Concert niet gevonden'], 404);
        jsonResponse($concerts[(int) $index]);
        break;

    case 'update':
        if ($method !== 'POST') jsonResponse(['error' => 'POST vereist'], 405);
        $user = requireAuth();
        requireCsrf();

        $input = json_decode((string) file_get_contents('php://input'), true);
        $index = $input['index'] ?? null;
        $data = $input['data'] ?? null;

        if ($index === null || $data === null) jsonResponse(['error' => 'index en data vereist'], 400);
        if (!is_array($data) || (array_key_exists('visible', $data) && !is_bool($data['visible']))) {
            jsonResponse(['error' => 'Zichtbaar moet een boolean zijn'], 400);
        }

        $concerts = loadConcerts();
        if (!isset($concerts[(int) $index])) jsonResponse(['error' => 'Concert niet gevonden'], 404);

        $oldTitle = $concerts[(int) $index]['title'] ?? '(onbekend)';
        $oldConcert = $concerts[(int) $index];

        $concertFolder = ($oldConcert['year'] ?? '') . '_' . ($oldConcert['slug'] ?? '');
        $newVideos = persistVideoPosters(is_array($data['videos'] ?? null) ? $data['videos'] : [], $concertFolder);
        if ($newVideos === null) {
            jsonResponse(['error' => 'Een of meer video posters konden niet worden gemaakt. Controleer of de browser of server het videoformaat kan verwerken en probeer opnieuw.'], 400);
        }
        $data['videos'] = $newVideos;

        $original = $concerts[(int) $index];
        foreach ($data as $key => $value) {
            if (array_key_exists($key, $original) || ($value !== '' && $value !== null)) {
                $original[$key] = $value;
            }
        }
        foreach (array_keys($original) as $key) {
            if ($key !== 'images' && $key !== 'videos' && $key !== 'visible' && !array_key_exists($key, $data)) {
                unset($original[$key]);
            }
        }

        $oldImages = $oldConcert['images'] ?? [];
        $newImages = $data['images'] ?? [];
        $newPaths = array_merge(array_column($newImages, 'thumb'), array_column($newImages, 'full'));
        $oldVideos = $oldConcert['videos'] ?? [];
        $newVideos = $data['videos'] ?? [];
        $newVideoPaths = array_column($newVideos, 'src');
        $newVideoPosterPaths = array_column($newVideos, 'poster');

        if ($concertFolder !== '_') {
            foreach ($oldImages as $img) {
                foreach (['thumb', 'full'] as $key) {
                    $rel = $img[$key] ?? '';
                    if ($rel && !in_array($rel, $newPaths, true)) {
                        $absPath = CONCERTS_DIR . '/' . $concertFolder . '/' . $rel;
                        if (file_exists($absPath)) {
                            unlink($absPath);
                            auditLog($user, 'delete_image', "file=$concertFolder/$rel");
                        }
                    }
                }
            }
            foreach ($oldVideos as $video) {
                $rel = is_array($video) ? ($video['src'] ?? '') : (string) $video;
                if ($rel && !in_array($rel, $newVideoPaths, true)) {
                    $absPath = CONCERTS_DIR . '/' . $concertFolder . '/' . $rel;
                    if (file_exists($absPath)) {
                        unlink($absPath);
                        auditLog($user, 'delete_video', "file=$concertFolder/$rel");
                    }

                    $posterRel = is_array($video) ? ($video['poster'] ?? '') : '';
                    if ($posterRel && !in_array($posterRel, $newVideoPosterPaths, true)) {
                        $posterPath = CONCERTS_DIR . '/' . $concertFolder . '/' . $posterRel;
                        if (file_exists($posterPath)) {
                            unlink($posterPath);
                            auditLog($user, 'delete_video_poster', "file=$concertFolder/$posterRel");
                        }
                    }
                }
            }
        }

        $oldPoster = $oldConcert['postcard_img'] ?? '';
        $newPoster = $data['postcard_img'] ?? '';
        if ($oldPoster && !$newPoster) {
            $posterPath = CONCERTS_DIR . '/' . $oldPoster;
            if (file_exists($posterPath)) {
                unlink($posterPath);
                auditLog($user, 'delete_poster', "file=$oldPoster");
            }
        }

        $concerts[(int) $index] = $original;
        saveConcerts($concerts);

        auditLog($user, 'update_concert', 'index=' . $index . ' title="' . ($data['title'] ?? '') . '" (was "' . $oldTitle . '")');
        jsonResponse(['ok' => true]);
        break;

    case 'add':
        if ($method !== 'POST') jsonResponse(['error' => 'POST vereist'], 405);
        $user = requireAuth();
        requireCsrf();

        $data = json_decode((string) file_get_contents('php://input'), true);
        if (!$data) jsonResponse(['error' => 'Ongeldige data'], 400);
        if (!is_array($data) || (array_key_exists('visible', $data) && !is_bool($data['visible']))) {
            jsonResponse(['error' => 'Zichtbaar moet een boolean zijn'], 400);
        }
        $data['visible'] = $data['visible'] ?? true;

        $concertFolder = (string) ($data['year'] ?? '') . '_' . (string) ($data['slug'] ?? '');
        $videos = persistVideoPosters(is_array($data['videos'] ?? null) ? $data['videos'] : [], $concertFolder);
        if ($videos === null) {
            jsonResponse(['error' => 'Een of meer video posters konden niet worden gemaakt. Controleer of de browser of server het videoformaat kan verwerken en probeer opnieuw.'], 400);
        }
        $data['videos'] = $videos;

        $concerts = loadConcerts();
        $concerts[] = $data;
        saveConcerts($concerts);

        $newIndex = count($concerts) - 1;
        auditLog($user, 'add_concert', 'index=' . $newIndex . ' title="' . ($data['title'] ?? '') . '"');
        jsonResponse(['ok' => true, 'index' => $newIndex]);
        break;

    case 'delete':
        if ($method !== 'POST') jsonResponse(['error' => 'POST vereist'], 405);
        $user = requireAuth();
        requireCsrf();

        $input = json_decode((string) file_get_contents('php://input'), true);
        $index = $input['index'] ?? null;
        if ($index === null) jsonResponse(['error' => 'index vereist'], 400);

        $concerts = loadConcerts();
        if (!isset($concerts[(int) $index])) jsonResponse(['error' => 'Concert niet gevonden'], 404);

        $concert = $concerts[(int) $index];
        $title = $concert['title'] ?? '(onbekend)';

        $concertFolder = ($concert['year'] ?? '') . '_' . ($concert['slug'] ?? '');
        if ($concertFolder !== '_') {
            $dirPath = CONCERTS_DIR . '/' . $concertFolder;
            if (is_dir($dirPath)) {
                $it = new RecursiveDirectoryIterator($dirPath, RecursiveDirectoryIterator::SKIP_DOTS);
                $files = new RecursiveIteratorIterator($it, RecursiveIteratorIterator::CHILD_FIRST);
                foreach ($files as $file) {
                    $file->isDir() ? rmdir($file->getRealPath()) : unlink($file->getRealPath());
                }
                rmdir($dirPath);
                auditLog($user, 'delete_directory', "folder=$concertFolder");
            }
        }

        array_splice($concerts, (int) $index, 1);
        saveConcerts($concerts);

        auditLog($user, 'delete_concert', 'index=' . $index . ' title="' . $title . '"');
        jsonResponse(['ok' => true]);
        break;

    case 'upload_poster':
        if ($method !== 'POST') jsonResponse(['error' => 'POST vereist'], 405);
        $user = requireAuth();
        requireCsrf();

        $concertFolder = $_POST['folder'] ?? '';
        if (!$concertFolder || !preg_match('/^[a-z0-9_]+$/i', $concertFolder)) {
            jsonResponse(['error' => 'Ongeldige concertmap'], 400);
        }

        $concertDir = CONCERTS_DIR . '/' . $concertFolder;
        ensureDir($concertDir);

        if (empty($_FILES['poster']) || $_FILES['poster']['error'] !== UPLOAD_ERR_OK) {
            $code = $_FILES['poster']['error'] ?? 'geen bestand';
            jsonResponse(['error' => "Upload mislukt (code $code)"], 400);
        }

        $tmpName = $_FILES['poster']['tmp_name'];
        $origName = $_FILES['poster']['name'];
        $info = getimagesize($tmpName);
        if (!$info || !in_array($info[2], [IMAGETYPE_JPEG, IMAGETYPE_PNG, IMAGETYPE_WEBP, IMAGETYPE_GIF], true)) {
            jsonResponse(['error' => 'Geen geldig afbeeldingsformaat'], 400);
        }

        $src = loadImage($tmpName, $info[2]);
        if (!$src) jsonResponse(['error' => 'Kan afbeelding niet laden'], 500);

        $origW = imagesx($src);
        $origH = imagesy($src);

        $targetH = 1200;
        $targetW = (int) round($origW * ($targetH / $origH));

        $dest = imagecreatetruecolor($targetW, $targetH);
        imagecopyresampled($dest, $src, 0, 0, 0, 0, $targetW, $targetH, $origW, $origH);

        $posterPath = $concertDir . '/poster.jpg';
        imagejpeg($dest, $posterPath, 90);
        imagedestroy($dest);
        imagedestroy($src);

        auditLog($user, 'upload_poster', "folder=$concertFolder original=\"$origName\" size={$targetW}x{$targetH}");
        jsonResponse([
            'ok' => true,
            'postcard_img' => $concertFolder . '/poster.jpg',
            'width' => $targetW,
            'height' => $targetH,
        ]);
        break;

    case 'upload':
        if ($method !== 'POST') jsonResponse(['error' => 'POST vereist'], 405);
        $user = requireAuth();
        requireCsrf();

        $concertFolder = $_POST['folder'] ?? '';
        if (!$concertFolder || !preg_match('/^[a-z0-9_]+$/i', $concertFolder)) {
            jsonResponse(['error' => 'Ongeldige concertmap'], 400);
        }

        $picturesDir = CONCERTS_DIR . '/' . $concertFolder . '/pictures';
        ensureDir($picturesDir);

        $existing = glob($picturesDir . '/foto*.jpeg');
        $maxNum = 0;
        foreach ($existing ?: [] as $f) {
            if (preg_match('/foto(\d+)(?:_thumb)?\.jpeg$/', basename($f), $m)) {
                $maxNum = max($maxNum, (int) $m[1]);
            }
        }

        if (empty($_FILES['images'])) {
            jsonResponse(['error' => 'Geen afbeeldingen ontvangen'], 400);
        }

        $files = $_FILES['images'];
        $results = [];

        $count = is_array($files['name']) ? count($files['name']) : 1;
        for ($i = 0; $i < $count; $i++) {
            $tmpName = is_array($files['tmp_name']) ? $files['tmp_name'][$i] : $files['tmp_name'];
            $origName = is_array($files['name']) ? $files['name'][$i] : $files['name'];
            $error = is_array($files['error']) ? $files['error'][$i] : $files['error'];

            if ($error !== UPLOAD_ERR_OK) {
                $results[] = ['error' => "Upload mislukt voor $origName (code $error)"];
                continue;
            }

            $info = getimagesize($tmpName);
            if (!$info || !in_array($info[2], [IMAGETYPE_JPEG, IMAGETYPE_PNG, IMAGETYPE_WEBP, IMAGETYPE_GIF], true)) {
                $results[] = ['error' => "$origName is geen geldig afbeeldingsformaat"];
                continue;
            }

            $maxNum++;
            $num = $maxNum;
            $fullPath = $picturesDir . "/foto{$num}.jpeg";
            $thumbPath = $picturesDir . "/foto{$num}_thumb.jpeg";

            $src = loadImage($tmpName, $info[2]);
            if (!$src) {
                $results[] = ['error' => "Kan $origName niet laden"];
                continue;
            }

            $origW = imagesx($src);
            $origH = imagesy($src);

            $fullW = 1600;
            $fullH = (int) round($origH * ($fullW / $origW));
            $fullImg = imagecreatetruecolor($fullW, $fullH);
            imagecopyresampled($fullImg, $src, 0, 0, 0, 0, $fullW, $fullH, $origW, $origH);
            imagejpeg($fullImg, $fullPath, 90);
            imagedestroy($fullImg);

            $thumbW = 400;
            $thumbH = 300;

            if ($origW / $origH >= $thumbW / $thumbH) {
                $resizeH = $thumbH;
                $resizeW = (int) round($origW * ($thumbH / $origH));
            } else {
                $resizeW = $thumbW;
                $resizeH = (int) round($origH * ($thumbW / $origW));
            }

            $resized = imagecreatetruecolor($resizeW, $resizeH);
            imagecopyresampled($resized, $src, 0, 0, 0, 0, $resizeW, $resizeH, $origW, $origH);

            $cropX = (int) round(($resizeW - $thumbW) / 2);
            $cropY = (int) round(($resizeH - $thumbH) / 2);

            $thumbImg = imagecreatetruecolor($thumbW, $thumbH);
            imagecopy($thumbImg, $resized, 0, 0, $cropX, $cropY, $thumbW, $thumbH);
            imagejpeg($thumbImg, $thumbPath, 85);
            imagedestroy($resized);
            imagedestroy($thumbImg);
            imagedestroy($src);

            $results[] = [
                'thumb' => "pictures/foto{$num}_thumb.jpeg",
                'full' => "pictures/foto{$num}.jpeg",
                'num' => $num,
            ];

            auditLog($user, 'upload_image', "folder=$concertFolder file=foto{$num}.jpeg original=\"$origName\"");
        }

        jsonResponse(['ok' => true, 'images' => $results]);
        break;

    case 'upload_videos':
        if ($method !== 'POST') jsonResponse(['error' => 'POST vereist'], 405);
        $user = requireAuth();
        requireCsrf();

        $concertFolder = $_POST['folder'] ?? '';
        if (!$concertFolder || !preg_match('/^[a-z0-9_]+$/i', $concertFolder)) {
            jsonResponse(['error' => 'Ongeldige concertmap'], 400);
        }

        $videosDir = CONCERTS_DIR . '/' . $concertFolder . '/videos';
        ensureDir($videosDir);

        $existing = glob($videosDir . '/video*.*');
        $maxNum = 0;
        foreach ($existing ?: [] as $f) {
            if (preg_match('/video(\d+)\.[a-z0-9]+$/i', basename($f), $m)) {
                $maxNum = max($maxNum, (int) $m[1]);
            }
        }

        if (empty($_FILES['videos'])) {
            jsonResponse(['error' => 'Geen videos ontvangen'], 400);
        }

        $files = $_FILES['videos'];
        $results = [];
        $allowed = [
            'video/mp4' => 'mp4',
            'video/webm' => 'webm',
            'video/ogg' => 'ogv',
            'video/quicktime' => 'mov',
            'video/x-m4v' => 'm4v',
        ];

        $count = is_array($files['name']) ? count($files['name']) : 1;
        for ($i = 0; $i < $count; $i++) {
            $tmpName = is_array($files['tmp_name']) ? $files['tmp_name'][$i] : $files['tmp_name'];
            $origName = is_array($files['name']) ? $files['name'][$i] : $files['name'];
            $error = is_array($files['error']) ? $files['error'][$i] : $files['error'];

            if ($error !== UPLOAD_ERR_OK) {
                $results[] = ['error' => "Upload mislukt voor $origName (code $error)"];
                continue;
            }

            $mime = '';
            if (function_exists('finfo_open')) {
                $finfo = finfo_open(FILEINFO_MIME_TYPE);
                if ($finfo) {
                    $mime = (string) finfo_file($finfo, $tmpName);
                    finfo_close($finfo);
                }
            }
            if ($mime === '' && function_exists('mime_content_type')) {
                $mime = (string) mime_content_type($tmpName);
            }
            if (!isset($allowed[$mime])) {
                $results[] = ['error' => "$origName is geen ondersteund videoformaat"];
                continue;
            }

            $maxNum++;
            $num = $maxNum;
            $ext = $allowed[$mime];
            $filename = "video{$num}.{$ext}";
            $videoPath = $videosDir . '/' . $filename;

            if (!move_uploaded_file($tmpName, $videoPath)) {
                $results[] = ['error' => "Kan $origName niet opslaan"];
                continue;
            }

            $title = trim((string) pathinfo($origName, PATHINFO_FILENAME));
            $results[] = [
                'src' => "videos/{$filename}",
                'title' => $title,
                'num' => $num,
            ];

            auditLog($user, 'upload_video', "folder=$concertFolder file=$filename original=\"$origName\" mime=$mime");
        }

        jsonResponse(['ok' => true, 'videos' => $results]);
        break;

    default:
        jsonResponse(['error' => 'Onbekende actie'], 400);
}

function loadImage(string $path, int $type): ?GdImage {
    $img = match ($type) {
        IMAGETYPE_JPEG => imagecreatefromjpeg($path),
        IMAGETYPE_PNG => imagecreatefrompng($path),
        IMAGETYPE_WEBP => imagecreatefromwebp($path),
        IMAGETYPE_GIF => imagecreatefromgif($path),
        default => null,
    } ?: null;

    if ($img) {
        $img = fixExifOrientation($img, $path, $type);
    }
    return $img;
}

function fixExifOrientation(GdImage $img, string $path, int $type): GdImage {
    if ($type !== IMAGETYPE_JPEG || !function_exists('exif_read_data')) {
        return $img;
    }

    $exif = @exif_read_data($path);
    if (!$exif || empty($exif['Orientation'])) {
        return $img;
    }

    switch ((int) $exif['Orientation']) {
        case 2: imageflip($img, IMG_FLIP_HORIZONTAL); break;
        case 3: $img = imagerotate($img, 180, 0); break;
        case 4: imageflip($img, IMG_FLIP_VERTICAL); break;
        case 5: $img = imagerotate($img, -90, 0); imageflip($img, IMG_FLIP_HORIZONTAL); break;
        case 6: $img = imagerotate($img, -90, 0); break;
        case 7: $img = imagerotate($img, 90, 0); imageflip($img, IMG_FLIP_HORIZONTAL); break;
        case 8: $img = imagerotate($img, 90, 0); break;
    }

    return $img;
}
