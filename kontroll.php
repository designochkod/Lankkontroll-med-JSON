<?php
declare(strict_types=1);

session_start();
header('Content-Type: text/html; charset=utf-8');
header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: DENY');

$jsonFilePath = __DIR__ . '/urls.json';
$maxUrls = 100;
$maxRedirects = 10;
$results = [];
$errorMessage = null;
$actionMessage = null;
$actionMessageType = 'ok';

if (!isset($_SESSION['csrf_token']) || !is_string($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

function esc(string $value): string {
    return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function resolvePublicIps(string $host): array {
    if (filter_var($host, FILTER_VALIDATE_IP) !== false) {
        if (filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
            return [];
        }
        return [$host];
    }

    $records = @dns_get_record($host, DNS_A | DNS_AAAA);
    if (!is_array($records) || empty($records)) {
        return [];
    }

    $validIps = [];
    foreach ($records as $record) {
        $ip = $record['ip'] ?? $record['ipv6'] ?? null;
        if ($ip !== null) {
            if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
                return [];
            }
            $validIps[] = $ip;
        }
    }

    return array_values(array_unique($validIps));
}

function validateAndPrepareUrl(string $url): ?array {
    if (filter_var($url, FILTER_VALIDATE_URL) === false) {
        return null;
    }

    $parts = parse_url($url);
    $scheme = strtolower($parts['scheme'] ?? '');
    $host = $parts['host'] ?? '';
    $port = $parts['port'] ?? ($scheme === 'https' ? 443 : 80);

    if (!in_array($scheme, ['http', 'https'], true) || $host === '') {
        return null;
    }

    $ips = resolvePublicIps($host);
    if (empty($ips)) {
        return null;
    }

    $ipList = implode(',', $ips);

    return [
        'url' => $url,
        'resolve' => ["{$host}:{$port}:{$ipList}"]
    ];
}

function resolveRedirectTarget(string $baseUrl, string $location): ?string {
    $location = trim($location);
    if ($location === '') {
        return null;
    }

    if (preg_match('#^https?://#i', $location) === 1) {
        return $location;
    }

    $base = parse_url($baseUrl);
    if (!is_array($base) || empty($base['scheme']) || empty($base['host'])) {
        return null;
    }

    $portPart = isset($base['port']) ? ':' . $base['port'] : '';
    $origin = $base['scheme'] . '://' . $base['host'] . $portPart;

    if (str_starts_with($location, '//')) {
        return $base['scheme'] . ':' . $location;
    }

    if (str_starts_with($location, '/')) {
        return $origin . $location;
    }

    $basePath = $base['path'] ?? '/';
    $dirPath = substr($basePath, 0, (int) strrpos($basePath, '/') + 1);
    return $origin . $dirPath . $location;
}

function classifyResult(int $httpCode, string $originalUrl, string $effectiveUrl, int $redirectCount, int $curlErrno): array {
    if ($curlErrno !== 0 || $httpCode === 0) {
        return ['code' => 'unreachable', 'category' => 'error', 'label' => 'Onåbar / Tidsgräns', 'badge' => 'status-error'];
    }

    if ($httpCode === 410) {
        return ['code' => 'removed', 'category' => 'error', 'label' => 'Borttagen (410)', 'badge' => 'status-error'];
    }

    if ($httpCode === 404) {
        return ['code' => 'not_found', 'category' => 'error', 'label' => 'Hittades inte (404)', 'badge' => 'status-error'];
    }

    if ($httpCode >= 500) {
        return ['code' => 'server_error', 'category' => 'error', 'label' => "Serverfel ({$httpCode})", 'badge' => 'status-error'];
    }

    if ($httpCode >= 400) {
        return ['code' => 'client_error', 'category' => 'error', 'label' => "Åtkomstfel ({$httpCode})", 'badge' => 'status-warning'];
    }

    if ($redirectCount > 0 || $originalUrl !== $effectiveUrl) {
        return ['code' => 'moved', 'category' => 'moved', 'label' => "Flyttad ({$httpCode})", 'badge' => 'status-moved'];
    }

    if ($httpCode >= 200 && $httpCode < 300) {
        return ['code' => 'ok', 'category' => 'ok', 'label' => "Aktiv ({$httpCode})", 'badge' => 'status-ok'];
    }

    return ['code' => 'unknown', 'category' => 'error', 'label' => "Okänd ({$httpCode})", 'badge' => 'status-warning'];
}
function executeBatchRequests(array $batch, bool $useGetFallback): array {
    $mh = curl_multi_init();
    $handles = [];
    $responses = [];

    foreach ($batch as $index => $item) {
        $ch = curl_init();
        $options = [
            CURLOPT_URL => $item['prepared']['url'],
            CURLOPT_RESOLVE => $item['prepared']['resolve'],
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_HEADER => true,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT => 10,
            CURLOPT_CONNECTTIMEOUT => 5,
            CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
            CURLOPT_USERAGENT => 'Mozilla/5.0 (compatible; LinkChecker/1.0)',
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2
        ];

        if ($useGetFallback) {
            $options[CURLOPT_NOBODY] = false;
            $options[CURLOPT_HTTPGET] = true;
            $options[CURLOPT_RANGE] = '0-0';
        } else {
            $options[CURLOPT_NOBODY] = true;
        }

        curl_setopt_array($ch, $options);
        curl_multi_add_handle($mh, $ch);
        $handles[$index] = $ch;
    }

    do {
        $execStatus = curl_multi_exec($mh, $active);
        if ($active) {
            curl_multi_select($mh);
        }
    } while ($active && $execStatus === CURLM_OK);

    foreach ($handles as $index => $ch) {
        $rawResponse = (string) curl_multi_getcontent($ch);
        $headerSize = (int) curl_getinfo($ch, CURLINFO_HEADER_SIZE);
        $headerText = substr($rawResponse, 0, $headerSize);
        $location = null;

        if (preg_match('/^Location:\s*(.+)$/im', $headerText, $matches) === 1) {
            $location = trim($matches[1]);
        }

        $responses[$index] = [
            'http_code' => (int) curl_getinfo($ch, CURLINFO_HTTP_CODE),
            'curl_errno' => curl_errno($ch),
            'location' => $location
        ];

        curl_multi_remove_handle($mh, $ch);
    }

    curl_multi_close($mh);
    return $responses;
}

if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action']) && $_POST['action'] === 'replace_url') {
    $submittedToken = $_POST['csrf_token'] ?? '';
    $oldUrl = $_POST['old_url'] ?? '';
    $newUrl = $_POST['new_url'] ?? '';

    if (!is_string($submittedToken) || !hash_equals($_SESSION['csrf_token'], $submittedToken)) {
        $actionMessage = 'Ogiltig säkerhetstoken. Ladda om sidan och försök igen.';
        $actionMessageType = 'error';
    } elseif (!is_string($oldUrl) || !is_string($newUrl) || validateAndPrepareUrl($newUrl) === null) {
        $actionMessage = 'Den nya URL:en är ogiltig eller blockerad av säkerhetsskäl.';
        $actionMessageType = 'error';
    } elseif (!is_file($jsonFilePath) || !is_writable($jsonFilePath)) {
        $actionMessage = 'JSON-filen är inte skrivbar på servern.';
        $actionMessageType = 'error';
    } else {
        $fp = fopen($jsonFilePath, 'c+');
        if ($fp !== false && flock($fp, LOCK_EX)) {
            $content = stream_get_contents($fp);
            $decoded = json_decode($content ?: '', true);

            if (is_array($decoded)) {
                $updated = false;
                if (isset($decoded['urls']) && is_array($decoded['urls'])) {
                    foreach ($decoded['urls'] as $k => $v) {
                        if ($v === $oldUrl) {
                            $decoded['urls'][$k] = $newUrl;
                            $updated = true;
                        }
                    }
                } else {
                    foreach ($decoded as $k => $v) {
                        if ($v === $oldUrl) {
                            $decoded[$k] = $newUrl;
                            $updated = true;
                        }
                    }
                }

                if ($updated) {
                    $encoded = json_encode($decoded, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
                    if ($encoded !== false) {
                        ftruncate($fp, 0);
                        rewind($fp);
                        fwrite($fp, $encoded . PHP_EOL);
                        fflush($fp);
                        $actionMessage = 'JSON-filen har uppdaterats med den nya URL:en.';
                        $actionMessageType = 'ok';
                    } else {
                        $actionMessage = 'Kunde inte koda om JSON-data.';
                        $actionMessageType = 'error';
                    }
                } else {
                    $actionMessage = 'Den ursprungliga URL:en hittades inte i filen (kan redan vara uppdaterad).';
                    $actionMessageType = 'error';
                }
            } else {
                $actionMessage = 'Kunde inte tolka JSON-filen vid uppdatering.';
                $actionMessageType = 'error';
            }

            flock($fp, LOCK_UN);
            fclose($fp);
        } else {
            if ($fp !== false) {
                fclose($fp);
            }
            $actionMessage = 'Kunde inte låsa JSON-filen för skrivning.';
            $actionMessageType = 'error';
        }
    }
}
if (!is_file($jsonFilePath) || !is_readable($jsonFilePath)) {
    $errorMessage = 'Kunde inte läsa JSON-filen med URL:er.';
} else {
    $jsonContent = file_get_contents($jsonFilePath);
    $decoded = json_decode($jsonContent ?: '', true);

    if (!is_array($decoded)) {
        $errorMessage = 'JSON-filen innehåller ogiltig syntax.';
    } else {
        $rawList = isset($decoded['urls']) && is_array($decoded['urls']) ? $decoded['urls'] : $decoded;
        $urls = array_slice(array_values(array_unique(array_filter($rawList, 'is_string'))), 0, $maxUrls);

        if (empty($urls)) {
            $errorMessage = 'Inga giltiga URL:er hittades i JSON-filen.';
        } else {
            $activeQueue = [];

            foreach ($urls as $index => $url) {
                $prepared = validateAndPrepareUrl($url);
                if ($prepared === null) {
                    $results[$index] = [
                        'original_url' => $url,
                        'status' => ['code' => 'blocked', 'category' => 'error', 'label' => 'Blockerad / Ogiltig URL', 'badge' => 'status-error'],
                        'http_code' => null,
                        'final_url' => null,
                        'redirects' => 0
                    ];
                    continue;
                }

                $activeQueue[$index] = [
                    'original_url' => $url,
                    'current_url' => $url,
                    'prepared' => $prepared,
                    'redirects' => 0
                ];
            }

            while (!empty($activeQueue)) {
                $headResponses = executeBatchRequests($activeQueue, false);
                $fallbackBatch = [];

                foreach ($headResponses as $index => $resp) {
                    if ($resp['http_code'] === 405 || $resp['http_code'] === 403) {
                        $fallbackBatch[$index] = $activeQueue[$index];
                    }
                }

                if (!empty($fallbackBatch)) {
                    $fallbackResponses = executeBatchRequests($fallbackBatch, true);
                    foreach ($fallbackResponses as $index => $fbResp) {
                        $headResponses[$index] = $fbResp;
                    }
                }

                $nextQueue = [];

                foreach ($activeQueue as $index => $item) {
                    $resp = $headResponses[$index];
                    $httpCode = $resp['http_code'];
                    $curlErrno = $resp['curl_errno'];
                    $location = $resp['location'];

                    if ($curlErrno === 0 && in_array($httpCode, [301, 302, 303, 307, 308], true) && $location !== null) {
                        if ($item['redirects'] >= $maxRedirects) {
                            $results[$index] = [
                                'original_url' => $item['original_url'],
                                'status' => ['code' => 'too_many_redirects', 'category' => 'error', 'label' => 'För många omdirigeringar', 'badge' => 'status-error'],
                                'http_code' => $httpCode,
                                'final_url' => $item['current_url'],
                                'redirects' => $item['redirects']
                            ];
                            continue;
                        }

                        $resolvedUrl = resolveRedirectTarget($item['current_url'], $location);
                        $preparedNext = $resolvedUrl !== null ? validateAndPrepareUrl($resolvedUrl) : null;

                        if ($preparedNext === null) {
                            $results[$index] = [
                                'original_url' => $item['original_url'],
                                'status' => ['code' => 'blocked_redirect', 'category' => 'error', 'label' => 'Blockerad omdirigering', 'badge' => 'status-error'],
                                'http_code' => $httpCode,
                                'final_url' => null,
                                'redirects' => $item['redirects'] + 1
                            ];
                            continue;
                        }

                        $nextQueue[$index] = [
                            'original_url' => $item['original_url'],
                            'current_url' => $preparedNext['url'],
                            'prepared' => $preparedNext,
                            'redirects' => $item['redirects'] + 1
                        ];
                        continue;
                    }

                    $results[$index] = [
                        'original_url' => $item['original_url'],
                        'status' => classifyResult($httpCode, $item['original_url'], $item['current_url'], $item['redirects'], $curlErrno),
                        'http_code' => $httpCode > 0 ? $httpCode : null,
                        'final_url' => $httpCode > 0 && $curlErrno === 0 ? $item['current_url'] : null,
                        'redirects' => $item['redirects']
                    ];
                }

                $activeQueue = $nextQueue;
            }

            ksort($results);
        }
    }
}

$summary = ['ok' => 0, 'moved' => 0, 'error' => 0];
foreach ($results as $row) {
    $cat = $row['status']['category'];
    if ($cat === 'ok') {
        $summary['ok']++;
    } elseif ($cat === 'moved') {
        $summary['moved']++;
    } else {
        $summary['error']++;
    }
}
?>
<!DOCTYPE html>
<html lang="sv">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Länkkontroll – Statusöversikt</title>
    <style>
        :root {
            --bg-page: #f8fafc;
            --bg-surface: #ffffff;
            --text-primary: #0f172a;
            --text-secondary: #334155;
            --border-color: #cbd5e1;
            --focus-ring: #0369a1;
            --ok-bg: #dcfce7;
            --ok-text: #14532d;
            --ok-border: #15803d;
            --moved-bg: #fef9c3;
            --moved-text: #713f12;
            --moved-border: #a16207;
            --error-bg: #fee2e2;
            --error-text: #7f1d1d;
            --error-border: #b91c1c;
            --warn-bg: #ffedd5;
            --warn-text: #7c2d12;
            --warn-border: #c2410c;
        }

        * {
            box-sizing: border-box;
        }

        body {
            margin: 0;
            font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
            line-height: 1.5;
            color: var(--text-primary);
            background-color: var(--bg-page);
            padding: 1.5rem;
        }

        .skip-link {
            position: absolute;
            top: -100px;
            left: 1rem;
            background: var(--text-primary);
            color: #ffffff;
            padding: 0.75rem 1rem;
            border-radius: 0.25rem;
            text-decoration: none;
            font-weight: 600;
            z-index: 100;
        }

        .skip-link:focus {
            top: 1rem;
            outline: 3px solid var(--focus-ring);
            outline-offset: 2px;
        }

        .sr-only {
            position: absolute;
            width: 1px;
            height: 1px;
            padding: 0;
            margin: -1px;
            overflow: hidden;
            clip: rect(0, 0, 0, 0);
            white-space: nowrap;
            border: 0;
        }

        .container {
            max-width: 1200px;
            margin: 0 auto;
        }

        header {
            margin-bottom: 1.5rem;
        }

        h1 {
            font-size: 1.75rem;
            margin: 0 0 0.5rem 0;
        }

        .meta-info {
            color: var(--text-secondary);
            margin: 0;
            font-size: 0.95rem;
        }

        .summary-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
            gap: 1rem;
            margin-bottom: 1.5rem;
        }

        .summary-card {
            background: var(--bg-surface);
            border: 1px solid var(--border-color);
            border-radius: 0.5rem;
            padding: 1rem;
        }

        .summary-card h2 {
            font-size: 0.9rem;
            text-transform: uppercase;
            letter-spacing: 0.04em;
            color: var(--text-secondary);
            margin: 0 0 0.25rem 0;
        }

        .summary-card p {
            font-size: 1.75rem;
            font-weight: 700;
            margin: 0;
        }

        .alert-error {
            background: var(--error-bg);
            color: var(--error-text);
            border: 2px solid var(--error-border);
            padding: 1rem;
            border-radius: 0.5rem;
            font-weight: 600;
            margin-bottom: 1.5rem;
        }

        .alert-ok {
            background: var(--ok-bg);
            color: var(--ok-text);
            border: 2px solid var(--ok-border);
            padding: 1rem;
            border-radius: 0.5rem;
            font-weight: 600;
            margin-bottom: 1.5rem;
        }

        .filter-bar {
            display: flex;
            flex-wrap: wrap;
            align-items: center;
            gap: 0.75rem;
            margin-bottom: 1rem;
        }

        .filter-label {
            font-weight: 700;
            font-size: 0.95rem;
        }

        .filter-btn {
            background-color: var(--bg-surface);
            color: var(--text-primary);
            border: 1.5px solid #475569;
            border-radius: 0.375rem;
            padding: 0.5rem 1rem;
            font-size: 0.9rem;
            font-weight: 600;
            font-family: inherit;
            cursor: pointer;
            min-height: 40px;
        }

        .filter-btn:hover {
            background-color: #e2e8f0;
        }

        .filter-btn[aria-pressed="true"] {
            background-color: var(--text-primary);
            color: #ffffff;
            border-color: var(--text-primary);
        }

        .table-wrapper {
            background: var(--bg-surface);
            border: 1px solid var(--border-color);
            border-radius: 0.5rem;
            overflow-x: auto;
        }

        table {
            width: 100%;
            border-collapse: collapse;
            text-align: left;
        }

        caption {
            padding: 1rem;
            font-weight: 700;
            font-size: 1.1rem;
            text-align: left;
            border-bottom: 1px solid var(--border-color);
        }

        th, td {
            padding: 0.875rem 1rem;
            border-bottom: 1px solid var(--border-color);
            vertical-align: top;
        }

        th {
            background-color: #f1f5f9;
            font-weight: 700;
            white-space: nowrap;
        }

        tr:last-child td {
            border-bottom: none;
        }

        tr[hidden] {
            display: none;
        }

        .url-cell {
            word-break: break-all;
            max-width: 380px;
        }

        .final-url-group {
            display: flex;
            flex-direction: column;
            align-items: flex-start;
            gap: 0.5rem;
        }

        .action-buttons {
            display: flex;
            flex-wrap: wrap;
            gap: 0.5rem;
        }

        .inline-form {
            margin: 0;
        }

        a {
            color: #0369a1;
            text-decoration: underline;
            text-underline-offset: 2px;
        }

        a:hover {
            color: #0c4a6e;
        }

        a:focus,
        .copy-btn:focus,
        .replace-btn:focus,
        .filter-btn:focus {
            outline: 3px solid var(--focus-ring);
            outline-offset: 2px;
            border-radius: 2px;
        }

        .copy-btn,
        .replace-btn {
            background-color: #f1f5f9;
            color: var(--text-primary);
            border: 1.5px solid #475569;
            border-radius: 0.375rem;
            padding: 0.35rem 0.75rem;
            font-size: 0.875rem;
            font-weight: 600;
            font-family: inherit;
            cursor: pointer;
            min-height: 36px;
        }

        .copy-btn:hover,
        .replace-btn:hover {
            background-color: #e2e8f0;
        }

        .replace-btn {
            background-color: #e0f2fe;
            border-color: #0369a1;
            color: #0c4a6e;
        }

        .replace-btn:hover {
            background-color: #bae6fd;
        }

        .copy-btn[data-copied="true"] {
            background-color: var(--ok-bg);
            color: var(--ok-text);
            border-color: var(--ok-border);
        }

        .badge {
            display: inline-block;
            padding: 0.25rem 0.625rem;
            border-radius: 9999px;
            font-size: 0.875rem;
            font-weight: 700;
            border: 1.5px solid;
            white-space: nowrap;
        }

        .status-ok {
            background-color: var(--ok-bg);
            color: var(--ok-text);
            border-color: var(--ok-border);
        }

        .status-moved {
            background-color: var(--moved-bg);
            color: var(--moved-text);
            border-color: var(--moved-border);
        }

        .status-error {
            background-color: var(--error-bg);
            color: var(--error-text);
            border-color: var(--error-border);
        }

        .status-warning {
            background-color: var(--warn-bg);
            color: var(--warn-text);
            border-color: var(--warn-border);
        }
    </style>
</head>
<body>
    <a href="#main-content" class="skip-link">Hoppa till huvudinnehåll</a>
    <div id="live-announcer" class="sr-only" aria-live="polite" aria-atomic="true"></div>

    <div class="container">
        <header>
            <h1>Länkkontroll</h1>
            <p class="meta-info">Kontrollerad: <time datetime="<?= esc(date('c')) ?>"><?= esc(date('Y-m-d H:i:s')) ?></time></p>
        </header>

        <main id="main-content">
            <?php if ($actionMessage !== null): ?>
                <div class="<?= $actionMessageType === 'ok' ? 'alert-ok' : 'alert-error' ?>" role="alert">
                    <?= esc($actionMessage) ?>
                </div>
            <?php endif; ?>

            <?php if ($errorMessage !== null): ?>
                <div class="alert-error" role="alert">
                    <?= esc($errorMessage) ?>
                </div>
            <?php else: ?>
                <section aria-label="Sammanfattning av kontroll" class="summary-grid">
                    <div class="summary-card">
                        <h2>Totalt antal</h2>
                        <p><?= count($results) ?></p>
                    </div>
                    <div class="summary-card">
                        <h2>Aktiva</h2>
                        <p><?= $summary['ok'] ?></p>
                    </div>
                    <div class="summary-card">
                        <h2>Flyttade</h2>
                        <p><?= $summary['moved'] ?></p>
                    </div>
                    <div class="summary-card">
                        <h2>Fel / Borttagna</h2>
                        <p><?= $summary['error'] ?></p>
                    </div>
                </section>

                <div class="filter-bar" role="group" aria-label="Filtrera resultat">
                    <span class="filter-label">Visa:</span>
                    <button type="button" class="filter-btn" data-filter="all" aria-pressed="true">Alla (<?= count($results) ?>)</button>
                    <button type="button" class="filter-btn" data-filter="moved" aria-pressed="false">Flyttade (<?= $summary['moved'] ?>)</button>
                    <button type="button" class="filter-btn" data-filter="error" aria-pressed="false">Fel / Borttagna (<?= $summary['error'] ?>)</button>
                </div>

                <div class="table-wrapper" role="region" aria-labelledby="table-caption" tabindex="0">
                    <table>
                        <caption id="table-caption">Resultat från URL-kontroll</caption>
                        <thead>
                            <tr>
                                <th scope="col">Status</th>
                                <th scope="col">Ursprunglig URL</th>
                                <th scope="col">Slutgiltig URL</th>
                                <th scope="col">Omdirigeringar</th>
                            </tr>
                        </thead>
                        <tbody id="results-tbody">
                            <?php foreach ($results as $row): ?>
                                <tr data-category="<?= esc($row['status']['category']) ?>">
                                    <td>
                                        <span class="badge <?= esc($row['status']['badge']) ?>">
                                            <?= esc($row['status']['label']) ?>
                                        </span>
                                    </td>
                                    <td class="url-cell">
                                        <a href="<?= esc($row['original_url']) ?>" target="_blank" rel="noopener noreferrer">
                                            <?= esc($row['original_url']) ?>
                                        </a>
                                    </td>
                                    <td class="url-cell">
                                        <?php if ($row['final_url'] !== null && $row['final_url'] !== $row['original_url']): ?>
                                            <div class="final-url-group">
                                                <a href="<?= esc($row['final_url']) ?>" target="_blank" rel="noopener noreferrer">
                                                    <?= esc($row['final_url']) ?>
                                                </a>
                                                <div class="action-buttons">
                                                    <button type="button" class="copy-btn" data-url="<?= esc($row['final_url']) ?>" aria-label="Kopiera ny URL: <?= esc($row['final_url']) ?>">
                                                        Kopiera ny URL
                                                    </button>
                                                    <form method="post" class="inline-form">
                                                        <input type="hidden" name="action" value="replace_url">
                                                        <input type="hidden" name="csrf_token" value="<?= esc($_SESSION['csrf_token']) ?>">
                                                        <input type="hidden" name="old_url" value="<?= esc($row['original_url']) ?>">
                                                        <input type="hidden" name="new_url" value="<?= esc($row['final_url']) ?>">
                                                        <button type="submit" class="replace-btn" aria-label="Ersätt ursprunglig URL med <?= esc($row['final_url']) ?> i urls.json">
                                                            Ersätt i urls.json
                                                        </button>
                                                    </form>
                                                </div>
                                            </div>
                                        <?php elseif ($row['final_url'] !== null): ?>
                                            <span>Oförändrad</span>
                                        <?php else: ?>
                                            <span>Saknas</span>
                                        <?php endif; ?>
                                    </td>
                                    <td><?= (int) $row['redirects'] ?></td>
                                </tr>
                            <?php endforeach; ?>
                        </tbody>
                    </table>
                </div>
            <?php endif; ?>
        </main>
    </div>

    <script>
        document.addEventListener('click', async function (event) {
            const announcer = document.getElementById('live-announcer');

            const filterBtn = event.target.closest('.filter-btn');
            if (filterBtn) {
                const selectedFilter = filterBtn.getAttribute('data-filter');
                const allFilterBtns = document.querySelectorAll('.filter-btn');
                const rows = document.querySelectorAll('#results-tbody tr');
                let visibleCount = 0;

                allFilterBtns.forEach(function (btn) {
                    btn.setAttribute('aria-pressed', btn === filterBtn ? 'true' : 'false');
                });

                rows.forEach(function (row) {
                    const rowCat = row.getAttribute('data-category');
                    const show = selectedFilter === 'all' || rowCat === selectedFilter;
                    row.hidden = !show;
                    if (show) {
                        visibleCount++;
                    }
                });

                if (announcer) {
                    announcer.textContent = 'Visar ' + visibleCount + ' rader.';
                }
                return;
            }

            const copyBtn = event.target.closest('.copy-btn');
            if (!copyBtn) {
                return;
            }

            const url = copyBtn.getAttribute('data-url');
            if (!url) {
                return;
            }

            try {
                await navigator.clipboard.writeText(url);
                const originalText = 'Kopiera ny URL';
                copyBtn.textContent = 'Kopierad!';
                copyBtn.setAttribute('data-copied', 'true');
                if (announcer) {
                    announcer.textContent = 'Ny URL har kopierats till urklipp.';
                }
                setTimeout(function () {
                    copyBtn.textContent = originalText;
                    copyBtn.removeAttribute('data-copied');
                }, 2500);
            } catch (err) {
                if (announcer) {
                    announcer.textContent = 'Kunde inte kopiera URL automatiskt.';
                }
            }
        });
    </script>
</body>
</html>