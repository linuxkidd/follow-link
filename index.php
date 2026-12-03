<?php
/**
 * followlink — follow a URL through every redirect and show each hop.
 *
 * Requirements: PHP 8.0+ with the curl extension.
 */
declare(strict_types=1);

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------
const MAX_HOPS              = 20;       // give up after this many requests
const CONNECT_TIMEOUT       = 5;        // seconds, per hop
const HOP_TIMEOUT           = 10;       // seconds, per hop (total)
const MAX_BODY_BYTES        = 262144;   // bytes of body read per hop (for <meta refresh> detection)
const FOLLOW_META_REFRESH   = true;     // also follow Refresh headers and <meta http-equiv="refresh">
const ALLOW_PRIVATE_TARGETS = false;    // allow requests to localhost / LAN / link-local addresses
const REQUIRE_AUTH          = true;     // refuse to run unless the web server put HTTP auth in front of this page
                                        // (set false only if access is restricted another way: VPN, IP allow-list)
const USER_AGENT            = 'Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0';

// Link-wrapper pages that show a "you are leaving this site" page (sent on by JavaScript)
// instead of an HTTP redirect. When one of these doesn't redirect, its target is read from
// the named query parameter. Format: [host regex, path regex, [parameters to try], label].
const LINK_WRAPPERS = [
    ['~(^|\.)youtube\.com$~i',            '~^/redirect/?$~',  ['q'],        'YouTube redirect'],
    ['~^(www\.)?google\.[a-z]{2,3}(\.[a-z]{2})?$~i', '~^/url$~', ['q', 'url'], 'Google redirect'],
    ['~^l[m]?\.facebook\.com$~i',          '~^/l\.php$~',     ['u'],        'Facebook link shim'],
    ['~^l\.instagram\.com$~i',             '~^/?$~',           ['u'],        'Instagram link shim'],
    ['~^steamcommunity\.com$~i',            '~^/linkfilter/?$~', ['u', 'url'], 'Steam link filter'],
];

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------
function h(?string $s): string
{
    return htmlspecialchars((string) $s, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

/** Add a scheme if the user left it off, and percent-encode stray spaces / non-ASCII bytes. */
function normalize_url(string $u): string
{
    $u = trim($u);
    if ($u !== '' && !preg_match('~^[a-z][a-z0-9+.\-]*://~i', $u)) {
        $u = 'https://' . ltrim($u, '/');
    }
    return clean_url($u);
}

function clean_url(string $u): string
{
    return preg_replace_callback('~[^\x21-\x7E]~', fn($m) => rawurlencode($m[0]), trim($u));
}

/** RFC 3986 section 5.2: resolve a (possibly relative) reference against a base URL. */
function resolve_url(string $base, string $ref): string
{
    $ref = trim($ref);
    if (preg_match('~^[a-z][a-z0-9+.\-]*:~i', $ref)) {
        return $ref;
    }
    $b      = parse_url($base);
    $scheme = $b['scheme'] ?? 'http';
    $auth   = ($b['host'] ?? '') . (isset($b['port']) ? ':' . $b['port'] : '');
    if (isset($b['user'])) {
        $auth = $b['user'] . (isset($b['pass']) ? ':' . $b['pass'] : '') . '@' . $auth;
    }
    if (str_starts_with($ref, '//')) {
        return $scheme . ':' . $ref;
    }
    $bpath  = ($b['path'] ?? '') === '' ? '/' : $b['path'];
    $bquery = isset($b['query']) ? '?' . $b['query'] : '';
    $prefix = $scheme . '://' . $auth;

    if ($ref === '') {
        return $prefix . $bpath . $bquery;
    }
    if ($ref[0] === '#') {
        return $prefix . $bpath . $bquery . $ref;
    }
    if ($ref[0] === '?') {
        return $prefix . $bpath . $ref;
    }
    $cut   = strcspn($ref, '?#');
    $rpath = substr($ref, 0, $cut);
    $rest  = substr($ref, $cut);
    $path  = $rpath[0] === '/' ? $rpath : substr($bpath, 0, strrpos($bpath, '/') + 1) . $rpath;
    return $prefix . remove_dot_segments($path) . $rest;
}

function remove_dot_segments(string $path): string
{
    $segs = explode('/', $path);
    $out  = [];
    foreach ($segs as $seg) {
        if ($seg === '.') {
            continue;
        }
        if ($seg === '..') {
            if (count($out) > 1) {
                array_pop($out);
            }
            continue;
        }
        $out[] = $seg;
    }
    $res  = implode('/', $out);
    $last = end($segs);
    if (($last === '.' || $last === '..') && !str_ends_with($res, '/')) {
        $res .= '/';
    }
    return str_starts_with($res, '/') ? $res : '/' . $res;
}

/** True for globally routable addresses only. */
function is_public_ip(string $ip): bool
{
    if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
        return false;
    }
    if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
        $n = ip2long($ip);
        if (($n & 0xFFC00000) === ip2long('100.64.0.0')) return false;   // CGNAT 100.64/10
        if (($n & 0xFFFFFF00) === ip2long('192.0.0.0'))  return false;   // IETF 192.0.0/24
        if (($n & 0xFFFE0000) === ip2long('198.18.0.0')) return false;   // benchmarking 198.18/15
        return true;
    }
    $bin = inet_pton($ip);
    if (substr($bin, 0, 12) === str_repeat("\0", 10) . "\xff\xff") {         // ::ffff:a.b.c.d
        return is_public_ip(inet_ntop(substr($bin, 12)));
    }
    $b0 = ord($bin[0]);
    $b1 = ord($bin[1]);
    if (($b0 & 0xFE) === 0xFC) return false;                                // fc00::/7 ULA
    if ($b0 === 0xFE && ($b1 & 0xC0) === 0x80) return false;                // fe80::/10 link-local
    if (substr($bin, 0, 15) === str_repeat("\0", 15)) return false;         // :: and ::1
    return true;
}

/**
 * Validate the URL and resolve its host. Returns [host, port, ips[], hostIsLiteral].
 * The resolved addresses are pinned into curl so DNS can't be swapped between check and use.
 */
function resolve_target(string $url): array
{
    $p = parse_url($url);
    if ($p === false || empty($p['scheme']) || empty($p['host'])) {
        throw new RuntimeException('Not a valid URL');
    }
    $scheme = strtolower($p['scheme']);
    if ($scheme !== 'http' && $scheme !== 'https') {
        throw new RuntimeException('Unsupported scheme "' . $scheme . ':" — only http and https are followed');
    }
    $host    = $p['host'];
    $port    = $p['port'] ?? ($scheme === 'https' ? 443 : 80);
    $bare    = trim($host, '[]');
    $literal = filter_var($bare, FILTER_VALIDATE_IP) !== false;

    if ($literal) {
        $ips = [$bare];
    } else {
        $ips  = [];
        $recs = @dns_get_record($host, DNS_A | DNS_AAAA) ?: [];
        foreach ($recs as $r) {
            if (isset($r['ip']))   $ips[] = $r['ip'];
            if (isset($r['ipv6'])) $ips[] = $r['ipv6'];
        }
        if (!$ips) {
            $ips = @gethostbynamel($host) ?: [];
        }
        if (!$ips) {
            throw new RuntimeException('Could not resolve host "' . $host . '"');
        }
    }
    if (!ALLOW_PRIVATE_TARGETS) {
        foreach ($ips as $ip) {
            if (!is_public_ip($ip)) {
                throw new RuntimeException('Refusing to connect to non-public address ' . $ip);
            }
        }
    }
    return [$host, (int) $port, array_values(array_unique($ips)), $literal];
}

/** Perform one request without following redirects. */
function fetch_hop(string $url, $share): array
{
    [$host, $port, $ips, $literal] = resolve_target($url);

    $headers    = [];
    $statusLine = '';
    $body       = '';

    $ch   = curl_init();
    $opts = [
        CURLOPT_URL            => $url,
        CURLOPT_FOLLOWLOCATION => false,
        CURLOPT_CONNECTTIMEOUT => CONNECT_TIMEOUT,
        CURLOPT_TIMEOUT        => HOP_TIMEOUT,
        CURLOPT_USERAGENT      => USER_AGENT,
        CURLOPT_HTTPHEADER     => [
            'Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
            'Accept-Language: en-US,en;q=0.9',
        ],
        CURLOPT_ENCODING       => '',
        CURLOPT_PROXY          => '',
        CURLOPT_COOKIEFILE     => '',
        CURLOPT_SHARE          => $share,
        CURLOPT_HEADERFUNCTION => function ($ch, string $line) use (&$headers, &$statusLine): int {
            $t = trim($line);
            if (preg_match('~^HTTP/\S+\s+\d{3}~', $t)) {
                $statusLine = $t;
                $headers    = [];
            } elseif (str_contains($t, ':')) {
                [$k, $v] = explode(':', $t, 2);
                $headers[strtolower(trim($k))][] = trim($v);
            }
            return strlen($line);
        },
        CURLOPT_WRITEFUNCTION  => function ($ch, string $chunk) use (&$body): int {
            $body .= $chunk;
            return strlen($body) > MAX_BODY_BYTES ? 0 : strlen($chunk); // 0 = stop reading
        },
    ];
    if (defined('CURLOPT_PROTOCOLS_STR')) {
        $opts[CURLOPT_PROTOCOLS_STR] = 'http,https';
    } else {
        $opts[CURLOPT_PROTOCOLS] = CURLPROTO_HTTP | CURLPROTO_HTTPS;
    }
    if (!$literal) {
        $pinned = array_map(fn($ip) => str_contains($ip, ':') ? "[$ip]" : $ip, $ips);
        $opts[CURLOPT_RESOLVE] = [$host . ':' . $port . ':' . implode(',', $pinned)];
    }
    curl_setopt_array($ch, $opts);
    curl_exec($ch);

    $errno = curl_errno($ch);
    $error = curl_error($ch);
    $code  = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    $info  = [
        'ip'   => (string) curl_getinfo($ch, CURLINFO_PRIMARY_IP),
        'time' => (float) curl_getinfo($ch, CURLINFO_TOTAL_TIME),
    ];
    unset($ch);

    // A write error just means we stopped reading a large body on purpose.
    if ($errno !== 0 && !($errno === CURLE_WRITE_ERROR && $code > 0)) {
        throw new RuntimeException($error !== '' ? $error : 'Request failed (curl error ' . $errno . ')');
    }

    $reason = '';
    if (preg_match('~^HTTP/\S+\s+\d{3}\s*(.*)$~', $statusLine, $m)) {
        $reason = $m[1];
    }
    return $info + [
        'code'    => $code,
        'reason'  => $reason !== '' ? $reason : status_text($code),
        'headers' => $headers,
        'body'    => $body,
    ];
}

/** Parse the value of a Refresh header / meta content: "5; url=https://…". */
function parse_refresh(string $c): ?string
{
    if (!preg_match('~^\s*[\d.]*\s*[;,]\s*(?:url\s*=\s*)?(.*)$~is', $c, $m)) {
        return null;
    }
    $u = trim(trim($m[1]), "\"'");
    return $u === '' ? null : $u;
}

function find_meta_refresh(string $html): ?string
{
    $html = preg_replace('~<!--.*?-->~s', '', $html) ?? $html;
    if (!preg_match_all('~<meta\b[^>]*>~i', $html, $tags)) {
        return null;
    }
    foreach ($tags[0] as $tag) {
        if (!preg_match('~http-equiv\s*=\s*["\']?\s*refresh~i', $tag)) {
            continue;
        }
        if (preg_match('~\bcontent\s*=\s*(?:"([^"]*)"|\'([^\']*)\'|([^\s>]+))~i', $tag, $m)) {
            $content = html_entity_decode($m[1] !== '' ? $m[1] : (($m[2] ?? '') !== '' ? $m[2] : ($m[3] ?? '')), ENT_QUOTES | ENT_HTML5, 'UTF-8');
            if (($u = parse_refresh($content)) !== null) {
                return $u;
            }
        }
    }
    return null;
}

/** Render a URL as a link only if it is http(s); anything else (javascript:, data:, …) stays plain text. */
function link_url(string $url, string $class = ''): string
{
    if (!preg_match('~^https?://~i', $url)) {
        return h($url);
    }
    return '<a href="' . h($url) . '"' . ($class !== '' ? ' class="' . h($class) . '"' : '')
         . ' target="_blank" rel="noopener noreferrer nofollow">' . h($url) . '</a>';
}

/**
 * Split a URL into breadcrumb pieces. Every piece carries the exact prefix of the
 * original URL that ends with it, so clicking a piece opens "the URL up to here".
 */
function url_breakdown(string $url): ?array
{
    $p = strpos($url, '://');
    if ($p === false) {
        return null;
    }
    $len     = strlen($url);
    $authEnd = $p + 3 + strcspn($url, '/?#', $p + 3);
    $hashPos = strpos($url, '#', $authEnd);
    $noHash  = $hashPos === false ? $len : $hashPos;
    $qPos    = strpos(substr($url, 0, $noHash), '?', $authEnd);
    $pathEnd = $qPos === false ? $noHash : $qPos;

    $out = [
        'origin'   => ['label' => substr($url, 0, $authEnd), 'href' => substr($url, 0, $authEnd)],
        'path'     => [],
        'query'    => [],
        'fragment' => null,
    ];

    // Path segments: /a/b/c
    $i = $authEnd;
    while ($i < $pathEnd) {
        $next = strpos($url, '/', $i + 1);
        if ($next === false || $next > $pathEnd) {
            $next = $pathEnd;
        }
        $seg = substr($url, $i + 1, $next - $i - 1);
        if ($seg !== '') {
            // keep a directory's trailing slash when the original URL has one
            $end           = ($next < $pathEnd && $url[$next] === '/') ? $next + 1 : $next;
            $out['path'][] = ['label' => $seg, 'href' => substr($url, 0, $end)];
        }
        $i = $next;
    }

    // Query parameters: ?k=v&k2=v2
    if ($qPos !== false) {
        $offset = $qPos + 1;
        foreach (explode('&', substr($url, $qPos + 1, $noHash - $qPos - 1)) as $n => $pair) {
            $end = $offset + strlen($pair);
            if ($pair !== '') {
                $eq             = strpos($pair, '=');
                $out['query'][] = [
                    'delim' => $out['query'] ? '&' : '?',
                    'key'   => $eq === false ? $pair : substr($pair, 0, $eq),
                    'value' => $eq === false ? null : substr($pair, $eq + 1),
                    'href'  => substr($url, 0, $end),
                ];
            }
            $offset = $end + 1;
        }
    }

    // Fragment: #frag
    if ($hashPos !== false && $hashPos + 1 < $len) {
        $out['fragment'] = ['label' => substr($url, $hashPos + 1), 'href' => $url];
    }
    return $out;
}

/** A breadcrumb link; adds a decoded tooltip when the text is percent-encoded. */
function crumb(string $href, string $innerHtml, string $class = 'crumb', string $raw = ''): string
{
    $title = 'Open URL up to here';
    if ($raw !== '' && ($dec = urldecode($raw)) !== $raw) {
        $title = 'Decoded: ' . $dec;
    }
    return '<a class="' . h($class) . '" href="' . h($href) . '" title="' . h($title) . '"'
         . ' target="_blank" rel="noopener noreferrer nofollow">' . $innerHtml . '</a>';
}

/** If $url is a known link wrapper with an http(s) target in its query, return [target, label, param]. */
function unwrap_link(string $url): ?array
{
    $p = parse_url($url);
    if (empty($p['host']) || empty($p['query'])) {
        return null;
    }
    foreach (LINK_WRAPPERS as [$hostRe, $pathRe, $params, $label]) {
        if (!preg_match($hostRe, $p['host']) || !preg_match($pathRe, $p['path'] ?? '/')) {
            continue;
        }
        parse_str($p['query'], $q);
        foreach ($params as $name) {
            if (isset($q[$name]) && is_string($q[$name]) && preg_match('~^https?://~i', trim($q[$name]))) {
                return [trim($q[$name]), $label, $name];
            }
        }
    }
    return null;
}

function status_text(int $code): string
{
    static $t = [
        200 => 'OK', 201 => 'Created', 202 => 'Accepted', 204 => 'No Content', 206 => 'Partial Content',
        300 => 'Multiple Choices', 301 => 'Moved Permanently', 302 => 'Found', 303 => 'See Other',
        304 => 'Not Modified', 307 => 'Temporary Redirect', 308 => 'Permanent Redirect',
        400 => 'Bad Request', 401 => 'Unauthorized', 403 => 'Forbidden', 404 => 'Not Found',
        405 => 'Method Not Allowed', 410 => 'Gone', 429 => 'Too Many Requests',
        500 => 'Internal Server Error', 502 => 'Bad Gateway', 503 => 'Service Unavailable', 504 => 'Gateway Timeout',
    ];
    return $t[$code] ?? '';
}

function status_class(int $code): string
{
    return match (true) {
        $code >= 200 && $code < 300 => 's2',
        $code >= 300 && $code < 400 => 's3',
        $code >= 400                => 's4',
        default                     => 's0',
    };
}

// ---------------------------------------------------------------------------
// Authentication check
// ---------------------------------------------------------------------------
/**
 * True when this request came through web-server authentication. Apache sets REMOTE_USER;
 * PHP fills PHP_AUTH_USER from the Authorization header (nginx + php-fpm passes it as
 * HTTP_AUTHORIZATION). This catches a missing or misplaced auth config. It is not itself
 * access control: the web server's auth is what keeps strangers out.
 */
function request_is_authenticated(): bool
{
    foreach (['REMOTE_USER', 'REDIRECT_REMOTE_USER', 'PHP_AUTH_USER', 'HTTP_AUTHORIZATION', 'REDIRECT_HTTP_AUTHORIZATION'] as $k) {
        if (!empty($_SERVER[$k])) {
            return true;
        }
    }
    return false;
}

$authMissing = REQUIRE_AUTH && !request_is_authenticated();
if ($authMissing) {
    http_response_code(500);
}

// ---------------------------------------------------------------------------
// Follow the chain
// ---------------------------------------------------------------------------
$input = isset($_GET['url']) && is_string($_GET['url']) ? trim($_GET['url']) : '';
$hops  = [];
$error = null;

if ($input !== '' && !$authMissing) {
    set_time_limit(MAX_HOPS * (HOP_TIMEOUT + 2) + 10);

    $share = curl_share_init();                           // cookies persist across hops,
    curl_share_setopt($share, CURLSHOPT_SHARE, CURL_LOCK_DATA_COOKIE); // like a browser

    $current = normalize_url($input);
    $via     = 'Start';
    $seen    = [];

    for ($i = 0; ; $i++) {
        if ($i >= MAX_HOPS) {
            $error = 'Stopped after ' . MAX_HOPS . ' hops — the chain may be a loop or unusually long.';
            break;
        }
        $hop = ['url' => $current, 'via' => $via];
        try {
            $hop += fetch_hop($current, $share);
        } catch (RuntimeException $e) {
            $hop['error'] = $e->getMessage();
        }

        $raw       = null;
        $nextVia   = null;
        $nextLabel = null;
        $code      = $hop['code'] ?? 0;
        if ($code >= 300 && $code < 400 && !empty($hop['headers']['location'])) {
            $raw       = $hop['headers']['location'][0];
            $nextVia   = 'Location header';
            $nextLabel = 'Location';
        } elseif (FOLLOW_META_REFRESH && !empty($hop['headers']['refresh'])
                  && ($r = parse_refresh($hop['headers']['refresh'][0])) !== null) {
            $raw       = $r;
            $nextVia   = 'Refresh header';
            $nextLabel = 'Refresh';
        } elseif (FOLLOW_META_REFRESH && $code >= 200 && $code < 300
                  && str_contains(strtolower(implode(';', $hop['headers']['content-type'] ?? [])), 'html')
                  && ($r = find_meta_refresh($hop['body'])) !== null) {
            $raw       = $r;
            $nextVia   = '<meta> refresh';
            $nextLabel = 'Refresh';
        } elseif ($w = unwrap_link($current)) {
            // Interstitial "leaving site" page (or the wrapper refused us): take the target from the query.
            [$raw, $label, $param] = $w;
            $nextVia   = $label . ' (' . $param . ' parameter)';
            $nextLabel = $param . ' parameter';
        }
        $next = $raw !== null ? clean_url(resolve_url($current, $raw)) : null;

        unset($hop['body']);
        $hop['raw_next']   = $raw;
        $hop['next_via']   = $nextVia;
        $hop['next_label'] = $nextLabel;
        $hop['next']       = $next;
        $hops[]            = $hop;

        if ($next === null) {
            break;
        }
        $seen[$current] = ($seen[$current] ?? 0) + 1;
        if (($seen[$next] ?? 0) >= 2) {
            $error = 'Redirect loop detected — the chain keeps returning to the same URL.';
            break;
        }
        $current = $next;
        $via     = $nextVia;
    }
}

$last      = $hops ? $hops[count($hops) - 1] : null;
$finalOk   = $last && !isset($last['error']) && $last['next'] === null;
$totalTime = array_sum(array_map(fn($h) => $h['time'] ?? 0, $hops));
?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<meta name="referrer" content="no-referrer">
<title>Follow Link<?= $input !== '' ? ' — ' . h($input) : '' ?></title>
<style>
  :root {
    --bg: #f6f7f9; --card: #fff; --fg: #1d2330; --muted: #667085; --border: #e3e6ec;
    --accent: #2f6fde; --s2: #1f8a4c; --s3: #b26b00; --s4: #c63b3b; --s0: #667085;
    --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  }
  @media (prefers-color-scheme: dark) {
    :root { --bg: #14161b; --card: #1c1f26; --fg: #e4e7ee; --muted: #9aa3b2; --border: #2c313b;
            --accent: #6ea0ff; --s2: #4cc38a; --s3: #f0a742; --s4: #f07070; --s0: #9aa3b2; }
  }
  * { box-sizing: border-box; }
  body { margin: 0; background: var(--bg); color: var(--fg);
         font: 15px/1.5 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; }
  main { max-width: 960px; margin: 0 auto; padding: 32px 20px 64px; }
  h1 { font-size: 22px; margin: 0 0 4px; }
  .sub { color: var(--muted); margin: 0 0 20px; }
  form { display: flex; gap: 8px; }
  input[type=text] { flex: 1; min-width: 0; padding: 10px 12px; font: 14px var(--mono);
         border: 1px solid var(--border); border-radius: 8px; background: var(--card); color: var(--fg); }
  input[type=text]:focus { outline: 2px solid var(--accent); outline-offset: -1px; }
  button { padding: 10px 16px; border: 0; border-radius: 8px; background: var(--accent); color: #fff;
           font-weight: 600; cursor: pointer; font-size: 14px; }
  button.ghost { background: transparent; color: var(--accent); border: 1px solid var(--border); padding: 6px 12px; }
  h2 { font-size: 15px; text-transform: uppercase; letter-spacing: .04em; color: var(--muted); margin: 32px 0 10px; }
  .card { background: var(--card); border: 1px solid var(--border); border-radius: 10px; }
  ol.hops { list-style: none; margin: 0; padding: 0; }
  ol.hops li { display: grid; grid-template-columns: 34px 92px 1fr; gap: 12px; padding: 14px 16px;
               border-top: 1px solid var(--border); align-items: start; }
  ol.hops li:first-child { border-top: 0; }
  .n { color: var(--muted); font-variant-numeric: tabular-nums; padding-top: 2px; }
  .badge { display: inline-block; text-align: center; font: 600 13px var(--mono); padding: 3px 8px;
           border-radius: 6px; color: #fff; white-space: nowrap; }
  .badge.s2 { background: var(--s2); } .badge.s3 { background: var(--s3); }
  .badge.s4 { background: var(--s4); } .badge.s0 { background: var(--s0); }
  .reason { display: block; font-size: 12px; color: var(--muted); margin-top: 4px; }
  .url { font: 13px/1.45 var(--mono); word-break: break-all; }
  .url a { color: var(--fg); text-decoration: none; }
  .url a:hover { color: var(--accent); text-decoration: underline; }
  .meta { font-size: 12px; color: var(--muted); margin-top: 6px; }
  .meta code { font-family: var(--mono); word-break: break-all; }
  .err { color: var(--s4); margin-top: 6px; font-size: 13px; }
  .notice { margin-top: 16px; padding: 12px 16px; border-left: 4px solid var(--s4); }
  .final { padding: 18px; }
  .final.ok { border-left: 4px solid var(--s2); }
  .final.warn { border-left: 4px solid var(--s3); }
  .final .link { font: 15px/1.5 var(--mono); word-break: break-all; }
  .final .link a { color: var(--accent); }
  .crumbs { display: flex; flex-wrap: wrap; align-items: center; gap: 4px; font: 13px/1.4 var(--mono); }
  .crumbs .sep, .delim { color: var(--muted); }
  a.crumb, a.qp { color: var(--fg); text-decoration: none; background: var(--bg); border: 1px solid var(--border);
                  border-radius: 6px; padding: 3px 8px; word-break: break-all; }
  a.crumb:hover, a.qp:hover { border-color: var(--accent); color: var(--accent); }
  a.crumb.origin { font-weight: 600; }
  ol.qparams { list-style: none; margin: 10px 0 0; padding: 0; display: grid; gap: 4px; font: 13px/1.4 var(--mono); }
  ol.qparams li { display: flex; align-items: flex-start; gap: 6px; }
  ol.qparams .delim { width: 1ch; padding-top: 4px; text-align: center; }
  a.qp { display: inline-flex; flex-wrap: wrap; max-width: calc(100% - 2ch); }
  a.qp .k { font-weight: 600; }
  a.qp .eq { color: var(--muted); padding: 0 2px; }
  a.qp:hover .k, a.qp:hover .v { color: var(--accent); }
  .frag { margin-top: 10px; display: flex; gap: 6px; font: 13px/1.4 var(--mono); }
  .frag .delim { padding-top: 4px; }
  /* Hovering a piece lights it and every piece before it: the part of the URL its link opens. */
  .breakdown a.lit { background: color-mix(in srgb, var(--accent) 14%, var(--card));
                     border-color: color-mix(in srgb, var(--accent) 45%, var(--border)); }
  .breakdown a.lit.cur { border-color: var(--accent); }
  .breakdown .sep.lit, .breakdown .delim.lit { color: var(--accent); font-weight: 700; }
  .breakdown a, .breakdown .sep, .breakdown .delim { transition: background-color .08s, border-color .08s, color .08s; }
  label { display: block; font-size: 12px; color: var(--muted); margin: 16px 0 6px; }
  textarea { width: 100%; min-height: 84px; resize: vertical; padding: 10px 12px; font: 13px/1.5 var(--mono);
             border: 1px solid var(--border); border-radius: 8px; background: var(--bg); color: var(--fg); word-break: break-all; }
  .row { display: flex; gap: 8px; align-items: center; margin-top: 8px; }
  .copied { color: var(--s2); font-size: 13px; opacity: 0; transition: opacity .2s; }
  .copied.show { opacity: 1; }
  .summary { color: var(--muted); font-size: 13px; margin-top: 8px; }
  .setup { padding: 4px 20px 16px; border-left: 4px solid var(--s4); }
  .setup .setup-title { color: var(--s4); text-transform: none; letter-spacing: 0; font-size: 17px; margin: 14px 0 8px; }
  .setup h3 { font-size: 14px; margin: 18px 0 4px; }
  .setup p { margin: 6px 0; }
  .setup pre { background: var(--bg); border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px;
               font: 12.5px/1.5 var(--mono); overflow-x: auto; margin: 6px 0; }
  .setup code { font-family: var(--mono); font-size: 12.5px; word-break: break-all; }
  .setup a { color: var(--accent); }
  .setup-foot { color: var(--muted); font-size: 13px; margin-top: 16px !important; }
  @media (max-width: 560px) {
    ol.hops li { grid-template-columns: 26px 1fr; }
    ol.hops li .body { grid-column: 1 / -1; }
  }
</style>
</head>
<body>
<main>
  <h1>Follow Link</h1>
  <p class="sub">Trace a URL through every redirect to its final destination.</p>

<?php if ($authMissing): ?>
  <div class="card setup">
    <h2 class="setup-title">Configuration error: authentication required</h2>
    <p>This page fetches URLs from your server for anyone who can reach it. So it can't be used
       as an open proxy, it only runs behind HTTP authentication, and <strong>none was detected
       on this request</strong>. Nothing has been fetched.</p>

    <h3>nginx</h3>
    <p>Add to the <code>location</code> that serves this page, then <code>nginx -t</code> and reload:</p>
<pre>location ^~ <?= h(rtrim(dirname($_SERVER['SCRIPT_NAME'] ?? '/follow/index.php'), '/')) ?>/ {
    auth_basic           "Follow Link";
    auth_basic_user_file /etc/nginx/htpasswd-follow;
    # ... existing index / php-fpm settings ...
}</pre>
    <p>Create the password file: <code>printf 'alice:%s\n' "$(openssl passwd -apr1)" | sudo tee /etc/nginx/htpasswd-follow</code></p>

    <h3>Apache</h3>
    <p>In the site config (or a <code>.htaccess</code> next to <code>index.php</code>):</p>
<pre>AuthType Basic
AuthName "Follow Link"
AuthUserFile /etc/httpd/htpasswd-follow
Require valid-user</pre>
    <p>Create the password file: <code>sudo htpasswd -c -B /etc/httpd/htpasswd-follow alice</code></p>

    <p class="setup-foot">Full, tested examples: <a href="https://github.com/linuxkidd/follow-link/tree/main/server-config"
       target="_blank" rel="noopener noreferrer">server-config/</a> in the project repository.
       Already set up and still seeing this? Your server isn't passing the login on to PHP. For Apache with
       php-fpm, add <code>CGIPassAuth On</code>. If access is already limited another way (VPN, IP allow-list),
       set <code>REQUIRE_AUTH</code> to <code>false</code> at the top of <code>index.php</code>.</p>
  </div>
<?php else: ?>
  <form method="get" action="">
    <input type="text" name="url" value="<?= h($input) ?>" placeholder="https://example.com/some/short/link"
           autofocus autocomplete="off" spellcheck="false" aria-label="URL to follow">
    <button type="submit">Follow</button>
  </form>
<?php endif; ?>

<?php if ($hops): ?>
  <?php if ($finalOk): ?>
  <h2>Final destination</h2>
  <div class="card final <?= $last['code'] === 200 ? 'ok' : 'warn' ?>">
    <div class="row" style="margin-top:0">
      <span class="badge <?= status_class($last['code']) ?>"><?= $last['code'] ?></span>
      <span><?= h($last['reason']) ?></span>
    </div>
    <p class="link"><?= link_url($last['url']) ?></p>

    <?php if ($bd = url_breakdown($last['url'])): ?>
    <label>Breakdown — each piece opens the URL up to that point</label>
    <div class="breakdown" id="breakdown">
    <div class="crumbs">
      <?= crumb($bd['origin']['href'], h($bd['origin']['label']), 'crumb origin') ?>
      <?php foreach ($bd['path'] as $seg): ?>
        <span class="sep">/</span><?= crumb($seg['href'], h($seg['label']), 'crumb', $seg['label']) ?>
      <?php endforeach; ?>
    </div>
    <?php if ($bd['query']): ?>
    <ol class="qparams">
      <?php foreach ($bd['query'] as $q): ?>
        <li><span class="delim"><?= h($q['delim']) ?></span><?= crumb(
            $q['href'],
            '<span class="k">' . h($q['key']) . '</span>'
              . ($q['value'] !== null ? '<span class="eq">=</span><span class="v">' . h($q['value']) . '</span>' : ''),
            'qp',
            $q['key'] . ($q['value'] !== null ? '=' . $q['value'] : '')
        ) ?></li>
      <?php endforeach; ?>
    </ol>
    <?php endif; ?>
    <?php if ($bd['fragment']): ?>
    <div class="frag"><span class="delim">#</span><?= crumb($bd['fragment']['href'], h($bd['fragment']['label']), 'qp', $bd['fragment']['label']) ?></div>
    <?php endif; ?>
    </div>
    <?php endif; ?>

    <label for="raw">Raw URL — select any part to copy</label>
    <textarea id="raw" readonly spellcheck="false"><?= h($last['url']) ?></textarea>
    <div class="row">
      <button type="button" class="ghost" id="copy">Copy full URL</button>
      <span class="copied" id="copied">Copied</span>
    </div>
  </div>
  <?php endif; ?>

  <h2>Hops</h2>
  <div class="card">
    <ol class="hops">
    <?php foreach ($hops as $i => $hop): ?>
      <li>
        <span class="n"><?= $i + 1 ?></span>
        <?php if (isset($hop['error'])): ?>
          <span><span class="badge s0">ERR</span></span>
        <?php else: ?>
          <span>
            <span class="badge <?= status_class($hop['code']) ?>"><?= $hop['code'] ?></span>
            <span class="reason"><?= h($hop['reason']) ?></span>
          </span>
        <?php endif; ?>
        <div class="body">
          <div class="url"><?= link_url($hop['url']) ?></div>
          <div class="meta">
            <?= $i === 0 ? 'Start' : 'via ' . h($hop['via']) ?>
            <?php if (!empty($hop['ip'])): ?> · <?= h($hop['ip']) ?><?php endif; ?>
            <?php if (isset($hop['time'])): ?> · <?= number_format($hop['time'] * 1000) ?> ms<?php endif; ?>
          </div>
          <?php if (!empty($hop['raw_next'])): ?>
            <div class="meta">→ <?= h($hop['next_label']) ?>: <code><?= h($hop['raw_next']) ?></code></div>
          <?php endif; ?>
          <?php if (isset($hop['error'])): ?>
            <div class="err"><?= h($hop['error']) ?></div>
          <?php endif; ?>
        </div>
      </li>
    <?php endforeach; ?>
    </ol>
  </div>
  <p class="summary"><?= count($hops) ?> request<?= count($hops) === 1 ? '' : 's' ?>,
     <?= max(0, count($hops) - 1) ?> redirect<?= count($hops) - 1 === 1 ? '' : 's' ?>,
     <?= number_format($totalTime * 1000) ?> ms total</p>

  <?php if ($error): ?>
    <div class="card notice"><?= h($error) ?></div>
  <?php endif; ?>
<?php endif; ?>
</main>
<script>
  // Breakdown: hovering (or keyboard-focusing) a piece highlights it and all earlier pieces.
  (function () {
    var bd = document.getElementById('breakdown');
    if (!bd) return;
    var els = bd.querySelectorAll('a.crumb, a.qp, .sep, .delim');   // document order
    var step = 0;
    els.forEach(function (el) {
      // a separator belongs to the piece that follows it; each link ends a step
      el.dataset.step = el.tagName === 'A' ? step++ : step;
    });
    function light(upTo) {
      els.forEach(function (el) {
        var s = +el.dataset.step;
        el.classList.toggle('lit', upTo !== null && s <= upTo);
        el.classList.toggle('cur', upTo !== null && s === upTo && el.tagName === 'A');
      });
    }
    bd.querySelectorAll('a.crumb, a.qp').forEach(function (a) {
      var s = +a.dataset.step;
      a.addEventListener('mouseenter', function () { light(s); });
      a.addEventListener('focus', function () { light(s); });
      a.addEventListener('mouseleave', function () { light(null); });
      a.addEventListener('blur', function () { light(null); });
    });
  })();

  (function () {
    var btn = document.getElementById('copy');
    if (!btn) return;
    btn.addEventListener('click', function () {
      var ta = document.getElementById('raw'), tip = document.getElementById('copied');
      var done = function () { tip.classList.add('show'); setTimeout(function () { tip.classList.remove('show'); }, 1500); };
      if (navigator.clipboard && window.isSecureContext) {
        navigator.clipboard.writeText(ta.value).then(done);
      } else {
        ta.select(); document.execCommand('copy'); done();
      }
    });
  })();
</script>
</body>
</html>
