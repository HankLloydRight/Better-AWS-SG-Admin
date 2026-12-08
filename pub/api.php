<?php
// JSON API for the security-group admin. The code lives outside the web root
// in /home/aws/sg-admin; this file only routes requests.
declare(strict_types=1);

require '/home/aws/sg-admin/lib/bootstrap.php';

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');

function reply(array $data, int $status = 200): never
{
    http_response_code($status);
    echo json_encode($data, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
    exit;
}

function who(): array
{
    return [
        'ip' => $_SERVER['REMOTE_ADDR'] ?? '',
        'email' => $_SERVER['HTTP_CF_ACCESS_AUTHENTICATED_USER_EMAIL'] ?? null,
    ];
}

try {
    $action = (string)($_GET['a'] ?? '');
    $method = $_SERVER['REQUEST_METHOD'] ?? 'GET';

    if ($method === 'POST') {
        // Cross-site request forgery guard: a page on another site cannot send
        // this header or a JSON body without a CORS preflight, which we never
        // allow. Browsers also say where the request came from.
        $site = $_SERVER['HTTP_SEC_FETCH_SITE'] ?? 'same-origin';
        if (($_SERVER['HTTP_X_SG_ADMIN'] ?? '') !== '1'
            || !str_starts_with($_SERVER['CONTENT_TYPE'] ?? '', 'application/json')
            || !in_array($site, ['same-origin', 'none'], true)) {
            reply(['error' => 'Refused: request did not come from this site.'], 403);
        }
        $body = json_decode(file_get_contents('php://input', length: 1_000_000) ?: '', true);
        if (!is_array($body)) {
            reply(['error' => 'Bad JSON.'], 400);
        }
    } elseif ($method !== 'GET') {
        reply(['error' => 'Method not allowed.'], 405);
    }

    $cfg = App::config();
    switch ("$method $action") {
        case 'GET whoami':
            reply([
                'who' => who(),
                'serverIp' => $_SERVER['SERVER_ADDR'] ?? null,
                'regions' => $cfg['regions'],
                'labels' => $cfg['labels'],
                'cloudflare' => $cfg['cloudflare'],
                'sensitivePorts' => $cfg['sensitive_ports'],
                'expiryHours' => RuleChanges::EXPIRY_HOURS,
                'expiryTag' => $cfg['expiry_tag'],
            ]);

        case 'GET identity':
            $id = App::sts()->getCallerIdentity();
            reply(['account' => $id['Account'], 'arn' => $id['Arn']]);

        case 'GET inventory':
            reply(Inventory::load((string)($_GET['region'] ?? '')));

        case 'POST apply':
            $res = RuleChanges::apply($body, who());
            reply($res, $res['ok'] ? 200 : 502);

        case 'GET log':
            reply(['entries' => ChangeLog::recent()]);

        default:
            reply(['error' => 'Unknown action.'], 404);
    }
} catch (UserError $e) {
    reply(['error' => $e->getMessage()] + $e->extra, $e->status);
} catch (Throwable $e) {
    error_log('sg-admin: ' . $e);
    reply(['error' => aws_message($e)], 502);
}
