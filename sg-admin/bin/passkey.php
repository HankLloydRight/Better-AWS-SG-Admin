<?php
// Manage the passkeys that can sign in to the web page. Run as sgadmin:
//   sudo -u sgadmin php /home/aws/sg-admin/bin/passkey.php <command>
// Commands:
//   add "<name>"      print a one-time link (10 minutes) that registers a passkey
//   list              registered passkeys
//   revoke <id>       remove a passkey (first 6+ characters of its id); its sessions end
//   signout           end every signed-in session
//   log [n]           last n sign-in events (default 20)
declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    exit(1);
}
require __DIR__ . '/../lib/bootstrap.php';

function out(string $s): void { fwrite(STDOUT, $s . "\n"); }

$cmd = $argv[1] ?? '';
try {
    switch ($cmd) {
        case 'add':
            $name = trim($argv[2] ?? '');
            if ($name === '' || mb_strlen($name) > 60 || preg_match('/[\x00-\x1f]/', $name)) {
                out('Usage: passkey.php add "<name, e.g. 1Password laptop>"');
                exit(2);
            }
            $token = Auth::newEnrollToken($name);
            out("Open this link within 10 minutes, in the browser whose password manager");
            out("should hold the passkey. It works once.\n");
            out('  https://' . Auth::rpId() . '/#/enroll/' . $token);
            break;

        case 'list':
            $keys = Auth::passkeys();
            if (!$keys) {
                out('No passkeys. Add one with: passkey.php add "<name>"');
            }
            foreach ($keys as $k) {
                out(sprintf("%-14s %-24s added %s  last used %s from %s  (%d signed-in session%s)",
                    substr($k['id'], 0, 12) . '…', $k['name'], substr($k['created'], 0, 10),
                    $k['lastUsed'] ? str_replace('T', ' ', substr($k['lastUsed'], 0, 16)) : 'never',
                    $k['lastIp'] ?: '-', $k['sessions'], $k['sessions'] === 1 ? '' : 's'));
            }
            break;

        case 'revoke':
            $gone = Auth::revoke(rtrim((string)($argv[2] ?? ''), '…'));
            out($gone ? 'Removed: ' . implode(', ', $gone) : 'No passkey with that id.');
            exit($gone ? 0 : 1);

        case 'signout':
            out('Ended ' . Auth::signOutAll() . ' session(s).');
            break;

        case 'log':
            $n = max(1, (int)($argv[2] ?? 20));
            $f = App::config()['data_dir'] . '/auth.jsonl';
            $lines = is_file($f) ? file($f, FILE_IGNORE_NEW_LINES) : [];
            foreach (array_slice($lines, -$n) as $l) {
                out($l);
            }
            break;

        default:
            out(trim(implode("\n", array_map(fn($l) => substr($l, 3), array_slice(file(__FILE__, FILE_IGNORE_NEW_LINES), 1, 8)))));
            exit($cmd === '' || $cmd === 'help' ? 0 : 2);
    }
} catch (UserError $e) {
    out($e->getMessage());
    exit(1);
}
