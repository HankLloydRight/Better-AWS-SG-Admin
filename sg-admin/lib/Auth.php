<?php
// Passkey sign-in. Passkeys are added only from the server's command line
// (bin/passkey.php), never from the web. A sign-in lasts session_hours (24 by
// default) from the moment it happens, however active you are.
//
// State lives in data_dir/auth.json (owner sgadmin, mode 600):
//   userId      random id that every passkey of this install is created under
//   passkeys    credential id (base64url) => name, PEM public key, counter, dates
//   sessions    sha256(cookie token) => passkey id, created, expires, ip
//   challenges  one-time sign-in / enrolment challenges, a few minutes each
//   enroll      sha256(one-time enrolment token) => name, expires
// Events (sign-in, failure, enrolment, revocation) go to data_dir/auth.jsonl.
declare(strict_types=1);

use lbuchs\WebAuthn\WebAuthn;
use lbuchs\WebAuthn\WebAuthnException;
use lbuchs\WebAuthn\Binary\ByteBuffer;

final class Auth
{
    public const COOKIE = '__Host-sg-session';
    private const CHALLENGE_SECONDS = 180;
    private const MAX_CHALLENGES = 50;

    // ---------------------------------------------------------------- state

    private static function dir(): string
    {
        return App::config()['data_dir'];
    }

    private static function read(): array
    {
        $path = self::dir() . '/auth.json';
        $s = is_file($path) ? json_decode((string)file_get_contents($path), true) : null;
        return is_array($s) ? $s : [];
    }

    /**
     * Read-modify-write auth.json under an exclusive lock. The new state is
     * written to a temporary file and renamed into place, so readers without
     * the lock always see a whole file. Nothing is written if $fn throws.
     */
    private static function update(callable $fn): mixed
    {
        $path = self::dir() . '/auth.json';
        $old = umask(077);
        try {
            $lock = fopen("$path.lock", 'c');
            if (!$lock) {
                throw new RuntimeException("Cannot open $path.lock");
            }
            flock($lock, LOCK_EX);
            $state = self::read() + ['userId' => self::b64e(random_bytes(16)), 'passkeys' => [], 'sessions' => [], 'challenges' => [], 'enroll' => []];
            self::prune($state);
            $result = $fn($state);
            $tmp = "$path." . bin2hex(random_bytes(4));
            if (file_put_contents($tmp, json_encode($state, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES)) === false || !rename($tmp, $path)) {
                @unlink($tmp);
                throw new RuntimeException("Cannot write $path");
            }
            return $result;
        } finally {
            umask($old);
            if (!empty($lock)) {
                flock($lock, LOCK_UN);
                fclose($lock);
            }
        }
    }

    private static function prune(array &$s): void
    {
        $now = time();
        foreach (['sessions', 'challenges', 'enroll'] as $k) {
            $s[$k] = array_filter($s[$k], fn($v) => ($v['expires'] ?? 0) > $now);
        }
        // Sessions of a revoked passkey end with it.
        $s['sessions'] = array_filter($s['sessions'], fn($v) => isset($s['passkeys'][$v['cred']]));
        if (count($s['challenges']) > self::MAX_CHALLENGES) {
            uasort($s['challenges'], fn($a, $b) => $b['expires'] <=> $a['expires']);
            $s['challenges'] = array_slice($s['challenges'], 0, self::MAX_CHALLENGES, true);
        }
    }

    public static function event(string $what, array $data = []): void
    {
        $line = json_encode(['at' => gmdate('c'), 'event' => $what, 'ip' => $_SERVER['REMOTE_ADDR'] ?? 'cli'] + $data, JSON_UNESCAPED_SLASHES);
        @file_put_contents(self::dir() . '/auth.jsonl', $line . "\n", FILE_APPEND | LOCK_EX);
    }

    // ---------------------------------------------------------------- helpers

    public static function b64e(string $bin): string
    {
        return rtrim(strtr(base64_encode($bin), '+/', '-_'), '=');
    }

    public static function b64d(mixed $s, string $what = 'value'): string
    {
        if (!is_string($s) || $s === '' || !preg_match('/^[A-Za-z0-9_-]+$/', $s)) {
            throw new UserError("Bad $what.");
        }
        $bin = base64_decode(strtr($s, '-_', '+/'), true);
        if ($bin === false) {
            throw new UserError("Bad $what.");
        }
        return $bin;
    }

    private static function hash(string $token): string
    {
        return hash('sha256', $token);
    }

    public static function rpId(): string
    {
        $id = App::config()['passkey_rp_id'] ?? '';
        if (!is_string($id) || $id === '') {
            throw new UserError('passkey_rp_id is not set in config.php.', 500);
        }
        return $id;
    }

    private static function sessionSeconds(): int
    {
        return (int)round(3600 * (float)(App::config()['session_hours'] ?? 24));
    }

    private static function requireUv(): bool
    {
        return (bool)(App::config()['passkey_require_uv'] ?? true);
    }

    private static function webauthn(): WebAuthn
    {
        return new WebAuthn('SG Admin', self::rpId(), null, true);
    }

    /**
     * The library compares the origin to the RP ID as a suffix only, so check
     * the exact origin here first, and the type while at it.
     */
    private static function checkClientData(string $clientDataJSON, string $type): void
    {
        $cd = json_decode($clientDataJSON, true);
        if (!is_array($cd) || ($cd['type'] ?? '') !== $type) {
            throw new UserError('Passkey response was not for this request.', 401);
        }
        if (($cd['origin'] ?? '') !== 'https://' . self::rpId()) {
            throw new UserError('Passkey response came from another site.', 401);
        }
    }

    private static function newChallenge(array &$s, ByteBuffer $challenge, string $purpose, array $extra = []): string
    {
        $id = self::b64e(random_bytes(16));
        $s['challenges'][$id] = ['challenge' => self::b64e($challenge->getBinaryString()), 'purpose' => $purpose, 'expires' => time() + self::CHALLENGE_SECONDS] + $extra;
        return $id;
    }

    /** Takes (and so uses up) a challenge; null when missing, expired or for something else. */
    private static function takeChallenge(array &$s, mixed $id, string $purpose): ?array
    {
        if (!is_string($id) || !isset($s['challenges'][$id]) || $s['challenges'][$id]['purpose'] !== $purpose) {
            return null;
        }
        $c = $s['challenges'][$id];
        unset($s['challenges'][$id]);
        return $c;
    }

    private static function issueSession(array &$s, string $credId): array
    {
        $token = self::b64e(random_bytes(32));
        $expires = time() + self::sessionSeconds();
        $s['sessions'][self::hash($token)] = ['cred' => $credId, 'created' => time(), 'expires' => $expires, 'ip' => $_SERVER['REMOTE_ADDR'] ?? ''];
        self::setCookie($token, $expires);
        return ['expires' => $expires, 'name' => $s['passkeys'][$credId]['name']];
    }

    private static function setCookie(string $value, int $expires): void
    {
        $_COOKIE[self::COOKIE] = $value; // the rest of this request sees it too
        if (PHP_SAPI !== 'cli' && !headers_sent()) {
            setcookie(self::COOKIE, $value, ['expires' => $expires, 'path' => '/', 'secure' => true, 'httponly' => true, 'samesite' => 'Strict']);
        }
    }

    // ---------------------------------------------------------------- sessions

    /** The signed-in session for this request, or null. */
    public static function current(): ?array
    {
        $token = $_COOKIE[self::COOKIE] ?? '';
        if (!is_string($token) || strlen($token) < 40) {
            return null;
        }
        $s = self::read();
        $sess = $s['sessions'][self::hash($token)] ?? null;
        if (!$sess || $sess['expires'] <= time() || !isset($s['passkeys'][$sess['cred']])) {
            return null;
        }
        return $sess + ['name' => $s['passkeys'][$sess['cred']]['name']];
    }

    /** The session, or a 401 the page answers by asking for the passkey. */
    public static function require(): array
    {
        return self::current() ?? throw new UserError('Please sign in with your passkey.', 401, ['auth' => true]);
    }

    public static function status(): array
    {
        $sess = self::current();
        return [
            'signedIn' => (bool)$sess,
            'name' => $sess['name'] ?? null,
            'expires' => $sess['expires'] ?? null,
            'hasPasskeys' => !empty(self::read()['passkeys']),
        ];
    }

    public static function logout(): void
    {
        $token = $_COOKIE[self::COOKIE] ?? '';
        if (is_string($token) && $token !== '') {
            self::update(function (array &$s) use ($token) {
                unset($s['sessions'][self::hash($token)]);
            });
        }
        self::setCookie('', 1);
        unset($_COOKIE[self::COOKIE]);
        self::event('sign-out');
    }

    // ---------------------------------------------------------------- sign in

    public static function loginOptions(): array
    {
        $wa = self::webauthn();
        return self::update(function (array &$s) use ($wa) {
            if (!$s['passkeys']) {
                throw new UserError('No passkey is set up yet.', 409, ['noPasskeys' => true]);
            }
            $ids = array_map(fn($id) => self::b64d($id), array_keys($s['passkeys']));
            $args = $wa->getGetArgs($ids, 120, requireUserVerification: self::requireUv());
            return ['challengeId' => self::newChallenge($s, $wa->getChallenge(), 'login'), 'publicKey' => $args->publicKey];
        });
    }

    public static function loginFinish(array $b): array
    {
        try {
            $credId = self::b64e(self::b64d($b['id'] ?? null, 'passkey id'));
            $clientData = self::b64d($b['clientDataJSON'] ?? null, 'response');
            $authData = self::b64d($b['authenticatorData'] ?? null, 'response');
            $sig = self::b64d($b['signature'] ?? null, 'signature');
            $wa = self::webauthn();
            return self::update(function (array &$s) use ($b, $credId, $clientData, $authData, $sig, $wa) {
                $c = self::takeChallenge($s, $b['challengeId'] ?? null, 'login');
                if (!$c) {
                    throw new UserError('The sign-in request expired. Try again.', 401);
                }
                $pk = $s['passkeys'][$credId] ?? null;
                if (!$pk) {
                    throw new UserError('That passkey is not registered here (it may have been revoked).', 401);
                }
                self::checkClientData($clientData, 'webauthn.get');
                try {
                    $wa->processGet($clientData, $authData, $sig, $pk['publicKey'], self::b64d($c['challenge']), $pk['counter'] ?: null, self::requireUv());
                } catch (WebAuthnException $e) {
                    throw new UserError(self::explain($e), 401);
                }
                $s['passkeys'][$credId]['counter'] = $wa->getSignatureCounter() ?? 0;
                $s['passkeys'][$credId]['lastUsed'] = gmdate('c');
                $s['passkeys'][$credId]['lastIp'] = $_SERVER['REMOTE_ADDR'] ?? '';
                $res = self::issueSession($s, $credId);
                self::event('sign-in', ['passkey' => $res['name']]);
                return $res;
            });
        } catch (UserError $e) {
            self::event('sign-in-failed', ['reason' => $e->getMessage()]);
            throw $e;
        }
    }

    private static function explain(WebAuthnException $e): string
    {
        return match ($e->getCode()) {
            WebAuthnException::USER_VERIFICATED => 'Your password manager did not confirm it was you (user verification). Unlock it and try again.',
            WebAuthnException::SIGNATURE_COUNTER => 'Passkey refused: its use counter went backwards, which can mean it was copied.',
            default => 'Passkey check failed: ' . $e->getMessage(),
        };
    }

    // ---------------------------------------------------------------- enrolment

    /** Command line only: a one-time enrolment token, valid for $minutes. */
    public static function newEnrollToken(string $name, int $minutes = 10): string
    {
        $token = self::b64e(random_bytes(24));
        self::update(function (array &$s) use ($token, $name, $minutes) {
            $s['enroll'][self::hash($token)] = ['name' => $name, 'expires' => time() + 60 * $minutes];
        });
        self::event('enroll-link', ['name' => $name]);
        return $token;
    }

    public static function enrollOptions(array $b): array
    {
        $token = $b['token'] ?? null;
        $wa = self::webauthn();
        return self::update(function (array &$s) use ($token, $wa) {
            $e = is_string($token) ? ($s['enroll'][self::hash($token)] ?? null) : null;
            if (!$e) {
                throw new UserError('This set-up link is used up or expired. Make a new one on the server.', 403);
            }
            $exclude = array_map(fn($id) => self::b64d($id), array_keys($s['passkeys']));
            $args = $wa->getCreateArgs(self::b64d($s['userId']), 'sg-admin', 'SG Admin (' . self::rpId() . ')', 120, true, self::requireUv(), null, $exclude);
            $args->publicKey->attestation = 'none'; // only the public key is needed
            unset($args->publicKey->extensions);
            return [
                'challengeId' => self::newChallenge($s, $wa->getChallenge(), 'enroll', ['token' => self::hash($token)]),
                'name' => $e['name'],
                'publicKey' => $args->publicKey,
            ];
        });
    }

    public static function enrollFinish(array $b): array
    {
        $token = $b['token'] ?? null;
        $clientData = self::b64d($b['clientDataJSON'] ?? null, 'response');
        $attestation = self::b64d($b['attestationObject'] ?? null, 'response');
        $wa = self::webauthn();
        return self::update(function (array &$s) use ($b, $token, $clientData, $attestation, $wa) {
            $c = self::takeChallenge($s, $b['challengeId'] ?? null, 'enroll');
            $th = is_string($token) ? self::hash($token) : '';
            if (!$c || $c['token'] !== $th || !isset($s['enroll'][$th])) {
                throw new UserError('This set-up link is used up or expired. Make a new one on the server.', 403);
            }
            self::checkClientData($clientData, 'webauthn.create');
            try {
                $d = $wa->processCreate($clientData, $attestation, self::b64d($c['challenge']), self::requireUv(), true, false);
            } catch (WebAuthnException $e) {
                throw new UserError(self::explain($e), 400);
            }
            $credId = self::b64e($d->credentialId);
            if (isset($s['passkeys'][$credId])) {
                throw new UserError('That passkey is already registered.', 409);
            }
            $name = $s['enroll'][$th]['name'];
            unset($s['enroll'][$th]);
            $s['passkeys'][$credId] = [
                'name' => $name,
                'publicKey' => $d->credentialPublicKey,
                'counter' => $d->signatureCounter ?? 0,
                'created' => gmdate('c'),
                'lastUsed' => gmdate('c'),
                'lastIp' => $_SERVER['REMOTE_ADDR'] ?? '',
            ];
            self::event('enrolled', ['passkey' => $name, 'id' => substr($credId, 0, 12)]);
            return self::issueSession($s, $credId);
        });
    }

    // ---------------------------------------------------------------- command line

    public static function passkeys(): array
    {
        $s = self::read();
        $out = [];
        foreach ($s['passkeys'] ?? [] as $id => $p) {
            $out[] = ['id' => $id, 'name' => $p['name'], 'created' => $p['created'], 'lastUsed' => $p['lastUsed'] ?? null, 'lastIp' => $p['lastIp'] ?? null,
                'sessions' => count(array_filter($s['sessions'] ?? [], fn($x) => $x['cred'] === $id && $x['expires'] > time()))];
        }
        return $out;
    }

    /** Removes the passkey whose id starts with $prefix (at least 6 characters). */
    public static function revoke(string $prefix): array
    {
        if (strlen($prefix) < 6) {
            throw new UserError('Give at least 6 characters of the id.');
        }
        $gone = self::update(function (array &$s) use ($prefix) {
            $hit = array_filter(array_keys($s['passkeys']), fn($id) => str_starts_with($id, $prefix));
            if (count($hit) > 1) {
                throw new UserError('More than one passkey matches; give more of the id.');
            }
            $names = [];
            foreach ($hit as $id) {
                $names[] = $s['passkeys'][$id]['name'];
                unset($s['passkeys'][$id]);
            }
            self::prune($s);
            return $names;
        });
        foreach ($gone as $n) {
            self::event('revoked', ['passkey' => $n]);
        }
        return $gone;
    }

    public static function signOutAll(): int
    {
        $n = self::update(function (array &$s) {
            $n = count($s['sessions']);
            $s['sessions'] = [];
            return $n;
        });
        self::event('sign-out-all', ['sessions' => $n]);
        return $n;
    }
}
