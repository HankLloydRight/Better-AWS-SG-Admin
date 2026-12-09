<?php
// Passkey tests with a software authenticator: php auth_test.php <sg-admin dir>
declare(strict_types=1);
$dir = sys_get_temp_dir() . '/sg-auth-test-' . getmypid();
mkdir($dir, 0700);
putenv("SG_ADMIN_DATA=$dir");
require $argv[1] . '/lib/bootstrap.php';

$fails = 0;
function check(string $name, bool $ok): void { global $fails; echo ($ok ? 'PASS ' : 'FAIL ') . "$name\n"; $fails += $ok ? 0 : 1; }
function err(callable $f): ?UserError { try { $f(); } catch (UserError $e) { return $e; } return null; }

$rp = Auth::rpId();
$origin = "https://$rp";

// ---- a minimal CBOR encoder and a P-256 authenticator
function cbor($v): string
{
    $head = function (int $major, int $n): string {
        if ($n < 24) return chr($major << 5 | $n);
        if ($n < 256) return chr($major << 5 | 24) . chr($n);
        return chr($major << 5 | 25) . pack('n', $n);
    };
    if (is_int($v)) return $v >= 0 ? $head(0, $v) : $head(1, -1 - $v);
    if ($v instanceof Bytes) return $head(2, strlen($v->b)) . $v->b;
    if (is_string($v)) return $head(3, strlen($v)) . $v;
    if (is_array($v)) {
        $o = $head(5, count($v));
        foreach ($v as $k => $x) $o .= cbor($k) . cbor($x);
        return $o;
    }
    throw new LogicException('cbor');
}
final class Bytes { public function __construct(public string $b) {} }

final class FakeKey
{
    public $key;
    public string $id;
    public int $count = 0;
    public function __construct()
    {
        $this->key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
        $this->id = random_bytes(16);
    }
    private function authData(string $rp, int $flags, bool $withCred): string
    {
        $d = hash('sha256', $rp, true) . chr($flags) . pack('N', $this->count);
        if ($withCred) {
            $ec = openssl_pkey_get_details($this->key)['ec'];
            $cose = cbor([1 => 2, 3 => -7, -1 => 1, -2 => new Bytes(str_pad($ec['x'], 32, "\0", STR_PAD_LEFT)), -3 => new Bytes(str_pad($ec['y'], 32, "\0", STR_PAD_LEFT))]);
            $d .= str_repeat("\0", 16) . pack('n', strlen($this->id)) . $this->id . $cose;
        }
        return $d;
    }
    public function create(array $opts, string $origin, int $flags = 0x45): array
    {
        $cd = json_encode(['type' => 'webauthn.create', 'challenge' => $opts['publicKey']->challenge->jsonSerialize(), 'origin' => $origin]);
        $att = cbor(['fmt' => 'none', 'attStmt' => [], 'authData' => new Bytes($this->authData($opts['publicKey']->rp->id, $flags, true))]);
        return ['challengeId' => $opts['challengeId'], 'clientDataJSON' => Auth::b64e($cd), 'attestationObject' => Auth::b64e($att)];
    }
    public function get(array $opts, string $origin, string $rp, int $flags = 0x05, ?string $challenge = null): array
    {
        $this->count++;
        $cd = json_encode(['type' => 'webauthn.get', 'challenge' => $challenge ?? $opts['publicKey']->challenge->jsonSerialize(), 'origin' => $origin]);
        $ad = $this->authData($rp, $flags, false);
        openssl_sign($ad . hash('sha256', $cd, true), $sig, $this->key, OPENSSL_ALGO_SHA256);
        return ['challengeId' => $opts['challengeId'], 'id' => Auth::b64e($this->id), 'clientDataJSON' => Auth::b64e($cd), 'authenticatorData' => Auth::b64e($ad), 'signature' => Auth::b64e($sig)];
    }
}

// ---- no passkeys yet
check('starts signed out', Auth::status() === ['signedIn' => false, 'name' => null, 'expires' => null, 'hasPasskeys' => false]);
check('require -> 401 auth', ($e = err(fn() => Auth::require())) && $e->status === 401 && $e->extra['auth'] === true);
check('login with no passkeys refused', err(fn() => Auth::loginOptions())?->extra['noPasskeys'] === true);
check('enroll without token refused', err(fn() => Auth::enrollOptions(['token' => 'nope']))?->status === 403);

// ---- enrolment
$k = new FakeKey();
$token = Auth::newEnrollToken('Test key');
$o = Auth::enrollOptions(['token' => $token]);
check('create options', $o['name'] === 'Test key' && $o['publicKey']->rp->id === $rp && $o['publicKey']->attestation === 'none'
    && $o['publicKey']->authenticatorSelection->userVerification === 'required' && $o['publicKey']->authenticatorSelection->residentKey === 'required');
check('wrong-origin create refused', str_contains((string)err(fn() => Auth::enrollFinish(['token' => $token] + $k->create($o, "https://evil$rp")))?->getMessage(), 'another site'));
$o = Auth::enrollOptions(['token' => $token]);
check('create without user verification refused', str_contains((string)err(fn() => Auth::enrollFinish(['token' => $token] + $k->create($o, $origin, 0x41)))?->getMessage(), 'confirm it was you'));
$o = Auth::enrollOptions(['token' => $token]);
check('challenge from another token refused', err(fn() => Auth::enrollFinish(['token' => Auth::newEnrollToken('x')] + $k->create($o, $origin)))?->status === 403);
$o = Auth::enrollOptions(['token' => $token]);
$res = Auth::enrollFinish(['token' => $token] + $k->create($o, $origin));
check('enrolled and signed in', $res['name'] === 'Test key' && Auth::status()['signedIn'] === true && Auth::require()['name'] === 'Test key');
check('session ~24h', abs($res['expires'] - time() - 86400) < 5);
check('token is single use', err(fn() => Auth::enrollOptions(['token' => $token]))?->status === 403);
$o2 = Auth::enrollOptions(['token' => Auth::newEnrollToken('Second')]);
check('existing passkey excluded on next enrolment', count($o2['publicKey']->excludeCredentials) === 1);

// ---- sign out, sign in
$first = $_COOKIE[Auth::COOKIE];
Auth::logout();
check('signed out', Auth::current() === null);
$_COOKIE[Auth::COOKIE] = $first;
check('old cookie dead after sign-out', Auth::current() === null);
unset($_COOKIE[Auth::COOKIE]);

$o = Auth::loginOptions();
check('get options list the passkey + require UV', count($o['publicKey']->allowCredentials) === 1 && $o['publicKey']->userVerification === 'required');
$r = $k->get($o, $origin, $rp);
check('sign in', Auth::loginFinish($r)['name'] === 'Test key' && Auth::current() !== null);
unset($_COOKIE[Auth::COOKIE]);
check('replayed response refused (challenge used up)', err(fn() => Auth::loginFinish($r))?->status === 401);

$o = Auth::loginOptions();
check('wrong origin refused', str_contains((string)err(fn() => Auth::loginFinish($k->get($o, "https://sg.example.org", $rp)))?->getMessage(), 'another site'));
$o = Auth::loginOptions();
check('wrong rp id refused', err(fn() => Auth::loginFinish($k->get($o, $origin, 'example.org')))?->status === 401);
$o = Auth::loginOptions();
check('no user verification refused', str_contains((string)err(fn() => Auth::loginFinish($k->get($o, $origin, $rp, 0x01)))?->getMessage(), 'confirm it was you'));
$o = Auth::loginOptions();
check('wrong challenge refused', err(fn() => Auth::loginFinish($k->get($o, $origin, $rp, 0x05, Auth::b64e(random_bytes(32)))))?->status === 401);
$o = Auth::loginOptions();
$bad = $k->get($o, $origin, $rp);
$bad['signature'] = (new FakeKey())->get($o, $origin, $rp)['signature'];
check('bad signature refused', err(fn() => Auth::loginFinish($bad))?->status === 401);
$o = Auth::loginOptions();
$stranger = new FakeKey();
check('unknown passkey refused', str_contains((string)err(fn() => Auth::loginFinish($stranger->get($o, $origin, $rp)))?->getMessage(), 'not registered'));
$o = Auth::loginOptions();
$k->count = 0; // a clone would reuse old counter values
check('counter going backwards refused', str_contains((string)err(fn() => Auth::loginFinish($k->get($o, $origin, $rp)))?->getMessage(), 'counter'));
$k->count = 100;
$o = Auth::loginOptions();
Auth::loginFinish($k->get($o, $origin, $rp));
check('sign in again', Auth::current() !== null);
check('junk input refused cleanly', err(fn() => Auth::loginFinish(['id' => '<x>']))?->getMessage() === 'Bad passkey id.');

// ---- expiry, revoke, sign out everywhere
$state = json_decode(file_get_contents("$dir/auth.json"), true);
foreach ($state['sessions'] as &$sess) { $sess['expires'] = time() - 1; }
unset($sess);
file_put_contents("$dir/auth.json", json_encode($state));
check('expired session refused', Auth::current() === null);
$o = Auth::loginOptions();
Auth::loginFinish($k->get($o, $origin, $rp));
check('signoutall', Auth::signOutAll() === 1 && Auth::current() === null);
$o = Auth::loginOptions();
Auth::loginFinish($k->get($o, $origin, $rp));
$list = Auth::passkeys();
check('list', count($list) === 1 && $list[0]['sessions'] === 1 && $list[0]['name'] === 'Test key');
check('revoke needs 6 chars', err(fn() => Auth::revoke('ab')) !== null);
check('revoke', Auth::revoke(substr($list[0]['id'], 0, 8)) === ['Test key'] && Auth::current() === null && Auth::status()['hasPasskeys'] === false);
check('state file private', (fileperms("$dir/auth.json") & 0777) === 0600);
check('events logged', count(file("$dir/auth.jsonl")) >= 10 && str_contains(file_get_contents("$dir/auth.jsonl"), '"sign-in-failed"'));
check('no secrets in state', !str_contains(file_get_contents("$dir/auth.json"), $token));

array_map('unlink', glob("$dir/*"));
rmdir($dir);
echo $fails ? "$fails FAILED\n" : "all passed\n";
exit($fails ? 1 : 0);
