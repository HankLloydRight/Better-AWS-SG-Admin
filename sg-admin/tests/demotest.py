# Tests the demo's fake backend together with the real model code, in QuickJS.
#   python3 demotest.py <repo root>      (needs the quickjs pip package)
import re, sys, json, pathlib, quickjs
root = pathlib.Path(sys.argv[1])

def module(path, name):
    """Wraps an ES module as a function scope; imports become lookups."""
    src = (root / path).read_text()
    out = []
    for m in re.finditer(r"^import\s*\{([^}]*)\}\s*from\s*'([^']+)';\s*$", src, flags=re.M):
        dep = pathlib.Path(m.group(2)).stem.replace('-', '_')
        out.append('const {%s} = M_%s;' % (m.group(1), dep))
    src = re.sub(r"^import\s*\{[^}]*\}\s*from\s*'[^']+';\s*$", '', src, flags=re.M)
    names = re.findall(r'^export\s+(?:async\s+)?(?:function|const|class)\s+(\w+)', src, flags=re.M)
    src = re.sub(r'^export\s+', '', src, flags=re.M)
    return 'const M_%s = (function () {\n%s\n%s\nreturn {%s};\n})();\n' % (name, '\n'.join(out), src, ', '.join(names))

js = 'const store = {}; const localStorage = { getItem: (k) => store[k] ?? null, setItem: (k, v) => { store[k] = String(v); }, removeItem: (k) => { delete store[k]; } };\n'
js += module('pub/cidr.js', 'cidr') + module('pub/model.js', 'model') + module('demo/data.js', 'data') + module('demo/mock-api.js', 'mock_api')
js += r'''
const { handle, parseRule, cidrText, describe, reset } = M_mock_api;
const { indexRegion } = M_model;
const { parseCidr } = M_cidr;
const fails = [];
const ok = (name, c) => { if (!c) fails.push(name); };
const err = (f) => { try { f(); } catch (e) { return e; } return null; };

const me = handle('GET whoami', {});
const ctx = { myIp: me.who.ip, serverIp: me.serverIp, labels: me.labels, cloudflare: me.cloudflare, sensitivePorts: me.sensitivePorts };
ok('signed in', handle('GET auth-status', {}).signedIn === true);

const ix = {};
for (const r of Object.keys(me.regions)) ix[r] = indexRegion(handle('GET inventory', { region: r }), ctx);
const allWarn = Object.values(ix).flatMap((x) => x.warnings);
const has = (re) => allWarn.some((w) => re.test(w.text));
ok('groups in every region', Object.values(ix).every((x) => x.raw.groups.length >= 3));
ok('MySQL to world flagged', has(/MySQL \(3306\)/));
ok('RDP to world flagged', has(/RDP/));
ok('unused group flagged', allWarn.some((w) => /legacy-ftp|staging-test/.test(JSON.stringify(ix['us-east-1'].groups.get(w.groupId) || ix['us-east-2'].groups.get(w.groupId) || {}))));
ok('this server found', ix['us-west-2'].resources.some((r) => r.thisServer && r.name === 'sg-admin'));
ok('no unknown references', Object.values(ix).every((x) => x.raw.rules.every((r) => !r.refGroup || x.groups.has(r.refGroup))));
ok('ids look real', Object.values(ix).every((x) => x.raw.rules.every((r) => /^sgr-[0-9a-f]{17}$/.test(r.id) && /^[0-9a-f]{16}$/.test(r.fp))));
const bastion = ix['us-east-1'].raw.groups.find((g) => g.name === 'bastion');
const bRules = ix['us-east-1'].raw.rules.filter((r) => r.groupId === bastion.id);
ok('expiring rule present', bRules.some((r) => r.expires && Date.parse(r.expires) > Date.now()));

// Only documentation / private / Cloudflare addresses anywhere in the data.
const allowed = ['192.0.2.0/24', '198.51.100.0/24', '203.0.113.0/24', '2001:db8::/32', '10.0.0.0/8', '172.16.0.0/12', '0.0.0.0/0', '::/0', ...me.cloudflare].map(parseCidr);
const { contains } = M_cidr;
const txt = JSON.stringify(Object.values(ix).map((x) => x.raw));
const addrs = [...txt.matchAll(/\b\d{1,3}(?:\.\d{1,3}){3}(?:\/\d+)?/g)].map((m) => m[0]);
const bad = addrs.filter((a) => !allowed.some((n) => contains(n, parseCidr(a.includes('/') ? a : a + '/32'))));
ok('only reserved addresses: ' + bad.join(','), bad.length === 0);

// Apply: add with expiry, modify, remove.
const base = bRules.map((r) => ({ id: r.id, fp: r.fp }));
const office = bRules.find((r) => r.description === 'Office');
const vpn = bRules.find((r) => r.description === 'VPN');
const res = handle('POST apply', {}, { region: 'us-east-1', groupId: bastion.id, base,
  add: [{ egress: false, proto: 'tcp', from: 443, to: 443, target: '203.0.113.99/24', description: 'test', expiresHours: 2 }],
  modify: [{ id: office.id, egress: false, proto: 'tcp', from: 2222, to: 2222, target: '203.0.113.10/32', description: 'Office alt port' }],
  remove: [vpn.id] });
ok('apply ok', res.ok && res.steps.map((s) => s.op).join() === 'add,modify,remove');
ok('cidr canonical in log', res.steps[0].rule === 'in tcp 443 from 203.0.113.0/24 (test) [expires in 2h]');
const after = handle('GET inventory', { region: 'us-east-1' }).rules.filter((r) => r.groupId === bastion.id);
ok('rules updated', after.length === bRules.length && after.some((r) => r.from === 2222) && !after.some((r) => r.id === vpn.id) && after.some((r) => r.cidr4 === '203.0.113.0/24' && r.expires));
ok('stale base -> 409', err(() => handle('POST apply', {}, { region: 'us-east-1', groupId: bastion.id, base, remove: [office.id] }))?.status === 409);
const base2 = after.map((r) => ({ id: r.id, fp: r.fp }));
const dup = err(() => handle('POST apply', {}, { region: 'us-east-1', groupId: bastion.id, base: base2,
  add: [{ egress: false, proto: 'tcp', from: 22, to: 22, target: '198.51.100.23', description: '' }] }));
ok('duplicate -> failed steps', dup?.result?.ok === false && /Duplicate/.test(dup.result.steps.slice(-1)[0].error));
const missing = err(() => handle('POST apply', {}, { region: 'us-east-1', groupId: bastion.id, base: base2,
  add: [{ egress: false, proto: 'tcp', from: 22, to: 22, target: 'sg-0123456789abcdef0', description: '' }] }));
ok('unknown group ref -> AWS error', /InvalidGroup.NotFound/.test(missing?.result?.steps.slice(-1)[0].error));
const log = handle('GET log', {}).entries;
ok('log newest first, includes failures', log[0].ok === false && log.some((e) => e.steps[0]?.op === 'add' && e.who.passkey === 'Demo user'));
ok('direction switch refused', /cannot switch/.test(err(() => handle('POST apply', {}, { region: 'us-east-1', groupId: bastion.id, base: base2, modify: [{ id: after[0].id, egress: true, proto: 'tcp', from: 1, to: 1, target: '1.2.3.4' }] }))?.message));
ok('bad region', err(() => handle('GET inventory', { region: 'eu-west-1' }))?.message === 'Unknown region: eu-west-1');

// Validation matches the PHP backend.
const msg = (r) => err(() => parseRule(r))?.message || '';
ok('bad port', msg({ proto: 'tcp', from: 10, to: 5, target: '1.2.3.4' }).startsWith('Bad port'));
ok('bad target', msg({ proto: 'tcp', from: 1, to: 1, target: 'evil; rm' }).startsWith('Not an address'));
ok('bad desc', msg({ proto: 'tcp', from: 1, to: 1, target: '1.2.3.4', description: '<script>' }).startsWith('Descriptions'));
ok('bad expiry', msg({ proto: 'tcp', from: 1, to: 1, target: '1.2.3.4', expiresHours: 5 }) === 'Bad expiry.');
ok('v6 canonical', parseRule({ proto: 'all', target: '2001:db8:0:0:1::5/64' }).cidr6 === '2001:db8::/64' && cidrText(parseCidr('2001:db8:0:1:0:0:0:1/128')) === '2001:db8:0:1::1/128');
ok('v4 host', parseRule({ proto: 'tcp', from: 22, to: 22, target: '10.1.2.3' }).cidr4 === '10.1.2.3/32');

// Expiry job and reset.
const st = JSON.parse(localStorage.getItem('sg-demo-v1'));
st.regions['us-east-1'].rules.find((r) => r.expires).expires = '2000-01-01T00:00:00Z';
localStorage.setItem('sg-demo-v1', JSON.stringify(st));
reset();
ok('reset forgets changes', !handle('GET inventory', { region: 'us-east-1' }).rules.some((r) => r.from === 2222));

JSON.stringify(fails);
'''
fails = json.loads(quickjs.Context().eval(js))
for f in fails: print('FAIL', f)
print('all passed' if not fails else f'{len(fails)} failed')
sys.exit(1 if fails else 0)
