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
js += module('pub/cidr.js', 'cidr') + module('pub/model.js', 'model') + module('pub/ec2model.js', 'ec2model') + module('demo/data.js', 'data') + module('demo/mock-api.js', 'mock_api')
js += r'''
const { handle, parseRule, cidrText, describe, reset } = M_mock_api;
const { indexRegion } = M_model;
const { indexEc2, displayName, getItem } = M_ec2model;
const { parseCidr } = M_cidr;
const fails = [];
const ok = (name, c) => { if (!c) fails.push(name); };
const err = (f) => { try { f(); } catch (e) { return e; } return null; };

const me = handle('GET whoami', {});
const ctx = { myIp: me.who.ip, serverIp: me.serverIp, labels: me.labels, cloudflare: me.cloudflare, sensitivePorts: me.sensitivePorts };
ok('signed in', handle('GET auth-status', {}).signedIn === true);

const ix = {};
for (const r of Object.keys(me.regions)) ix[r] = indexEc2(indexRegion(handle('GET inventory', { region: r }), ctx), ctx);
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

// EC2: every link points at something that exists (except the deliberate gaps).
const e1 = ix['us-east-1'];
const web1 = e1.raw.instances.find((i) => i.name === 'web-1');
ok('demo instance disks', e1.ec2.disksByInstance.get(web1.id).length === 2 && e1.ec2.disksByInstance.get(web1.id).every((d) => e1.ec2.volumes.has(d.volumeId)));
ok('demo every instance AMI known', Object.values(ix).every((x) => x.raw.instances.every((i) => x.ec2.images.has(i.imageId))));
ok('demo every key known', Object.values(ix).every((x) => x.raw.instances.every((i) => !i.keyName || x.ec2.keyByName.has(i.keyName))));
ok('demo root volume suggestion', displayName(e1, 'volume', e1.ec2.volumes.get(web1.blockDevices[0].volumeId)).text === 'web-1 root disk');
const goldSnap = e1.raw.snapshots.find((sn) => /CreateImage/.test(sn.description) && e1.ec2.imageDisks.get(sn.id)?.[0]?.image.amiName === 'web-golden-2024-11' && e1.ec2.imageDisks.get(sn.id)[0].device === '/dev/sdf');
ok('demo AMI snapshot named after AMI', goldSnap && displayName(e1, 'snapshot', goldSnap).text === 'Web golden image Nov sdf');
ok('demo has every kind of tidy-up', ['volume', 'address', 'snapshot', 'image', 'keypair', 'instance'].every((k) => Object.values(ix).some((x) => x.ec2Warnings.some((w) => w.kind === k))));
const unnamedVol = e1.raw.volumes.find((v) => !v.tags.Name && v.attachments.length);

// EC2 tag edits
const tag = (items) => handle('POST ec2-tag', {}, { region: 'us-east-1', items });
ok('tag other key refused', /Only the Name/.test(err(() => tag([{ id: unnamedVol.id, key: 'Owner', value: 'x' }]))?.message));
ok('tag stale -> 409', err(() => tag([{ id: unnamedVol.id, key: 'Name', value: 'x', expect: 'something' }]))?.status === 409);
ok('tag newline refused', /one line/.test(err(() => tag([{ id: unnamedVol.id, key: 'Name', value: 'a\nb' }]))?.message));
const tr = tag([{ id: unnamedVol.id, key: 'Name', value: 'web-1 root', expect: '', label: 'x' }, { id: e1.raw.snapshots[0].id, key: 'Description', value: 'nightly', expect: '' }]);
ok('tag ok', tr.ok && tr.steps.length === 2);
const after1 = handle('GET inventory', { region: 'us-east-1' });
ok('tag saved', after1.volumes.find((v) => v.id === unnamedVol.id).tags.Name === 'web-1 root' && after1.snapshots[0].tags.Description === 'nightly');
ok('group Name tag updates tagName', tag([{ id: e1.raw.groups[0].id, key: 'Name', value: 'Renamed', expect: e1.raw.groups[0].tags.Name || '' }]).ok
  && handle('GET inventory', { region: 'us-east-1' }).groups.find((g) => g.id === e1.raw.groups[0].id).tagName === 'Renamed');
ok('tag log entry', handle('GET log', {}).entries[0].kind === 'ec2');

// EC2 descriptions
const ownAmi = e1.raw.images.find((a) => a.mine && !a.description);
ok('describe snapshot refused', /Description tag/.test(err(() => handle('POST ec2-describe', {}, { region: 'us-east-1', id: e1.raw.snapshots[0].id, value: 'x' }))?.message));
ok('describe blank AMI', handle('POST ec2-describe', {}, { region: 'us-east-1', id: ownAmi.id, value: 'old golden' }).ok);
ok('describe again -> 409', err(() => handle('POST ec2-describe', {}, { region: 'us-east-1', id: ownAmi.id, value: 'again' }))?.status === 409);

// EC2 power
const pw = (inst, action, expectState, region = 'us-east-1') => handle('POST ec2-power', {}, { region, id: inst.id, action, expectState });
const w2 = e1.raw.instances.find((i) => i.name === 'worker-2');
ok('power stale -> 409', err(() => pw(w2, 'start', 'running'))?.status === 409);
ok('power start', pw(w2, 'start', 'stopped').state === 'pending' && handle('GET inventory', { region: 'us-east-1' }).instances.find((i) => i.id === w2.id).state === 'running');
ok('power terminate refused', /Unknown action/.test(err(() => pw(w2, 'terminate', 'running'))?.message));
const selfInst = ix['us-west-2'].raw.instances.find((i) => i.name === 'sg-admin');
ok('power stop own server refused', /runs this site/.test(err(() => pw(selfInst, 'stop', 'running', 'us-west-2'))?.message));

// Expiry job and reset.
const st = JSON.parse(localStorage.getItem('sg-demo-v2'));
st.regions['us-east-1'].rules.find((r) => r.expires).expires = '2000-01-01T00:00:00Z';
localStorage.setItem('sg-demo-v2', JSON.stringify(st));
reset();
ok('reset forgets changes', !handle('GET inventory', { region: 'us-east-1' }).rules.some((r) => r.from === 2222));

JSON.stringify(fails);
'''
fails = json.loads(quickjs.Context().eval(js))
for f in fails: print('FAIL', f)
print('all passed' if not fails else f'{len(fails)} failed')
sys.exit(1 if fails else 0)
