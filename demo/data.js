// Made-up AWS inventory for the public demo. Every address is from the ranges
// reserved for documentation (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24,
// 2001:db8::/32) or private space, and every id and account number is invented.

export const ACCOUNT = '111122223333';
export const YOU = '198.51.100.23'; // the visitor, as far as the demo is concerned
export const SERVER_PRIVATE_IP = '10.40.1.15'; // the instance that "runs this tool"

export const REGIONS = { 'us-east-1': 'Virginia', 'us-east-2': 'Ohio', 'us-west-2': 'Oregon' };

export const LABELS = {
  '203.0.113.10/32': 'Office',
  '192.0.2.0/24': 'VPN',
};

export const CLOUDFLARE = [
  '173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22',
  '141.101.64.0/18', '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20',
  '197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13',
  '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22',
  '2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32',
  '2405:8100::/32', '2a06:98c0::/29', '2c0f:f248::/32',
];

export const SENSITIVE_PORTS = {
  22: 'SSH', 3389: 'RDP', 3306: 'MySQL', 5432: 'PostgreSQL', 1433: 'SQL Server', 6379: 'Redis',
  11211: 'Memcached', 27017: 'MongoDB', 9200: 'Elasticsearch', 2375: 'Docker', 5900: 'VNC',
};

/** Stable fake hex id from a seed string, so links survive a reload. */
export function hexId(seed, len = 17) {
  let out = '';
  let h = 0x811c9dc5;
  for (let round = 0; out.length < len; round++) {
    for (const ch of `${round}:${seed}`) h = Math.imul(h ^ ch.charCodeAt(0), 0x01000193) >>> 0;
    out += h.toString(16).padStart(8, '0');
  }
  return out.slice(0, len);
}

const sg = (name) => `sg-${hexId(`sg:${name}`)}`;
const vpcId = (name) => `vpc-${hexId(`vpc:${name}`)}`;
const iid = (name) => `i-${hexId(`i:${name}`)}`;
const eniId = (name) => `eni-${hexId(`eni:${name}`)}`;
const plId = (name) => `pl-${hexId(`pl:${name}`)}`;
const volId = (name) => `vol-${hexId(`vol:${name}`)}`;
const snapId = (name) => `snap-${hexId(`snap:${name}`)}`;
const amiId = (name) => `ami-${hexId(`ami:${name}`)}`;
const eipId = (name) => `eipalloc-${hexId(`eip:${name}`)}`;
const keyId = (name) => `key-${hexId(`key:${name}`)}`;
const subnetId = (vpc) => `subnet-${hexId(`subnet:${vpc}`)}`;

// AMIs owned by Amazon and Canonical that the demo instances run from.
const PUBLIC_AMIS = {
  al2023: { amiName: 'al2023-ami-2024-10-x86_64', ownerAlias: 'amazon', platform: 'Linux/UNIX', arch: 'x86_64' },
  'al2023-arm': { amiName: 'al2023-ami-2024-10-arm64', ownerAlias: 'amazon', platform: 'Linux/UNIX', arch: 'arm64' },
  ubuntu: { amiName: 'ubuntu/images/hvm-ssd-gp3/ubuntu-noble-24.04-amd64-server-20241004', ownerAlias: null, platform: 'Linux/UNIX', arch: 'x86_64' },
};

/** Builds one region from a compact description. */
function region(name, spec, now) {
  const inv = {
    region: name, groups: [], rules: [], enis: [], instances: [], dbs: [], vpcs: [], prefixLists: [],
    volumes: [], snapshots: [], images: [], addresses: [], keyPairs: [], subnets: [], warnings: [],
  };
  const iso = (msAgo) => new Date(now - msAgo).toISOString().replace(/\.\d+Z$/, 'Z');
  const daysAgo = (d) => iso(d * 864e5);
  for (const v of spec.vpcs) {
    inv.vpcs.push({ id: vpcId(v.name), name: v.isDefault ? '' : v.name, isDefault: !!v.isDefault, cidrs: v.cidrs });
    inv.subnets.push({ id: subnetId(v.name), name: v.isDefault ? '' : `${v.name}-a`, cidr: v.cidrs[0].replace(/\.0\.0\/16$/, '.0.0/20'), az: `${name}a`, vpcId: vpcId(v.name) });
  }
  for (const k of spec.keys || []) {
    inv.keyPairs.push({ id: keyId(k.name), name: k.name, tags: {}, type: k.type || 'ed25519', fingerprint: `SHA256:${hexId(`fp:${k.name}`, 43)}`, createTime: daysAgo(k.days || 400) });
  }
  for (const p of spec.prefixLists || []) inv.prefixLists.push({ id: plId(p.name), name: p.name, family: 'IPv4' });

  let n = 0;
  for (const g of spec.groups) {
    const id = sg(g.name);
    inv.groups.push({ id, name: g.name, tagName: g.tag || '', description: g.description || '', vpcId: vpcId(g.vpc), ownerId: ACCOUNT, tags: g.tag ? { Name: g.tag } : {} });
    const rules = [...(g.in || []).map((r) => [false, ...r]), ...(g.out === undefined ? [[true, '-1', '', '0.0.0.0/0', '']] : g.out.map((r) => [true, ...r]))];
    for (const [egress, proto, ports, target, description, expiresInMin] of rules) {
      const p = String(ports);
      const [from, to] = proto === '-1' || p === '' ? [-1, -1] : p.includes('-') ? p.split('-').map(Number) : [Number(p), Number(p)];
      const t = target.startsWith('@') ? sg(target.slice(1)) : target.startsWith('pl:') ? plId(target.slice(3)) : target;
      inv.rules.push({
        id: `sgr-${hexId(`sgr:${name}:${g.name}:${n++}`)}`,
        groupId: id, egress, proto, from, to,
        cidr4: /^\d+\.\d+\.\d+\.\d+\/\d+$/.test(t) ? t : null,
        cidr6: t.includes(':') && !t.startsWith('sg-') && !t.startsWith('pl-') ? t : null,
        prefixList: t.startsWith('pl-') ? t : null,
        refGroup: t.startsWith('sg-') ? t : null,
        refOwner: t.startsWith('sg-') ? ACCOUNT : null,
        refPeering: null,
        description: description || '',
        expires: expiresInMin ? new Date(now + expiresInMin * 60e3).toISOString().replace(/\.\d+Z$/, 'Z') : null,
      });
    }
  }

  // Our own AMIs: each made from an instance, with one snapshot per disk,
  // described the way AWS describes them.
  const amiOf = {};
  for (const a of spec.amis || []) {
    const id = amiId(`${name}:${a.name}`);
    amiOf[a.name] = id;
    const when = daysAgo(a.days);
    const disks = a.disks || [{ dev: '/dev/xvda', size: 20 }];
    inv.images.push({
      id, name: a.tag || '', amiName: a.name, tags: a.tag ? { Name: a.tag } : {}, description: a.description || '', state: 'available',
      creationDate: when, arch: a.arch || 'x86_64', platform: 'Linux/UNIX', rootDevice: '/dev/xvda', public: false, ownerId: ACCOUNT,
      ownerAlias: null, mine: true, sourceInstanceId: a.from ? iid(a.from) : null, deprecationTime: null,
      blockDevices: disks.map((d) => ({ device: d.dev, snapshotId: snapId(`${name}:${a.name}:${d.dev}`), size: d.size, type: 'gp3' })),
    });
    for (const d of disks) {
      inv.snapshots.push({
        id: snapId(`${name}:${a.name}:${d.dev}`), name: '', tags: {},
        description: `Created by CreateImage(${a.from ? iid(a.from) : iid('gone')}) for ${id}`,
        volumeId: a.from ? volId(`${a.from}:${d.dev}`) : null, size: d.size, state: 'completed', progress: '100%',
        startTime: when, encrypted: true, tier: 'standard',
      });
    }
  }
  const publicAmi = (key) => {
    const id = amiId(`${name}:public:${key}`);
    if (!inv.images.some((x) => x.id === id)) {
      const p = PUBLIC_AMIS[key];
      inv.images.push({
        id, name: '', amiName: p.amiName, tags: {}, description: '', state: 'available', creationDate: daysAgo(70), arch: p.arch,
        platform: p.platform, rootDevice: '/dev/xvda', public: true, ownerId: '444455556666', ownerAlias: p.ownerAlias, mine: false,
        sourceInstanceId: null, deprecationTime: null, blockDevices: [{ device: '/dev/xvda', snapshotId: snapId(`public:${key}`), size: 8, type: 'gp3' }],
      });
    }
    return id;
  };

  for (const i of spec.instances || []) {
    const groups = i.groups.map(sg);
    const disks = i.disks || [{ dev: '/dev/xvda', size: 20 }];
    const eip = (spec.eips || []).find((e) => e.instance === i.name);
    inv.instances.push({
      id: iid(i.name), name: i.name, state: i.state || 'running', type: i.type || 't3.small',
      privateIp: i.privateIp, publicIp: eip ? eip.ip : i.publicIp || null, ipv6: i.ipv6 || [], groups, vpcId: vpcId(i.vpc),
      tags: i.name ? { Name: i.name } : {},
      imageId: i.ami?.startsWith('own:') ? amiOf[i.ami.slice(4)] : publicAmi(i.ami || 'al2023'),
      keyName: i.key ?? null, launchTime: daysAgo(i.days || 120), az: `${name}a`, subnetId: subnetId(i.vpc),
      platform: 'Linux/UNIX', arch: i.type?.startsWith('t4g') ? 'arm64' : 'x86_64', rootDevice: '/dev/xvda',
      blockDevices: disks.map((d) => ({ device: d.dev, volumeId: volId(`${i.name}:${d.dev}`), deleteOnTermination: d.dev === '/dev/xvda' })),
      iamProfile: i.role || null,
    });
    for (const d of disks) {
      inv.volumes.push({
        id: volId(`${i.name}:${d.dev}`), name: d.name || '', tags: d.name ? { Name: d.name } : {}, size: d.size, type: d.type || 'gp3',
        iops: 3000, throughput: 125, encrypted: d.encrypted ?? true, state: 'in-use', az: `${name}a`,
        snapshotId: d.from ? snapId(`${name}:${d.from}`) : null, createTime: daysAgo(i.days || 120),
        attachments: [{ instanceId: iid(i.name), device: d.dev, state: 'attached', deleteOnTermination: d.dev === '/dev/xvda' }],
      });
    }
    inv.enis.push({
      id: eniId(i.name), name: '', tags: {}, groups, type: 'interface', description: '', instanceId: iid(i.name), requester: null,
      privateIp: i.privateIp, publicIp: eip ? eip.ip : i.publicIp || null, status: 'in-use', vpcId: vpcId(i.vpc),
      subnetId: subnetId(i.vpc), az: `${name}a`, deviceIndex: 0, allocationId: eip ? eipId(eip.ip) : null, requesterManaged: false,
    });
  }

  // Snapshots you took by hand (named or not), loose volumes, Elastic IPs.
  for (const sn of spec.snaps || []) {
    inv.snapshots.push({
      id: snapId(`${name}:${sn.id}`), name: sn.name || '', tags: { ...(sn.name ? { Name: sn.name } : {}), ...(sn.tags || {}) },
      description: sn.description || '', volumeId: sn.vol ? volId(sn.vol) : null, size: sn.size || 20, state: 'completed', progress: '100%',
      startTime: daysAgo(sn.days), encrypted: true, tier: sn.tier || 'standard',
    });
  }
  for (const v of spec.volumes || []) {
    inv.volumes.push({
      id: volId(v.id), name: v.name || '', tags: v.name ? { Name: v.name } : {}, size: v.size, type: v.type || 'gp3', iops: 3000, throughput: 125,
      encrypted: v.encrypted ?? true, state: 'available', az: `${name}a`, snapshotId: v.from ? snapId(`${name}:${v.from}`) : null,
      createTime: daysAgo(v.days || 30), attachments: [],
    });
  }
  for (const e of spec.eips || []) {
    const inst = e.instance && inv.instances.find((x) => x.name === e.instance);
    inv.addresses.push({
      id: eipId(e.ip), name: e.name || '', tags: e.name ? { Name: e.name } : {}, publicIp: e.ip,
      instanceId: inst ? inst.id : null, eniId: inst ? eniId(e.instance) : null, privateIp: inst ? inst.privateIp : null,
      associationId: inst ? `eipassoc-${hexId(`assoc:${e.ip}`)}` : null,
    });
  }
  for (const d of spec.dbs || []) {
    inv.dbs.push({
      id: d.name, engine: d.engine, status: 'available', host: `${d.name}.c0demo0example.${name}.rds.amazonaws.com`,
      port: d.port, public: !!d.public, groups: d.groups.map(sg),
    });
    inv.enis.push({
      id: eniId(`rds:${d.name}`), name: '', tags: {}, groups: d.groups.map(sg), type: 'interface', description: 'RDSNetworkInterface',
      instanceId: null, requester: 'amazon-rds', privateIp: d.privateIp, publicIp: null, status: 'in-use', vpcId: vpcId(d.vpc),
      subnetId: subnetId(d.vpc), az: `${name}a`, deviceIndex: 1, allocationId: null, requesterManaged: true,
    });
  }
  for (const e of spec.enis || []) {
    inv.enis.push({
      id: eniId(e.name), name: e.tag || '', tags: e.tag ? { Name: e.tag } : {}, groups: e.groups.map(sg), type: e.type || 'interface', description: e.description,
      instanceId: null, requester: e.requester || null, privateIp: e.privateIp, publicIp: e.publicIp || null, status: e.status || 'in-use', vpcId: vpcId(e.vpc),
      subnetId: subnetId(e.vpc), az: `${name}a`, deviceIndex: e.status === 'available' ? null : 1, allocationId: null, requesterManaged: !!e.requester,
    });
  }
  inv.groups.sort((a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: 'base' }));
  return inv;
}

// Rules are [proto, ports, target, description, expires-in-minutes]. Targets:
// a CIDR, "@group-name" for another group, or "pl:name" for a prefix list.
// Groups without `out` get the usual "all traffic to anywhere" outbound rule.
const SPEC = {
  'us-east-1': {
    vpcs: [{ name: 'prod', cidrs: ['10.20.0.0/16'] }, { name: 'default-use1', isDefault: true, cidrs: ['172.31.0.0/16'] }],
    groups: [
      { name: 'alb-public', tag: 'Public load balancer', vpc: 'prod', description: 'Internet-facing ALB',
        in: [['tcp', 80, '0.0.0.0/0', 'HTTP, redirects to HTTPS'], ['tcp', 443, '0.0.0.0/0', 'HTTPS'], ['tcp', 443, '::/0', 'HTTPS IPv6']] },
      { name: 'web-app', tag: 'Web servers', vpc: 'prod', description: 'App servers behind the ALB',
        in: [['tcp', 8080, '@alb-public', 'App port from ALB'], ['tcp', 22, '@bastion', 'SSH via bastion']] },
      { name: 'bastion', tag: 'Bastion', vpc: 'prod', description: 'SSH jump host',
        in: [['tcp', 22, '203.0.113.10/32', 'Office'], ['tcp', 22, '192.0.2.0/24', 'VPN'], ['tcp', 22, `${YOU}/32`, 'SSH from demo user', 97]] },
      { name: 'worker', tag: 'Queue workers', vpc: 'prod', description: 'Background jobs', in: [] },
      { name: 'rds-prod', tag: 'Production database', vpc: 'prod', description: 'PostgreSQL',
        in: [['tcp', 5432, '@web-app', 'App servers'], ['tcp', 5432, '@worker', 'Workers'], ['tcp', 5432, '10.20.9.14/32', 'old reporting box']], out: [] },
      { name: 'redis-cache', tag: 'Redis', vpc: 'prod', description: 'ElastiCache',
        in: [['tcp', 6379, '@web-app', ''], ['tcp', 6379, '@worker', '']], out: [] },
      { name: 'legacy-ftp', tag: '', vpc: 'prod', description: 'old partner upload server, decommissioned?',
        in: [['tcp', '20-21', '0.0.0.0/0', 'FTP'], ['tcp', 3306, '0.0.0.0/0', 'temp - remove'], ['tcp', '1024-65535', '0.0.0.0/0', 'passive FTP']] },
      { name: 'default', vpc: 'default-use1', description: 'default VPC security group',
        in: [['-1', '', '@default', '']] },
    ],
    keys: [{ name: 'ops-laptop' }, { name: 'deploy-2023', type: 'rsa', days: 700 }, { name: 'old-contractor', type: 'rsa', days: 900 }],
    amis: [
      { name: 'web-golden-2024-11', tag: 'Web golden image Nov', from: 'web-1', days: 40, description: 'web app + nginx, patched',
        disks: [{ dev: '/dev/xvda', size: 30 }, { dev: '/dev/sdf', size: 100 }] },
      { name: 'web-golden-2024-06', from: 'web-1', days: 190, disks: [{ dev: '/dev/xvda', size: 30 }, { dev: '/dev/sdf', size: 100 }] },
      { name: 'worker-base', from: 'worker-1', days: 300, arch: 'x86_64' },
    ],
    instances: [
      { name: 'web-1', vpc: 'prod', groups: ['web-app'], privateIp: '10.20.1.11', type: 'm6i.large', ami: 'own:web-golden-2024-06', key: 'deploy-2023', days: 180, role: 'web-app-role',
        disks: [{ dev: '/dev/xvda', size: 30 }, { dev: '/dev/sdf', size: 100, name: 'web-1 uploads' }] },
      { name: 'web-2', vpc: 'prod', groups: ['web-app'], privateIp: '10.20.2.12', type: 'm6i.large', ami: 'own:web-golden-2024-11', key: 'deploy-2023', days: 35, role: 'web-app-role',
        disks: [{ dev: '/dev/xvda', size: 30 }, { dev: '/dev/sdf', size: 100, from: 'uploads-before-migration' }] },
      { name: 'bastion-1', vpc: 'prod', groups: ['bastion'], privateIp: '10.20.0.5', type: 't3.micro', key: 'ops-laptop', days: 500,
        disks: [{ dev: '/dev/xvda', size: 8, type: 'gp2', encrypted: false }] },
      { name: 'worker-1', vpc: 'prod', groups: ['worker'], privateIp: '10.20.3.21', type: 'c6i.large', ami: 'ubuntu', key: 'deploy-2023', days: 320 },
      { name: 'worker-2', vpc: 'prod', groups: ['worker'], privateIp: '10.20.3.22', type: 'c6i.large', state: 'stopped', ami: 'own:worker-base', key: 'deploy-2023', days: 250 },
    ],
    snaps: [
      { id: 'uploads-before-migration', vol: 'web-1:/dev/sdf', size: 100, days: 36, name: 'uploads before S3 migration' },
      { id: 'w1-root-a', vol: 'web-1:/dev/xvda', size: 30, days: 1 },
      { id: 'w1-root-b', vol: 'web-1:/dev/xvda', size: 30, days: 8 },
      { id: 'w1-root-c', vol: 'web-1:/dev/xvda', size: 30, days: 15, name: 'web-1 before kernel upgrade' },
      { id: 'w1-up-a', vol: 'web-1:/dev/sdf', size: 100, days: 1 },
      { id: 'bastion-a', vol: 'bastion-1:/dev/xvda', size: 8, days: 60, description: 'before sshd hardening' },
      { id: 'old-db-dump', vol: 'gone-reporting:/dev/xvda', size: 250, days: 420, tier: 'archive' },
      { id: 'mystery', size: 50, days: 610 },
    ],
    volumes: [
      { id: 'restore-test', from: 'w1-root-c', size: 30, days: 14 },
      { id: 'scratch', name: 'scratch space (old)', size: 500, type: 'st1', days: 200 },
    ],
    eips: [{ ip: '198.51.100.40', instance: 'bastion-1', name: 'bastion' }, { ip: '198.51.100.44' }],
    dbs: [{ name: 'prod-postgres', engine: 'postgres', port: 5432, vpc: 'prod', groups: ['rds-prod'], privateIp: '10.20.5.30' }],
    enis: [
      { name: 'alb-a', vpc: 'prod', groups: ['alb-public'], description: 'ELB app/prod-alb/50dc6c495c0c9188', requester: 'amazon-elb', privateIp: '10.20.0.40', publicIp: '198.51.100.41' },
      { name: 'alb-b', vpc: 'prod', groups: ['alb-public'], description: 'ELB app/prod-alb/50dc6c495c0c9188', requester: 'amazon-elb', privateIp: '10.20.4.40', publicIp: '198.51.100.42' },
      { name: 'redis', vpc: 'prod', groups: ['redis-cache'], description: 'ElastiCache redis-prod-001', requester: 'amazon-elasticache', privateIp: '10.20.5.50' },
      { name: 'spare', vpc: 'prod', groups: ['web-app'], description: '', privateIp: '10.20.1.99', status: 'available' },
    ],
  },
  'us-east-2': {
    vpcs: [{ name: 'staging', cidrs: ['10.30.0.0/16', '2001:db8:30::/56'] }],
    prefixLists: [{ name: 'office-and-vpn' }],
    groups: [
      { name: 'staging-web', tag: 'Staging web', vpc: 'staging', description: 'Staging site, Cloudflare only',
        in: [...CLOUDFLARE.slice(0, 4).map((c) => ['tcp', 443, c, 'Cloudflare']), ['tcp', 22, 'pl:office-and-vpn', 'Office and VPN']] },
      { name: 'staging-db', tag: 'Staging MySQL', vpc: 'staging', description: '',
        in: [['tcp', 3306, '@staging-web', ''], ['tcp', 3306, '203.0.113.10/32', 'Office, for debugging']], out: [] },
      { name: 'ci-runner', tag: 'CI runners', vpc: 'staging', description: 'Build agents; outbound only', in: [],
        out: [['tcp', 443, '0.0.0.0/0', 'HTTPS'], ['tcp', 443, '::/0', 'HTTPS IPv6'], ['tcp', 22, '0.0.0.0/0', 'git over SSH']] },
      { name: 'staging-test-delete-me', tag: '', vpc: 'staging', description: 'launch-wizard-3',
        in: [['tcp', 22, '0.0.0.0/0', ''], ['tcp', 3389, '0.0.0.0/0', '']] },
    ],
    keys: [{ name: 'staging' }],
    amis: [{ name: 'ci-runner-2024-09', from: 'ci-runner-1', days: 80, disks: [{ dev: '/dev/xvda', size: 60 }] }],
    instances: [
      { name: 'staging-web-1', vpc: 'staging', groups: ['staging-web'], privateIp: '10.30.1.10', publicIp: '203.0.113.50', ipv6: ['2001:db8:30::10'], ami: 'ubuntu', key: 'staging', days: 60 },
      { name: 'ci-runner-1', vpc: 'staging', groups: ['ci-runner'], privateIp: '10.30.2.10', type: 'c6i.xlarge', key: 'staging', days: 90, disks: [{ dev: '/dev/xvda', size: 60 }] },
      { name: 'ci-runner-2', vpc: 'staging', groups: ['ci-runner'], privateIp: '10.30.2.11', type: 'c6i.xlarge', ami: 'own:ci-runner-2024-09', key: 'staging', days: 75, disks: [{ dev: '/dev/xvda', size: 60 }] },
      { name: '', vpc: 'staging', groups: ['staging-test-delete-me'], privateIp: '10.30.9.9', type: 't3.micro', state: 'stopped', days: 140 },
    ],
    snaps: [
      { id: 'stg-a', vol: 'staging-web-1:/dev/xvda', size: 20, days: 2 },
      { id: 'stg-b', vol: 'staging-web-1:/dev/xvda', size: 20, days: 9 },
      { id: 'copy', size: 20, days: 30, description: `Copied ${snapId('us-east-1:w1-root-b')} from us-east-1` },
    ],
    volumes: [{ id: 'stg-old', size: 20, days: 95, from: 'stg-b' }],
    dbs: [{ name: 'staging-mysql', engine: 'mysql', port: 3306, vpc: 'staging', groups: ['staging-db'], privateIp: '10.30.5.20', public: true }],
  },
  'us-west-2': {
    vpcs: [{ name: 'tools', cidrs: ['10.40.0.0/16'] }],
    groups: [
      { name: 'sg-admin-host', tag: 'Admin tools server', vpc: 'tools', description: 'Runs this security-group tool',
        in: [...CLOUDFLARE.map((c) => ['tcp', 443, c, 'Cloudflare']), ['tcp', 22, '203.0.113.10/32', 'Office']] },
      { name: 'monitoring', tag: 'Monitoring', vpc: 'tools', description: 'Prometheus and Grafana',
        in: [['tcp', 3000, '192.0.2.0/24', 'Grafana from VPN'], ['tcp', 9090, '192.0.2.0/24', 'Prometheus from VPN'], ['tcp', 9100, '10.0.0.0/8', 'node exporter scrapes']] },
      { name: 'wireguard', tag: 'VPN gateway', vpc: 'tools', description: 'WireGuard endpoint',
        in: [['udp', 51820, '0.0.0.0/0', 'WireGuard'], ['icmp', '', '0.0.0.0/0', 'ping']] },
    ],
    keys: [{ name: 'ops-laptop' }],
    amis: [{ name: 'monitor-before-grafana-11', from: 'monitor-1', days: 220, arch: 'arm64', disks: [{ dev: '/dev/xvda', size: 20 }, { dev: '/dev/sdf', size: 200 }] }],
    instances: [
      { name: 'sg-admin', vpc: 'tools', groups: ['sg-admin-host'], privateIp: SERVER_PRIVATE_IP, type: 't4g.small', ami: 'al2023-arm', key: 'ops-laptop', days: 30 },
      { name: 'monitor-1', vpc: 'tools', groups: ['monitoring'], privateIp: '10.40.1.20', type: 't4g.medium', ami: 'al2023-arm', key: 'ops-laptop', days: 210,
        disks: [{ dev: '/dev/xvda', size: 20 }, { dev: '/dev/sdf', size: 200, name: 'prometheus data' }] },
      { name: 'vpn-gw', vpc: 'tools', groups: ['wireguard', 'monitoring'], privateIp: '10.40.0.10', type: 't4g.micro', ami: 'al2023-arm', key: 'ops-laptop', days: 400 },
    ],
    snaps: [
      { id: 'prom-a', vol: 'monitor-1:/dev/sdf', size: 200, days: 3, tags: { 'aws:backup:source-resource': 'monitor-data' }, description: 'This snapshot is created by the AWS Backup service.' },
      { id: 'prom-b', vol: 'monitor-1:/dev/sdf', size: 200, days: 10, description: 'This snapshot is created by the AWS Backup service.' },
      { id: 'sgadmin-a', vol: 'sg-admin:/dev/xvda', size: 20, days: 5, name: 'sg-admin before PHP 8.4' },
    ],
    eips: [{ ip: '203.0.113.60', instance: 'sg-admin' }, { ip: '203.0.113.61', instance: 'vpn-gw', name: 'vpn endpoint' }],
  },
};

/** A fresh copy of the demo world, with times relative to `now`. */
export function seed(now = Date.now()) {
  const regions = {};
  for (const [name, spec] of Object.entries(SPEC)) regions[name] = region(name, spec, now);
  const ago = (h) => new Date(now - h * 3600e3).toISOString().replace(/\.\d+Z$/, 'Z');
  const log = [
    { time: ago(3), who: { ip: YOU, passkey: 'Demo user' }, region: 'us-east-1', groupId: sg('bastion'), ok: true,
      steps: [{ op: 'add', rule: `in tcp 22 from ${YOU}/32 (SSH from demo user) [expires in 2h]`, ok: true }] },
    { time: ago(26), who: { ip: null, email: 'expiry job' }, region: 'us-east-1', groupId: sg('bastion'), ok: true,
      steps: [{ op: 'remove', rule: 'in tcp 22 from 198.51.100.77/32 (SSH from laptop)', ok: true }] },
    { time: ago(30), who: { ip: '203.0.113.10', passkey: 'Office laptop' }, region: 'us-east-2', groupId: sg('staging-web'), ok: true,
      steps: [{ op: 'modify', from: 'in tcp 22 from 0.0.0.0/0', rule: `in tcp 22 from ${plId('office-and-vpn')} (Office and VPN)`, ok: true }] },
    { time: ago(75), who: { ip: '203.0.113.10', passkey: 'Office laptop' }, region: 'us-west-2', groupId: sg('monitoring'), ok: false,
      steps: [{ op: 'error', ok: false, error: 'InvalidPermission.Duplicate: the specified rule "peer: 192.0.2.0/24, TCP, from port: 3000, to port: 3000, ALLOW" already exists' }] },
  ];
  return { regions, log };
}
