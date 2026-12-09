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

/** Builds one region from a compact description. */
function region(name, spec, now) {
  const inv = { region: name, groups: [], rules: [], enis: [], instances: [], dbs: [], vpcs: [], prefixLists: [], warnings: [] };
  for (const v of spec.vpcs) inv.vpcs.push({ id: vpcId(v.name), name: v.isDefault ? '' : v.name, isDefault: !!v.isDefault, cidrs: v.cidrs });
  for (const p of spec.prefixLists || []) inv.prefixLists.push({ id: plId(p.name), name: p.name, family: 'IPv4' });

  let n = 0;
  for (const g of spec.groups) {
    const id = sg(g.name);
    inv.groups.push({ id, name: g.name, tagName: g.tag || '', description: g.description || '', vpcId: vpcId(g.vpc), ownerId: ACCOUNT });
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

  for (const i of spec.instances || []) {
    const groups = i.groups.map(sg);
    inv.instances.push({
      id: iid(i.name), name: i.name, state: i.state || 'running', type: i.type || 't3.small',
      privateIp: i.privateIp, publicIp: i.publicIp || null, ipv6: i.ipv6 || [], groups, vpcId: vpcId(i.vpc),
    });
    inv.enis.push({
      id: eniId(i.name), groups, type: 'interface', description: '', instanceId: iid(i.name), requester: null,
      privateIp: i.privateIp, publicIp: i.publicIp || null, status: 'in-use', vpcId: vpcId(i.vpc),
    });
  }
  for (const d of spec.dbs || []) {
    inv.dbs.push({
      id: d.name, engine: d.engine, status: 'available', host: `${d.name}.c0demo0example.${name}.rds.amazonaws.com`,
      port: d.port, public: !!d.public, groups: d.groups.map(sg),
    });
    inv.enis.push({
      id: eniId(`rds:${d.name}`), groups: d.groups.map(sg), type: 'interface', description: 'RDSNetworkInterface',
      instanceId: null, requester: 'amazon-rds', privateIp: d.privateIp, publicIp: null, status: 'in-use', vpcId: vpcId(d.vpc),
    });
  }
  for (const e of spec.enis || []) {
    inv.enis.push({
      id: eniId(e.name), groups: e.groups.map(sg), type: e.type || 'interface', description: e.description,
      instanceId: null, requester: e.requester || null, privateIp: e.privateIp, publicIp: e.publicIp || null, status: 'in-use', vpcId: vpcId(e.vpc),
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
    instances: [
      { name: 'web-1', vpc: 'prod', groups: ['web-app'], privateIp: '10.20.1.11', type: 'm6i.large' },
      { name: 'web-2', vpc: 'prod', groups: ['web-app'], privateIp: '10.20.2.12', type: 'm6i.large' },
      { name: 'bastion-1', vpc: 'prod', groups: ['bastion'], privateIp: '10.20.0.5', publicIp: '198.51.100.40', type: 't3.micro' },
      { name: 'worker-1', vpc: 'prod', groups: ['worker'], privateIp: '10.20.3.21', type: 'c6i.large' },
      { name: 'worker-2', vpc: 'prod', groups: ['worker'], privateIp: '10.20.3.22', type: 'c6i.large', state: 'stopped' },
    ],
    dbs: [{ name: 'prod-postgres', engine: 'postgres', port: 5432, vpc: 'prod', groups: ['rds-prod'], privateIp: '10.20.5.30' }],
    enis: [
      { name: 'alb-a', vpc: 'prod', groups: ['alb-public'], description: 'ELB app/prod-alb/50dc6c495c0c9188', requester: 'amazon-elb', privateIp: '10.20.0.40', publicIp: '198.51.100.41' },
      { name: 'alb-b', vpc: 'prod', groups: ['alb-public'], description: 'ELB app/prod-alb/50dc6c495c0c9188', requester: 'amazon-elb', privateIp: '10.20.4.40', publicIp: '198.51.100.42' },
      { name: 'redis', vpc: 'prod', groups: ['redis-cache'], description: 'ElastiCache redis-prod-001', requester: 'amazon-elasticache', privateIp: '10.20.5.50' },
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
    instances: [
      { name: 'staging-web-1', vpc: 'staging', groups: ['staging-web'], privateIp: '10.30.1.10', publicIp: '203.0.113.50', ipv6: ['2001:db8:30::10'] },
      { name: 'ci-runner-1', vpc: 'staging', groups: ['ci-runner'], privateIp: '10.30.2.10', type: 'c6i.xlarge' },
      { name: 'ci-runner-2', vpc: 'staging', groups: ['ci-runner'], privateIp: '10.30.2.11', type: 'c6i.xlarge' },
    ],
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
    instances: [
      { name: 'sg-admin', vpc: 'tools', groups: ['sg-admin-host'], privateIp: SERVER_PRIVATE_IP, publicIp: '203.0.113.60', type: 't4g.small' },
      { name: 'monitor-1', vpc: 'tools', groups: ['monitoring'], privateIp: '10.40.1.20', type: 't4g.medium' },
      { name: 'vpn-gw', vpc: 'tools', groups: ['wireguard', 'monitoring'], privateIp: '10.40.0.10', publicIp: '203.0.113.61', type: 't4g.micro' },
    ],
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
