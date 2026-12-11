import re, sys, pathlib, quickjs
root = pathlib.Path(sys.argv[1])
def strip(p):
    s = (root / p).read_text()
    s = re.sub(r'^\s*import\s[^;]*;\s*$', '', s, flags=re.M)
    return re.sub(r'^export\s+', '', s, flags=re.M)
src = strip('cidr.js') + strip('model.js') + strip('ec2model.js') + r'''
const fails = [];
const ok = (name, c) => { if (!c) fails.push(name); };
const inv = {
  region: 'us-west-2',
  groups: [
    { id: 'sg-00000001', name: 'web', tagName: '', description: 'web', vpcId: 'vpc-1', ownerId: '111' },
    { id: 'sg-00000002', name: 'rds', tagName: 'Database', description: '', vpcId: 'vpc-1', ownerId: '111' },
    { id: 'sg-00000003', name: 'old', tagName: '', description: '', vpcId: 'vpc-1', ownerId: '111' },
    { id: 'sg-00000004', name: 'default', tagName: '', description: '', vpcId: 'vpc-1', ownerId: '111' },
  ],
  rules: [
    { id: 'sgr-1', groupId: 'sg-00000001', egress: false, proto: 'tcp', from: 443, to: 443, cidr4: '173.245.48.0/20', cidr6: null, prefixList: null, refGroup: null, description: 'cf', expires: null },
    { id: 'sgr-2', groupId: 'sg-00000001', egress: false, proto: 'tcp', from: 22, to: 22, cidr4: '0.0.0.0/0', cidr6: null, prefixList: null, refGroup: null, description: '', expires: null },
    { id: 'sgr-3', groupId: 'sg-00000001', egress: false, proto: 'tcp', from: 22, to: 22, cidr4: '203.0.113.80/32', cidr6: null, prefixList: null, refGroup: null, description: 'home', expires: '2020-01-01T00:00:00Z' },
    { id: 'sgr-4', groupId: 'sg-00000002', egress: false, proto: 'tcp', from: 3306, to: 3306, cidr4: null, cidr6: null, prefixList: null, refGroup: 'sg-00000001', description: '', expires: null },
    { id: 'sgr-5', groupId: 'sg-00000003', egress: false, proto: '-1', from: -1, to: -1, cidr4: null, cidr6: '::/0', prefixList: null, refGroup: null, description: '', expires: null },
    { id: 'sgr-6', groupId: 'sg-00000001', egress: true, proto: '-1', from: -1, to: -1, cidr4: '0.0.0.0/0', cidr6: null, prefixList: null, refGroup: null, description: '', expires: null },
    { id: 'sgr-7', groupId: 'sg-00000002', egress: false, proto: 'tcp', from: 3306, to: 3306, cidr4: '10.0.5.9/32', cidr6: null, prefixList: null, refGroup: null, description: '', expires: null },
  ],
  enis: [
    { id: 'eni-1', groups: ['sg-00000001'], type: 'interface', description: '', instanceId: 'i-1', privateIp: '10.0.5.9', publicIp: '198.51.100.35' },
    { id: 'eni-2', groups: ['sg-00000002'], type: 'interface', description: 'RDSNetworkInterface', instanceId: null, privateIp: '10.0.6.1' },
  ],
  instances: [{ id: 'i-1', name: 'web-1', state: 'running', type: 't3.small', privateIp: '10.0.5.9', publicIp: '198.51.100.35', ipv6: [], groups: ['sg-00000001'], vpcId: 'vpc-1' }],
  dbs: [{ id: 'app-db', engine: 'mysql', status: 'available', host: 'x', port: 3306, public: false, groups: ['sg-00000002'] }],
  vpcs: [{ id: 'vpc-1', name: 'main', isDefault: true, cidrs: ['10.0.0.0/16'] }],
  prefixLists: [{ id: 'pl-0000000a', name: 'com.amazonaws.us-west-2.s3', family: 'IPv4' }],
  warnings: [],
};
const ctx = { myIp: '203.0.113.80', serverIp: '10.0.5.9', labels: { '203.0.113.80/32': 'Home' }, cloudflare: ['173.245.48.0/20', '2606:4700::/32'], sensitivePorts: { 22: 'SSH', 3306: 'MySQL' } };
const ix = indexRegion(inv, ctx);
const W = ix.warnings.map((w) => `${w.level}|${w.groupId}|${w.ruleId || ''}|${w.text}`);
ok('ssh world high', W.some((w) => w.startsWith('high|sg-00000001|sgr-2|SSH (22) open')));
ok('expired', W.some((w) => w.startsWith('medium|sg-00000001|sgr-3|Expired')));
ok('covered by broader', W.some((w) => w.startsWith('info|sg-00000001|sgr-3|Already allowed')));
ok('unused old', W.some((w) => w.startsWith('info|sg-00000003||Not attached')));
ok('unused all traffic medium', W.some((w) => w.startsWith('medium|sg-00000003|sgr-5|All traffic open to the internet (group not in use)')));
ok('default not flagged unused', !W.some((w) => w.includes('sg-00000004')));
ok('no warning for cf 443', !W.some((w) => w.includes('sgr-1')));
ok('outbound all not warned', !W.some((w) => w.includes('sgr-6')));
ok('label cf', describeTarget(ix, inv.rules[0], ctx).text === 'Cloudflare');
ok('label world', describeTarget(ix, inv.rules[1], ctx).text === 'Anyone (internet)');
ok('label you before Home', describeTarget(ix, inv.rules[2], ctx).text === 'you');
ok('label group', describeTarget(ix, inv.rules[3], ctx).text === 'web-1' || describeTarget(ix, inv.rules[3], ctx).text === 'web');
ok('label instance', describeTarget(ix, inv.rules[6], ctx).text === 'web-1');
ok('label vpc', describeCidr(ix, '10.0.9.0/24', ctx).text === 'VPC main');
ok('label private', describeCidr(ix, '192.168.1.0/24', ctx).text === 'private network');
ok('label cf v6', describeCidr(ix, '2606:4700:10::/48', ctx).text === 'Cloudflare');
ok('pl name', describeTarget(ix, { prefixList: 'pl-0000000a' }, ctx).text === 'AWS s3');
ok('used by db', ix.usedBy.get('sg-00000002').map((u) => u.kind).join() === 'db');
ok('this server', ix.resources.find((r) => r.id === 'i-1').thisServer === true);
ok('refBy', [...ix.refBy.get('sg-00000001')].join() === 'sg-00000002');
ok('effective', effectiveInbound(ix, ix.resources[0]).length === 3);
ok('ports 443', JSON.stringify(parsePorts('tcp', '443')) === '{"from":443,"to":443}');
ok('ports range', JSON.stringify(parsePorts('tcp', '8000 - 8100')) === '{"from":8000,"to":8100}');
ok('ports name', JSON.stringify(parsePorts('tcp', 'https')) === '{"from":443,"to":443}');
ok('ports bad', !!parsePorts('tcp', '70000').error && !!parsePorts('tcp', '9-3').error && !!parsePorts('tcp', '').error);
ok('ports all', JSON.stringify(parsePorts('udp', 'all')) === '{"from":0,"to":65535}');
ok('icmp', JSON.stringify(parsePorts('icmp', '8/0')) === '{"from":8,"to":0}');
ok('portsText', portsText({ proto: 'tcp', from: 0, to: 65535 }) === 'all' && portsText({ proto: 'tcp', from: 80, to: 90 }) === '80-90');
ok('fmt', formatPorts(inv.rules[1]) === 'TCP 22 · SSH' && formatPorts(inv.rules[4]) === 'All traffic');
ok('cidr v6 parse', parseCidr('2001:db8::1/64').key === parseCidr('2001:db8::/64').key);
ok('cidr v4 canon', parseCidr('10.1.2.3/16').key === parseCidr('10.1.0.0/16').key);
ok('cidr bad', parseCidr('10.1.2/8') === null && parseCidr('1.2.3.4/33') === null && parseCidr('::1::2') === null);
ok('v4-mapped', parseCidr('::ffff:1.2.3.4') !== null);
ok('search', groupSearchText(ix, inv.groups[0]).includes('web-1') && groupSearchText(ix, inv.groups[0]).includes('203.0.113.80'));

// EC2: links and names
const E = {
  region: 'us-east-1', groups: inv.groups, rules: [], vpcs: inv.vpcs, prefixLists: [], dbs: [], warnings: [],
  instances: [
    { id: 'i-a', name: 'web-prod', tags: { Name: 'web-prod' }, state: 'running', groups: ['sg-00000001'], ipv6: [], imageId: 'ami-1', keyName: 'laptop', rootDevice: '/dev/xvda',
      blockDevices: [{ device: '/dev/xvda', volumeId: 'vol-root' }, { device: '/dev/sdf', volumeId: 'vol-data' }] },
    { id: 'i-b', name: '', tags: {}, state: 'stopped', groups: [], ipv6: [], imageId: 'ami-gone', keyName: null, blockDevices: [] },
  ],
  enis: [
    { id: 'eni-a', instanceId: 'i-a', deviceIndex: 0, groups: ['sg-00000001'], description: '', tags: {} },
    { id: 'eni-lb', instanceId: null, groups: [], description: 'ELB app/prod-alb/50dc6c495c0c9188', tags: {} },
    { id: 'eni-x', instanceId: null, groups: [], description: 'AWS Lambda VPC ENI-resize-images-0f5b1a2c-1234-4abc-9def-0123456789ab', tags: {} },
  ],
  volumes: [
    { id: 'vol-root', tags: {}, size: 30, type: 'gp3', state: 'in-use', encrypted: true, snapshotId: 'snap-ami', attachments: [{ instanceId: 'i-a', device: '/dev/xvda' }] },
    { id: 'vol-data', tags: { Name: 'uploads' }, size: 100, type: 'gp3', state: 'in-use', encrypted: true, snapshotId: null, attachments: [{ instanceId: 'i-a', device: '/dev/sdf' }] },
    { id: 'vol-loose', tags: {}, size: 50, type: 'gp2', state: 'available', encrypted: false, snapshotId: 'snap-named', attachments: [] },
  ],
  snapshots: [
    { id: 'snap-d1', tags: {}, volumeId: 'vol-data', startTime: '2026-12-01T00:00:00Z', size: 100, description: '' },
    { id: 'snap-d2', tags: {}, volumeId: 'vol-data', startTime: '2026-12-05T00:00:00Z', size: 100, description: '' },
    { id: 'snap-named', tags: { Name: 'before upgrade' }, volumeId: 'vol-root', startTime: '2026-11-01T00:00:00Z', size: 30, description: '' },
    { id: 'snap-ami', tags: {}, volumeId: 'vol-old', startTime: '2026-10-01T00:00:00Z', size: 30, description: 'Created by CreateImage(i-a) for ami-1' },
    { id: 'snap-oldami', tags: {}, volumeId: 'vol-x', startTime: '2026-01-01T00:00:00Z', size: 8, description: 'Created by CreateImage(i-a) for ami-dereg' },
    { id: 'snap-copy', tags: {}, volumeId: null, startTime: '2026-02-01T00:00:00Z', size: 8, description: 'Copied snap-0123abcd from us-west-2' },
    { id: 'snap-loose', tags: {}, volumeId: 'vol-gone', startTime: '2026-03-01T00:00:00Z', size: 8, description: '' },
  ],
  images: [{ id: 'ami-1', tags: {}, amiName: 'web-golden', mine: true, sourceInstanceId: null, creationDate: '2026-10-01T00:00:00Z', blockDevices: [{ device: '/dev/xvda', snapshotId: 'snap-ami', size: 30 }] }],
  addresses: [{ id: 'eipalloc-a', tags: {}, publicIp: '198.51.100.9', instanceId: 'i-a', eniId: 'eni-a', associationId: 'x' }, { id: 'eipalloc-b', tags: {}, publicIp: '198.51.100.10' }],
  keyPairs: [{ id: 'key-a', name: 'laptop', tags: {} }, { id: 'key-b', name: 'unused', tags: {} }],
  subnets: [],
};
const x = indexEc2(indexRegion(E, ctx), ctx);
const dn = (k, id) => displayName(x, k, getItem(x, k, id));
ok('vol root suggested', dn('volume', 'vol-root').text === 'web-prod root disk' && dn('volume', 'vol-root').suggested);
ok('vol own name', dn('volume', 'vol-data').text === 'uploads' && !dn('volume', 'vol-data').suggested);
ok('loose vol from named snapshot', dn('volume', 'vol-loose').text === 'from before upgrade');
ok('snap of named volume + date', dn('snapshot', 'snap-d2').text === 'uploads 2026-12-05');
ok('snap of AMI', dn('snapshot', 'snap-ami').text === 'web-golden');
ok('snap of deregistered AMI', dn('snapshot', 'snap-oldami').text === 'AMI of web-prod 2026-01-01');
ok('snap copy', dn('snapshot', 'snap-copy').text === 'copy of snap-0123abcd');
ok('snap with nothing: id', dn('snapshot', 'snap-loose').isId === true);
ok('eni of instance', dn('eni', 'eni-a').text === 'web-prod eth0');
ok('eni of lb', dn('eni', 'eni-lb').text === 'Load balancer prod-alb');
ok('eni of lambda', dn('eni', 'eni-x').text === 'Lambda resize-images');
ok('eip of instance', dn('address', 'eipalloc-a').text === 'web-prod IP');
ok('ami name', dn('image', 'ami-1').text === 'web-golden');
ok('instance without name', dn('instance', 'i-b').isId === true);
ok('snaps newest first', x.ec2.snapsByVolume.get('vol-data').map((s) => s.id).join() === 'snap-d2,snap-d1');
ok('disks root first', x.ec2.disksByInstance.get('i-a').map((d) => d.volumeId).join() === 'vol-root,vol-data');
ok('ami from instance via description', x.ec2.sourceInstance.get('ami-1') === 'i-a' && x.ec2.imagesFromInstance.get('i-a')[0].id === 'ami-1');
ok('volumes from snapshot', x.ec2.volsBySnapshot.get('snap-named')[0].id === 'vol-loose');
const EW = x.ec2Warnings.map((w) => `${w.level}|${w.kind}|${w.id}|${w.text}`);
ok('warn loose volume cost', EW.some((w) => w.startsWith('medium|volume|vol-loose|Not attached') && w.includes('$5.00')));
ok('warn idle eip', EW.some((w) => w.startsWith('medium|address|eipalloc-b|')) && !EW.some((w) => w.includes('eipalloc-a')));
ok('warn orphan snaps', EW.some((w) => w.includes('snap-loose')) && EW.some((w) => w.includes('snap-oldami|Left over')) && !EW.some((w) => w.includes('|snap-ami|')));
ok('warn unused key', EW.some((w) => w.includes('key-b')) && !EW.some((w) => w.includes('key-a')));
ok('warn unnamed instance', EW.some((w) => w.includes('i-b|Has no Name')));
ok('search by linked name', ec2SearchText(x, 'snapshot', getItem(x, 'snapshot', 'snap-d1')).includes('web-prod') === false && ec2SearchText(x, 'volume', getItem(x, 'volume', 'vol-root')).includes('web-prod'));
ok('console urls', consoleUrl('us-east-2', 'volume', 'vol-1') === 'https://us-east-2.console.aws.amazon.com/ec2/home?region=us-east-2#VolumeDetails:volumeId=vol-1'
  && consoleUrl('us-west-2', 'keypair', 'key-a', { name: 'my key' }).endsWith('#KeyPairs:search=my%20key'));
ok('eni res renamed in SG pages', x.resources.find((r) => r.id === 'eni-lb').name === 'Load balancer prod-alb');
ok('old inventories still index', !!indexEc2(indexRegion(inv, ctx), ctx).ec2);

fails.length ? 'FAIL ' + fails.join(', ') + '\n' + W.join('\n') + '\n' + EW.join('\n') : 'all ok';
'''
print(quickjs.Context().eval(src))
