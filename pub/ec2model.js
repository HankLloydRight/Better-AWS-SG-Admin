// EC2 side of a region's inventory: how instances, volumes, snapshots, AMIs,
// addresses, key pairs and network interfaces link to each other, a readable
// name for each, and tidy-up warnings. No DOM here, so it can be tested alone.

export const KINDS = {
  instance: { list: 'instances', label: 'Instance', plural: 'Instances', icon: '🖥' },
  image: { list: 'images', label: 'AMI', plural: 'AMIs', icon: '💿' },
  volume: { list: 'volumes', label: 'Volume', plural: 'Volumes', icon: '💾' },
  snapshot: { list: 'snapshots', label: 'Snapshot', plural: 'Snapshots', icon: '📸' },
  group: { list: 'groups', label: 'Security group', plural: 'Security groups', icon: '🛡' },
  address: { list: 'addresses', label: 'Elastic IP', plural: 'Elastic IPs', icon: '🌐' },
  keypair: { list: 'keyPairs', label: 'Key pair', plural: 'Key pairs', icon: '🔑' },
  eni: { list: 'enis', label: 'Network interface', plural: 'Network interfaces', icon: '🔌' },
};

/** Monthly EBS price per GiB (us-east-1 list prices; close enough to compare). */
const GB_MONTH = { gp3: 0.08, gp2: 0.10, io1: 0.125, io2: 0.125, st1: 0.045, sc1: 0.015, standard: 0.05 };
const IPV4_MONTH = 0.005 * 730;

const by = (list, key) => {
  const m = new Map();
  for (const x of list) {
    const k = typeof key === 'function' ? key(x) : x[key];
    if (k === null || k === undefined) continue;
    for (const kk of Array.isArray(k) ? k : [k]) {
      if (!m.has(kk)) m.set(kk, []);
      m.get(kk).push(x);
    }
  }
  return m;
};

const newestFirst = (field) => (a, b) => String(b[field] || '').localeCompare(String(a[field] || ''));

export const day = (iso) => (iso ? String(iso).slice(0, 10) : '');

/** "Created by CreateImage(i-…) for ami-…" and friends, from snapshot descriptions. */
export function parseSnapshotDescription(d) {
  const s = String(d || '');
  let m = s.match(/CreateImage\((i-[0-9a-f]+)\) for (ami-[0-9a-f]+)/);
  if (m) return { how: 'ami', instanceId: m[1], imageId: m[2] };
  m = s.match(/Copied for DestinationAmi (ami-[0-9a-f]+) from SourceAmi (ami-[0-9a-f]+) for SourceSnapshot (snap-[0-9a-f]+)/);
  if (m) return { how: 'ami-copy', imageId: m[1], sourceImageId: m[2], sourceSnapshotId: m[3] };
  m = s.match(/Copied (snap-[0-9a-f]+) from ([a-z]{2}-[a-z]+-\d)/);
  if (m) return { how: 'copy', sourceSnapshotId: m[1], sourceRegion: m[2] };
  if (/AWS Backup/i.test(s)) return { how: 'backup' };
  if (/Created for policy: policy-|Data Lifecycle Manager/i.test(s)) return { how: 'dlm' };
  return null;
}

/** Adds EC2 lookups, links and warnings to an index from indexRegion(). */
export function indexEc2(ix, ctx = {}) {
  const inv = ix.raw;
  for (const k of ['volumes', 'snapshots', 'images', 'addresses', 'keyPairs', 'subnets']) inv[k] ||= [];
  for (const i of inv.instances) i.tags ||= {};
  const e = {
    volumes: new Map(inv.volumes.map((v) => [v.id, v])),
    snapshots: new Map(inv.snapshots.map((s) => [s.id, s])),
    images: new Map(inv.images.map((a) => [a.id, a])),
    addresses: new Map(inv.addresses.map((a) => [a.id, a])),
    keyPairs: new Map(inv.keyPairs.map((k) => [k.id, k])),
    keyByName: new Map(inv.keyPairs.map((k) => [k.name, k])),
    enis: new Map(inv.enis.map((n) => [n.id, n])),
    subnets: new Map(inv.subnets.map((s) => [s.id, s])),
  };

  // Instance -> its disks, with device names from the instance (the volume's
  // own attachment list agrees, but has no "root" flag).
  e.disksByInstance = new Map();
  for (const i of inv.instances) {
    const disks = (i.blockDevices || []).filter((b) => b.volumeId).map((b) => ({ device: b.device, volumeId: b.volumeId, root: b.device === i.rootDevice, deleteOnTermination: b.deleteOnTermination }));
    e.disksByInstance.set(i.id, disks);
  }
  e.attachment = new Map(); // volumeId -> {instanceId, device, root}
  for (const v of inv.volumes) {
    for (const a of v.attachments || []) {
      const inst = ix.instances.get(a.instanceId);
      e.attachment.set(v.id, { instanceId: a.instanceId, device: a.device, root: !!inst && inst.rootDevice === a.device, deleteOnTermination: a.deleteOnTermination });
      if (inst && !e.disksByInstance.get(inst.id).some((d) => d.volumeId === v.id)) {
        e.disksByInstance.get(inst.id).push({ device: a.device, volumeId: v.id, root: inst.rootDevice === a.device, deleteOnTermination: a.deleteOnTermination });
      }
    }
  }
  for (const [iid, disks] of e.disksByInstance) {
    for (const d of disks) if (!e.attachment.has(d.volumeId)) e.attachment.set(d.volumeId, { instanceId: iid, device: d.device, root: d.root });
    disks.sort((a, b) => (b.root - a.root) || a.device.localeCompare(b.device));
  }

  e.snapsByVolume = by(inv.snapshots, 'volumeId');
  for (const l of e.snapsByVolume.values()) l.sort(newestFirst('startTime'));
  e.volsBySnapshot = by(inv.volumes, 'snapshotId');
  e.instancesByImage = by(inv.instances, 'imageId');
  e.instancesByKey = by(inv.instances, 'keyName');
  e.enisByInstance = by(inv.enis, 'instanceId');
  for (const l of e.enisByInstance.values()) l.sort((a, b) => (a.deviceIndex ?? 99) - (b.deviceIndex ?? 99));
  e.addrByEni = new Map(inv.addresses.filter((a) => a.eniId).map((a) => [a.eniId, a]));
  e.addrByInstance = by(inv.addresses, 'instanceId');

  // AMI <-> snapshots: from the AMI's disk list, and from the description AWS
  // writes on snapshots it makes for an AMI (works for deregistered AMIs too).
  e.imageDisks = new Map(); // snapshotId -> [{image, device}]
  for (const a of inv.images) {
    for (const b of a.blockDevices || []) {
      if (!b.snapshotId) continue;
      if (!e.imageDisks.has(b.snapshotId)) e.imageDisks.set(b.snapshotId, []);
      e.imageDisks.get(b.snapshotId).push({ image: a, device: b.device });
    }
  }
  e.origin = new Map(); // snapshotId -> parsed description
  for (const s of inv.snapshots) {
    const o = parseSnapshotDescription(s.description);
    if (o) e.origin.set(s.id, o);
  }
  // Instance -> AMIs made from it.
  e.imagesFromInstance = new Map();
  const addFrom = (iid, a) => {
    if (!iid || !a) return;
    if (!e.imagesFromInstance.has(iid)) e.imagesFromInstance.set(iid, []);
    const l = e.imagesFromInstance.get(iid);
    if (!l.includes(a)) l.push(a);
  };
  e.sourceInstance = new Map(); // imageId -> instanceId
  for (const a of inv.images) if (a.sourceInstanceId) e.sourceInstance.set(a.id, a.sourceInstanceId);
  for (const o of e.origin.values()) if (o.how === 'ami' && !e.sourceInstance.has(o.imageId)) e.sourceInstance.set(o.imageId, o.instanceId);
  for (const [aid, iid] of e.sourceInstance) addFrom(iid, e.images.get(aid));
  for (const l of e.imagesFromInstance.values()) l.sort(newestFirst('creationDate'));

  ix.ec2 = e;
  ix.ec2Names = new Map();
  ix.ec2Warnings = findEc2Warnings(ix);

  // Interfaces in the security-group pages get the same names.
  for (const res of ix.resources) {
    if (res.kind === 'eni') res.name = displayName(ix, 'eni', res.item).text;
  }
  return ix;
}

/** The item of a kind by id, or undefined. */
export function getItem(ix, kind, id) {
  const e = ix.ec2;
  switch (kind) {
    case 'instance': return ix.instances.get(id);
    case 'image': return e.images.get(id);
    case 'volume': return e.volumes.get(id);
    case 'snapshot': return e.snapshots.get(id);
    case 'group': return ix.groups.get(id);
    case 'address': return e.addresses.get(id);
    case 'keypair': return e.keyPairs.get(id);
    case 'eni': return e.enis.get(id);
    default: return undefined;
  }
}

export function itemsOf(ix, kind) {
  if (kind === 'image') return ix.raw.images.filter((a) => a.mine);
  return ix.raw[KINDS[kind].list] || [];
}

/** The Name tag (or the group / key pair's own name), '' if none. */
export function ownName(kind, item) {
  if (!item) return '';
  if (kind === 'group') return item.tagName || item.name || '';
  if (kind === 'keypair') return item.tags?.Name || item.name || '';
  if (kind === 'image') return item.tags?.Name || item.amiName || '';
  return item.tags?.Name || item.name || '';
}

/** The Name tag only: what renaming changes. */
export function nameTag(kind, item) {
  if (kind === 'group') return item.tagName || '';
  return item.tags?.Name || '';
}

/**
 * What to call an item: {text, suggested, why}. `suggested` is true when the
 * name is worked out from its links rather than set by you.
 */
export function displayName(ix, kind, item, depth = 0) {
  if (!item) return { text: '', suggested: false };
  const own = ownName(kind, item);
  if (own) return { text: own, suggested: false };
  const key = `${kind}:${item.id}`;
  if (ix.ec2Names?.has(key)) return ix.ec2Names.get(key);
  const s = depth < 4 ? suggestName(ix, kind, item, depth + 1) : null;
  const out = s ? { text: s.text, suggested: true, why: s.why }
    : kind === 'address' && item.publicIp ? { text: item.publicIp, suggested: false } // an address is its own best label
      : { text: item.id, suggested: false, isId: true };
  if (depth === 0) ix.ec2Names?.set(key, out);
  return out;
}

/** Plain text name of an item by id, for chips; the id if it is gone. */
export function nameOf(ix, kind, id) {
  const it = getItem(ix, kind, id);
  return it ? displayName(ix, kind, it).text : id;
}

/** A name worked out from what an item is linked to, or null. */
export function suggestName(ix, kind, item, depth = 1) {
  const e = ix.ec2;
  const nm = (k, it) => (it ? displayName(ix, k, it, depth) : null);
  switch (kind) {
    case 'volume': {
      const a = e.attachment.get(item.id);
      const inst = a && ix.instances.get(a.instanceId);
      if (inst && ownName('instance', inst)) {
        return { text: a.root ? `${ownName('instance', inst)} root disk` : `${ownName('instance', inst)} ${a.device.replace(/^\/dev\//, '')}`, why: `attached to ${ownName('instance', inst)} as ${a.device}` };
      }
      const snap = item.snapshotId && e.snapshots.get(item.snapshotId);
      const sn = nm('snapshot', snap);
      if (sn && !sn.isId) return { text: `from ${sn.text}`, why: `made from snapshot ${sn.text}` };
      return null;
    }
    case 'snapshot': {
      const date = day(item.startTime);
      const disks = e.imageDisks.get(item.id) || [];
      const o = e.origin.get(item.id);
      const img = disks[0]?.image || (o?.imageId && e.images.get(o.imageId));
      if (img) {
        const dev = disks[0]?.device || (img.blockDevices || []).find((b) => b.snapshotId === item.id)?.device || '';
        const many = (img.blockDevices || []).filter((b) => b.snapshotId).length > 1;
        return { text: `${ownName('image', img)}${many && dev ? ` ${dev.replace(/^\/dev\//, '')}` : ''}`, why: `disk of AMI ${ownName('image', img)}` };
      }
      if (o?.how === 'ami') {
        const inst = ix.instances.get(o.instanceId);
        return { text: `AMI of ${inst ? ownName('instance', inst) || inst.id : o.instanceId} ${date}`, why: `made for AMI ${o.imageId} (deregistered)` };
      }
      const vol = item.volumeId && e.volumes.get(item.volumeId);
      const vn = nm('volume', vol);
      if (vn && !vn.isId) return { text: `${vn.text} ${date}`, why: `snapshot of volume ${vn.text}` };
      if (o?.how === 'copy') {
        const src = e.snapshots.get(o.sourceSnapshotId);
        return { text: `copy of ${src ? displayName(ix, 'snapshot', src, depth).text : o.sourceSnapshotId}`, why: `copied from ${o.sourceRegion}` };
      }
      if (item.description && !o) return { text: item.description.slice(0, 120), why: 'from its description' };
      return null;
    }
    case 'eni': {
      const inst = item.instanceId && ix.instances.get(item.instanceId);
      if (inst) return { text: `${ownName('instance', inst) || inst.id} eth${item.deviceIndex ?? 0}`, why: 'attached to the instance' };
      const d = item.description || '';
      let m;
      if ((m = d.match(/^ELB (?:app|net|gwy)\/([^/]+)\//))) return { text: `Load balancer ${m[1]}`, why: 'from its description' };
      if ((m = d.match(/^ELB (\S+)$/))) return { text: `Load balancer ${m[1]}`, why: 'from its description' };
      if (/^RDSNetworkInterface/.test(d)) return { text: 'RDS database', why: 'from its description' };
      if ((m = d.match(/^AWS Lambda VPC ENI-(.+?)-[0-9a-f-]{36}$/))) return { text: `Lambda ${m[1]}`, why: 'from its description' };
      if ((m = d.match(/^Interface for NAT Gateway (nat-\S+)/))) return { text: `NAT gateway ${m[1]}`, why: 'from its description' };
      if ((m = d.match(/^VPC Endpoint Interface (vpce-\S+)/))) return { text: `VPC endpoint ${m[1]}`, why: 'from its description' };
      if (d) return { text: d.slice(0, 120), why: 'from its description' };
      return null;
    }
    case 'address': {
      const inst = item.instanceId && ix.instances.get(item.instanceId);
      if (inst && ownName('instance', inst)) return { text: `${ownName('instance', inst)} IP`, why: 'attached to the instance' };
      const n = item.eniId && e.enis.get(item.eniId);
      const nn = nm('eni', n);
      if (nn && !nn.isId) return { text: `${nn.text} IP`, why: 'attached to the network interface' };
      return null;
    }
    default:
      return null;
  }
}

/** Real description, or the Description tag where AWS has none. */
export function descriptionOf(kind, item) {
  if (!item) return { text: '', tag: false };
  const real = kind === 'group' || kind === 'snapshot' || kind === 'image' || kind === 'eni' ? item.description || '' : '';
  if (real) return { text: real, tag: false, editable: false };
  const tag = item.tags?.Description || '';
  return { text: tag, tag: !!tag, realField: kind === 'image' || kind === 'eni' };
}

/** Rough monthly cost of a volume, in dollars. */
export function volumeCost(v) {
  return (GB_MONTH[v.type] ?? 0.08) * v.size;
}

function findEc2Warnings(ix) {
  const e = ix.ec2;
  const out = [];
  const w = (level, kind, item, text) => out.push({ level, kind, id: item.id, text, region: ix.region });
  for (const v of ix.raw.volumes) {
    if (v.state === 'available') w('medium', 'volume', v, `Not attached to anything (about $${volumeCost(v).toFixed(2)} a month for ${v.size} GiB ${v.type})`);
    if (!v.encrypted) w('info', 'volume', v, 'Not encrypted');
  }
  for (const a of ix.raw.addresses) {
    if (!a.associationId && !a.instanceId && !a.eniId) w('medium', 'address', a, `Not attached to anything (about $${IPV4_MONTH.toFixed(2)} a month)`);
  }
  for (const s of ix.raw.snapshots) {
    const volGone = !s.volumeId || !e.volumes.has(s.volumeId);
    const inAmi = (e.imageDisks.get(s.id) || []).length > 0;
    if (volGone && !inAmi) {
      const o = e.origin.get(s.id);
      w('info', 'snapshot', s, o?.how === 'ami' ? 'Left over from a deregistered AMI' : s.volumeId ? 'Its volume is gone and no AMI uses it' : 'No volume and no AMI uses it');
    }
  }
  for (const a of ix.raw.images) {
    if (a.mine && !(e.instancesByImage.get(a.id) || []).length) w('info', 'image', a, 'No instance here runs from it');
  }
  for (const k of ix.raw.keyPairs) {
    if (!(e.instancesByKey.get(k.name) || []).length) w('info', 'keypair', k, 'No instance here uses it');
  }
  for (const i of ix.raw.instances) {
    if (!i.name && i.state !== 'terminated') w('info', 'instance', i, 'Has no Name');
  }
  const rank = { high: 0, medium: 1, info: 2 };
  out.sort((a, b) => rank[a.level] - rank[b.level]);
  return out;
}

/** Text the search box looks in. */
export function ec2SearchText(ix, kind, item) {
  const e = ix.ec2;
  const n = displayName(ix, kind, item);
  const parts = [item.id, n.text, ownName(kind, item), item.description, item.tags?.Description, item.publicIp, item.privateIp, item.type, item.state, item.amiName, item.device];
  if (kind === 'instance') {
    parts.push(nameOf(ix, 'image', item.imageId), item.keyName, ...item.groups.map((g) => nameOf(ix, 'group', g)));
    for (const d of e.disksByInstance.get(item.id) || []) parts.push(d.volumeId, nameOf(ix, 'volume', d.volumeId));
  }
  if (kind === 'volume') {
    const a = e.attachment.get(item.id);
    if (a) parts.push(a.instanceId, nameOf(ix, 'instance', a.instanceId), a.device);
    if (item.snapshotId) parts.push(item.snapshotId, nameOf(ix, 'snapshot', item.snapshotId));
  }
  if (kind === 'snapshot') {
    if (item.volumeId) parts.push(item.volumeId, nameOf(ix, 'volume', item.volumeId));
    for (const d of e.imageDisks.get(item.id) || []) parts.push(d.image.id, ownName('image', d.image));
  }
  if (kind === 'image') for (const i of e.instancesByImage.get(item.id) || []) parts.push(i.id, i.name);
  if (kind === 'address' || kind === 'eni') {
    if (item.instanceId) parts.push(item.instanceId, nameOf(ix, 'instance', item.instanceId));
    if (kind === 'eni') parts.push(...item.groups.map((g) => nameOf(ix, 'group', g)));
  }
  if (kind === 'keypair') for (const i of e.instancesByKey.get(item.name) || []) parts.push(i.id, i.name);
  return parts.filter(Boolean).join(' ').toLowerCase();
}

/** The AWS console page for an item; opens in the region it lives in. */
export function consoleUrl(region, kind, id, item) {
  const base = `https://${region}.console.aws.amazon.com`;
  const ec2 = `${base}/ec2/home?region=${region}#`;
  const q = encodeURIComponent(id);
  switch (kind) {
    case 'instance': return `${ec2}InstanceDetails:instanceId=${q}`;
    case 'image': return `${ec2}ImageDetails:imageId=${q}`;
    case 'volume': return `${ec2}VolumeDetails:volumeId=${q}`;
    case 'snapshot': return `${ec2}SnapshotDetails:snapshotId=${q}`;
    case 'group': return `${ec2}SecurityGroup:groupId=${q}`;
    case 'address': return `${ec2}ElasticIpDetails:AllocationId=${q}`;
    case 'keypair': return `${ec2}KeyPairs:search=${encodeURIComponent(item?.name || id)}`;
    case 'eni': return `${ec2}NetworkInterface:networkInterfaceId=${q}`;
    case 'db': return `${base}/rds/home?region=${region}#database:id=${q};is-cluster=false`;
    default: return `${ec2}Home:`;
  }
}
