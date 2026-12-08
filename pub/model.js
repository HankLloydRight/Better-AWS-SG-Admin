// Turns the raw per-region inventory into lookups, labels and warnings.
// No DOM here, so it can be tested on its own.
import { parseCidr, contains, isEveryone, hostCidr, isPrivate } from './cidr.js';

export const PORT_NAMES = {
  20: 'FTP data', 21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS', 80: 'HTTP',
  110: 'POP3', 123: 'NTP', 143: 'IMAP', 389: 'LDAP', 443: 'HTTPS', 445: 'SMB', 465: 'SMTPS',
  587: 'SMTP submission', 636: 'LDAPS', 993: 'IMAPS', 995: 'POP3S', 1433: 'SQL Server',
  1521: 'Oracle', 2049: 'NFS', 2375: 'Docker', 2376: 'Docker TLS', 3000: 'Dev server', 3306: 'MySQL',
  3389: 'RDP', 5432: 'PostgreSQL', 5439: 'Redshift', 5672: 'AMQP', 5900: 'VNC', 6379: 'Redis',
  8080: 'HTTP alt', 8443: 'HTTPS alt', 9200: 'Elasticsearch', 11211: 'Memcached', 27017: 'MongoDB',
};

const WEB_PORTS = new Set([80, 443]);

export function ruleTarget(r) {
  return r.cidr4 || r.cidr6 || r.prefixList || r.refGroup || '';
}

export function groupName(g) {
  return g ? g.tagName || g.name || g.id : '';
}

export function formatPorts(r) {
  const P = (r.proto || '').toUpperCase();
  if (r.proto === '-1') return 'All traffic';
  if (r.proto === 'tcp' || r.proto === 'udp') {
    if (r.from === 0 && r.to === 65535) return `${P} all ports`;
    if (r.from === r.to) return `${P} ${r.from}${PORT_NAMES[r.from] ? ` · ${PORT_NAMES[r.from]}` : ''}`;
    return `${P} ${r.from}–${r.to}`;
  }
  if (r.proto === 'icmp' || r.proto === 'icmpv6') {
    const name = r.proto === 'icmp' ? 'ICMP' : 'ICMPv6';
    if (r.from === -1) return `${name} all`;
    return `${name} type ${r.from}${r.to !== -1 ? ` code ${r.to}` : ''}`;
  }
  return `Protocol ${r.proto}`;
}

/** Text for the port box when editing. */
export function portsText(r) {
  if (r.proto === '-1' || !['tcp', 'udp', 'icmp', 'icmpv6'].includes(r.proto)) return '';
  if (r.proto === 'icmp' || r.proto === 'icmpv6') {
    if (r.from === -1) return 'all';
    return r.to === -1 ? `${r.from}` : `${r.from}/${r.to}`;
  }
  if (r.from === 0 && r.to === 65535) return 'all';
  return r.from === r.to ? `${r.from}` : `${r.from}-${r.to}`;
}

/** Parses the port box. Returns {from, to} or {error}. */
export function parsePorts(proto, text) {
  const t = String(text ?? '').trim().toLowerCase();
  if (proto === '-1' || !['tcp', 'udp', 'icmp', 'icmpv6'].includes(proto)) return { from: -1, to: -1 };
  if (proto === 'icmp' || proto === 'icmpv6') {
    if (t === '' || t === 'all') return { from: -1, to: -1 };
    const m = t.match(/^(\d{1,3})(?:\/(\d{1,3}))?$/);
    if (!m || +m[1] > 255 || (m[2] && +m[2] > 255)) return { error: 'ICMP: type or type/code' };
    return { from: +m[1], to: m[2] !== undefined ? +m[2] : -1 };
  }
  if (t === 'all') return { from: 0, to: 65535 };
  const byName = Object.entries(PORT_NAMES).find(([, n]) => n.toLowerCase() === t);
  if (byName) return { from: +byName[0], to: +byName[0] };
  const m = t.match(/^(\d{1,5})(?:\s*[-–]\s*(\d{1,5}))?$/);
  if (!m) return { error: 'Port: 443, 8000-8100 or all' };
  const from = +m[1];
  const to = m[2] !== undefined ? +m[2] : from;
  if (from > 65535 || to > 65535 || from > to) return { error: 'Ports go from 0 to 65535' };
  return { from, to };
}

function portsOverlap(r, lo, hi) {
  if (r.proto === '-1') return true;
  if (r.proto !== 'tcp' && r.proto !== 'udp') return false;
  return r.from <= hi && r.to >= lo;
}

/** Builds lookups for one region's inventory. */
export function indexRegion(inv, ctx) {
  const ix = {
    region: inv.region,
    raw: inv,
    groups: new Map(inv.groups.map((g) => [g.id, g])),
    rulesByGroup: new Map(),
    usedBy: new Map(), // groupId -> [{kind, id, name, sub}]
    refBy: new Map(), // groupId -> Set(groupId referring to it)
    instances: new Map(inv.instances.map((i) => [i.id, i])),
    dbs: new Map(inv.dbs.map((d) => [d.id, d])),
    vpcs: new Map(inv.vpcs.map((v) => [v.id, v])),
    prefixLists: new Map(inv.prefixLists.map((p) => [p.id, p])),
    resources: [], // instances, databases and other attached interfaces
    addressBook: [], // [{cidr parsed, label, kind}] most specific first
    warnings: [],
  };
  for (const g of inv.groups) {
    ix.rulesByGroup.set(g.id, []);
    ix.usedBy.set(g.id, []);
  }
  for (const r of inv.rules) {
    if (!ix.rulesByGroup.has(r.groupId)) ix.rulesByGroup.set(r.groupId, []);
    ix.rulesByGroup.get(r.groupId).push(r);
    if (r.refGroup) {
      if (!ix.refBy.has(r.refGroup)) ix.refBy.set(r.refGroup, new Set());
      if (r.refGroup !== r.groupId) ix.refBy.get(r.refGroup).add(r.groupId);
    }
  }
  for (const list of ix.rulesByGroup.values()) list.sort(ruleOrder);

  const attach = (gid, res) => {
    if (!ix.usedBy.has(gid)) ix.usedBy.set(gid, []);
    ix.usedBy.get(gid).push(res);
  };
  for (const i of inv.instances) {
    const res = { kind: 'instance', id: i.id, name: i.name || i.id, sub: i.state, groups: i.groups, item: i };
    if (ctx.serverIp && i.privateIp === ctx.serverIp) res.thisServer = true;
    ix.resources.push(res);
    i.groups.forEach((g) => attach(g, res));
  }
  for (const d of inv.dbs) {
    const res = { kind: 'db', id: d.id, name: d.id, sub: d.engine, groups: d.groups, item: d };
    ix.resources.push(res);
    d.groups.forEach((g) => attach(g, res));
  }
  for (const n of inv.enis) {
    if (n.instanceId || /^RDSNetworkInterface/.test(n.description)) continue;
    const res = { kind: 'eni', id: n.id, name: n.description || n.type || n.id, sub: n.type, groups: n.groups, item: n };
    ix.resources.push(res);
    n.groups.forEach((g) => attach(g, res));
  }

  // Address book for labelling rule addresses, most specific first.
  const book = [];
  const add = (cidr, label, kind) => {
    const c = parseCidr(cidr);
    if (c) book.push({ c, label, kind });
  };
  if (ctx.myIp) add(hostCidr(ctx.myIp), 'you', 'me');
  for (const i of inv.instances) {
    const nm = i.name || i.id;
    if (i.publicIp) add(hostCidr(i.publicIp), nm, 'instance');
    if (i.privateIp) add(hostCidr(i.privateIp), nm, 'instance');
    for (const ip of i.ipv6) add(hostCidr(ip), nm, 'instance');
  }
  for (const n of inv.enis) {
    if (n.instanceId) continue;
    const nm = n.description || n.id;
    if (n.publicIp) add(hostCidr(n.publicIp), nm, 'eni');
    if (n.privateIp) add(hostCidr(n.privateIp), nm, 'eni');
  }
  for (const [cidr, label] of Object.entries(ctx.labels || {})) add(cidr, label, 'label');
  for (const cidr of ctx.cloudflare || []) add(cidr, 'Cloudflare', 'cloudflare');
  for (const v of inv.vpcs) for (const cidr of v.cidrs) add(cidr, `VPC ${v.name || v.id}`, 'vpc');
  book.sort((a, b) => b.c.len - b.c.bits - (a.c.len - a.c.bits));
  ix.addressBook = book;

  ix.warnings = findWarnings(ix, ctx);
  return ix;
}

function ruleOrder(a, b) {
  const pa = a.proto === '-1' ? -2 : a.from;
  const pb = b.proto === '-1' ? -2 : b.from;
  return pa - pb || a.proto.localeCompare(b.proto) || ruleTarget(a).localeCompare(ruleTarget(b));
}

/** What a rule's address/group/list is, in words: {text, kind, title}. */
export function describeTarget(ix, r, ctx) {
  if (r.refGroup) {
    if (r.refGroup === r.groupId) return { text: 'this group', kind: 'group', title: r.refGroup };
    const g = ix.groups.get(r.refGroup);
    if (g) return { text: groupName(g), kind: 'group', title: r.refGroup, link: `#/g/${ix.region}/${g.id}` };
    const owner = r.refOwner && ix.groups.get(r.groupId)?.ownerId !== r.refOwner ? ` (account ${r.refOwner})` : '';
    return { text: `${r.refGroup}${owner}`, kind: 'unknown', title: 'Group not found in this region' };
  }
  if (r.prefixList) {
    const p = ix.prefixLists.get(r.prefixList);
    const name = p ? p.name.replace(/^com\.amazonaws\.[a-z0-9-]+\./, 'AWS ') : r.prefixList;
    return { text: name, kind: 'prefix', title: r.prefixList };
  }
  return describeCidr(ix, r.cidr4 || r.cidr6, ctx);
}

export function describeCidr(ix, cidr, ctx) {
  const c = parseCidr(cidr);
  if (!c) return { text: '', kind: 'unknown' };
  if (isEveryone(c)) return { text: 'Anyone (internet)', kind: 'world' };
  const hit = ix.addressBook.find((e) => contains(e.c, c));
  if (hit) return { text: hit.label, kind: hit.kind };
  if (isPrivate(c)) return { text: 'private network', kind: 'private' };
  return { text: '', kind: 'ip' };
}

function sensitiveName(r, ctx) {
  for (const [port, name] of Object.entries(ctx.sensitivePorts || {})) {
    if (portsOverlap(r, +port, +port)) return `${name} (${port})`;
  }
  return null;
}

function findWarnings(ix, ctx) {
  const out = [];
  const now = Date.now();
  for (const g of ix.raw.groups) {
    const rules = ix.rulesByGroup.get(g.id) || [];
    const used = (ix.usedBy.get(g.id) || []).length > 0;
    const w = (level, text, rule) => out.push({ level, text, groupId: g.id, ruleId: rule?.id, region: ix.region });

    if (!used && g.name !== 'default') {
      const refs = ix.refBy.get(g.id)?.size || 0;
      w('info', refs ? `Not attached to anything (but ${refs} other group${refs > 1 ? 's' : ''} refer to it)` : 'Not attached to anything');
    }
    for (const r of rules) {
      const c = parseCidr(r.cidr4 || r.cidr6);
      if (!r.egress && isEveryone(c)) {
        const unusedNote = used ? '' : ' (group not in use)';
        if (r.proto === '-1') w(used ? 'high' : 'medium', `All traffic open to the internet${unusedNote}`, r);
        else if (r.proto === 'tcp' || r.proto === 'udp') {
          const s = sensitiveName(r, ctx);
          if (s) w(used ? 'high' : 'medium', `${s} open to the internet${unusedNote}`, r);
          else if (!(r.from === r.to && WEB_PORTS.has(r.from)) && !(r.from === 80 && r.to === 443)) {
            w(used ? 'medium' : 'info', `${formatPorts(r)} open to the internet${unusedNote}`, r);
          }
        }
      }
      if (r.expires && Date.parse(r.expires) < now) {
        w('medium', `Expired at ${new Date(r.expires).toLocaleString()} but still present — is the expiry timer running?`, r);
      }
      if (r.refGroup && !ix.groups.has(r.refGroup) && !r.refPeering) {
        w('info', `Refers to group ${r.refGroup}, which is not in this region`, r);
      }
      const cover = rules.find((o) => o !== r && covers(o, r));
      if (cover) w('info', `Already allowed by a broader rule: ${formatPorts(cover)} ${cover.egress ? 'to' : 'from'} ${ruleTarget(cover)}`, r);
    }
  }
  const rank = { high: 0, medium: 1, info: 2 };
  out.sort((a, b) => rank[a.level] - rank[b.level]);
  return out;
}

/** True if rule `a` already allows everything rule `b` allows. */
export function covers(a, b) {
  if (a.egress !== b.egress) return false;
  if (a.proto !== '-1' && a.proto !== b.proto) return false;
  if (a.proto !== '-1') {
    if (a.proto === 'tcp' || a.proto === 'udp') {
      if (!(a.from <= b.from && a.to >= b.to)) return false;
    } else if (a.from !== -1 && (a.from !== b.from || (a.to !== -1 && a.to !== b.to))) return false;
  }
  if (a.refGroup || b.refGroup || a.prefixList || b.prefixList) {
    if (ruleTarget(a) !== ruleTarget(b)) return false;
  } else {
    const ca = parseCidr(a.cidr4 || a.cidr6);
    const cb = parseCidr(b.cidr4 || b.cidr6);
    if (!contains(ca, cb)) return false;
  }
  // Identical rules cover each other; only flag the later one.
  if (a.proto === b.proto && a.from === b.from && a.to === b.to && ruleTarget(a) === ruleTarget(b)) {
    return a.id < b.id;
  }
  return true;
}

/** Inbound rules that apply to a resource, from all its groups, by port. */
export function effectiveInbound(ix, res) {
  const rows = [];
  for (const gid of res.groups) {
    for (const r of ix.rulesByGroup.get(gid) || []) {
      if (!r.egress) rows.push({ rule: r, group: ix.groups.get(gid) });
    }
  }
  rows.sort((a, b) => ruleOrder(a.rule, b.rule));
  return rows;
}

/** Text used by the search box for a group. */
export function groupSearchText(ix, g) {
  const parts = [g.id, g.name, g.tagName, g.description, g.vpcId, ix.vpcs.get(g.vpcId)?.name];
  for (const r of ix.rulesByGroup.get(g.id) || []) {
    parts.push(ruleTarget(r), r.description, String(r.from), formatPorts(r));
  }
  for (const u of ix.usedBy.get(g.id) || []) parts.push(u.name, u.id);
  return parts.filter(Boolean).join(' ').toLowerCase();
}
