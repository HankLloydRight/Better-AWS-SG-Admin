// IPv4/IPv6 CIDR helpers (BigInt based), shared by labels, warnings and edits.

export function parseCidr(text) {
  if (typeof text !== 'string') return null;
  const [ip, lenText] = text.trim().split('/');
  const v6 = ip.includes(':');
  const bits = v6 ? 128 : 32;
  const addr = v6 ? parse6(ip) : parse4(ip);
  if (addr === null) return null;
  let len = bits;
  if (lenText !== undefined) {
    if (!/^\d{1,3}$/.test(lenText) || Number(lenText) > bits) return null;
    len = Number(lenText);
  }
  const shift = BigInt(bits - len);
  const net = (addr >> shift) << shift;
  return { v6, bits, len, net, key: `${v6 ? 6 : 4}:${net}/${len}` };
}

function parse4(s) {
  const parts = s.split('.');
  if (parts.length !== 4) return null;
  let n = 0n;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p) || Number(p) > 255) return null;
    n = (n << 8n) | BigInt(Number(p));
  }
  return n;
}

function parse6(s) {
  if (!/^[0-9a-fA-F:.]+$/.test(s)) return null;
  let tail4 = null;
  const lastColon = s.lastIndexOf(':');
  if (s.slice(lastColon + 1).includes('.')) {
    tail4 = parse4(s.slice(lastColon + 1));
    if (tail4 === null) return null;
    s = s.slice(0, lastColon + 1) + '0:0';
  }
  const halves = s.split('::');
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(':') : [];
  const tail = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const missing = 8 - head.length - tail.length;
  if (halves.length === 1 ? missing !== 0 : missing < 1) return null;
  const groups = [...head, ...Array(halves.length === 2 ? missing : 0).fill('0'), ...tail];
  let n = 0n;
  for (const g of groups) {
    if (!/^[0-9a-fA-F]{1,4}$/.test(g)) return null;
    n = (n << 16n) | BigInt(parseInt(g, 16));
  }
  if (tail4 !== null) n = ((n >> 32n) << 32n) | tail4;
  return n;
}

/** True if network `outer` contains all of `inner` (both parsed). */
export function contains(outer, inner) {
  if (!outer || !inner || outer.v6 !== inner.v6 || outer.len > inner.len) return false;
  const shift = BigInt(outer.bits - outer.len);
  return (inner.net >> shift) === (outer.net >> shift);
}

export function isEveryone(c) {
  return !!c && c.len === 0;
}

/** Address as a single-host CIDR: "1.2.3.4" -> "1.2.3.4/32". */
export function hostCidr(ip) {
  return ip.includes(':') ? `${ip}/128` : `${ip}/32`;
}

export function isPrivate(c) {
  if (!c) return false;
  const nets = c.v6 ? ['fc00::/7', 'fe80::/10'] : ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10'];
  return nets.some((n) => contains(parseCidr(n), c));
}
