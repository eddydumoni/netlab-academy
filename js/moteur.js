// NetLab Academy. © 2026 Eddy Dumoni. Tous droits réservés. Voir LICENSE.
// Moteur réseau : équipements, câbles et circulation réelle des trames et des paquets.
// Le plan de contrôle (STP, OSPF, BGP, table de routage) est dans controle.js.
import { ip2n, n2ip, inNet, bcast, wmatch, netOf } from './ip.js';
import { calcule, lookup, ifUp, portVlans, opTrunk, l2reach, logical } from './controle.js';

const BC = 'ffffffffffff';
export const KINDS = {
  router: { nom: 'Routeur', pre: 'R', ifs: ['GigabitEthernet0/0', 'GigabitEthernet0/1', 'GigabitEthernet0/2', 'GigabitEthernet0/3'] },
  switch: { nom: 'Switch', pre: 'SW', ifs: [1, 2, 3, 4, 5, 6, 7, 8].map(i => 'GigabitEthernet0/' + i) },
  firewall: { nom: 'Pare-feu', pre: 'FW', ifs: ['GigabitEthernet0/0', 'GigabitEthernet0/1', 'GigabitEthernet0/2', 'GigabitEthernet0/3'] },
  linux: { nom: 'PC Linux', pre: 'PC', ifs: ['eth0'] },
  windows: { nom: 'PC Windows', pre: 'WIN', ifs: ['Ethernet0'] },
  server: { nom: 'Serveur Linux', pre: 'SRV', ifs: ['eth0'] },
};
export const isHost = d => d.kind === 'linux' || d.kind === 'windows' || d.kind === 'server';
export const l3dev = d => d.kind === 'router' || d.kind === 'firewall' || (d.kind === 'switch' && d.ipRouting);

export const newNet = () => ({ devs: {}, links: [], macSeq: 1, linkSeq: 1, hist: [], clock: 0 });

const newMac = net => '0c1a' + (net.macSeq++ * 0x107 + 0x2b0000).toString(16).padStart(8, '0');
export const newIf = (net, n, k = 'phys', x = {}) => ({ n, k, shut: false, ip: null, len: null, mac: newMac(net), rx: 0, tx: 0, drop: 0, ...x });

export function baseDev(net, id, kind) {
  const d = {
    id, kind, hostname: id, power: true, ifs: {}, vlans: {}, stp: { prio: {}, off: {} }, ipRouting: kind === 'router' || kind === 'firewall',
    statics: [], acls: {}, nat: { rules: [], pools: {} }, ospf: {}, eigrp: {}, bgp: null, rmaps: {}, plists: {}, secret: null, users: {}, rsa: true, dhcp: { pools: {}, excl: [] }, crypto: { pol: {}, keys: {}, ts: {}, prof: {} },
    objs: {}, agroups: {}, vty: { transport: 'none', acl: null, login: 'login', pass: null }, http: false, dns: [], records: {}, services: [], startup: null,
    rt: { mac: [], arp: {}, nat: [], conns: [], logs: [], pend: {} },
  };
  for (const n of KINDS[kind].ifs) d.ifs[n] = newIf(net, n, 'phys', kind === 'switch'
    ? { sw: true, mode: 'auto', av: 1, nv: 1, allow: null } : { shut: kind === 'router' || kind === 'firewall' });
  if (kind === 'switch') { d.vlans[1] = 'default'; d.ifs.Vlan1 = newIf(net, 'Vlan1', 'svi', { shut: true, vlan: 1 }); }
  if (kind === 'server') d.services = [{ proto: 'tcp', port: 22, name: 'ssh' }];
  return d;
}
export function addDev(net, id, kind, x = 0, y = 0) {
  const d = baseDev(net, id, kind); d.x = x; d.y = y;
  net.devs[id] = d; touch(net); return d;
}
export function delDev(net, id) {
  net.links = net.links.filter(l => l.a.d !== id && l.b.d !== id); delete net.devs[id]; touch(net);
}
export const linkAt = (net, d, i) => net.links.find(l => (l.a.d === d && l.a.i === i) || (l.b.d === d && l.b.i === i));
export const peerOf = (net, d, i) => {
  const l = linkAt(net, d, i); if (!l) return null;
  const p = l.a.d === d && l.a.i === i ? l.b : l.a; return { d: p.d, i: p.i, l };
};
export function addLink(net, ad, ai, bd, bi, x = {}) {
  if (linkAt(net, ad, ai) || linkAt(net, bd, bi) || ad === bd) return null;
  const l = { id: 'L' + net.linkSeq++, a: { d: ad, i: ai }, b: { d: bd, i: bi }, lat: x.wan ? 8 : 0.2, wan: !!x.wan };
  net.links.push(l); touch(net); return l;
}
export const freeIf = (net, id) => Object.values(net.devs[id].ifs).find(i => i.k === 'phys' && !linkAt(net, id, i.n))?.n;
export function touch(net) { net.cp = null; }
export function cp(net) { if (!net.cp) calcule(net); return net.cp; }
export const log = (net, d, m) => { d.rt.logs.push({ t: Date.now(), m }); if (d.rt.logs.length > 200) d.rt.logs.shift(); };

// L'état à sauvegarder : tout sauf les calculs et les échanges en cours.
export const save = net => JSON.stringify(net, (k, v) => ['cp', 'q', 'probe', 'trace', 'steps', 'onFrame', 'capt', 'prev', 'events'].includes(k) ? undefined : k === 'pend' ? {} : v);
// Une sauvegarde d'une ancienne version est complétée avec les champs ajoutés depuis.
export const load = s => {
  const n = typeof s === 'string' ? JSON.parse(s) : s;
  for (const d of Object.values(n.devs)) { const b = baseDev({ macSeq: 0 }, d.id, d.kind); for (const k in b) if (d[k] === undefined) d[k] = b[k]; d.vty = { ...b.vty, ...d.vty }; }
  return n;
};

// ---------- File d'événements ----------
const at = (net, dt, f) => {
  const e = { t: net.clock + dt, f }, q = net.q; let i = q.length;
  while (i && q[i - 1].t > e.t) i--;
  q.splice(i, 0, e);
};
export function run(net) {
  let n = 0;
  while (net.q.length) {
    if (++n > 5000) { net.storm = true; net.q = []; step(net, null, 'Tempête de diffusion : une boucle de niveau 2 sature le réseau', 'ko'); break; }
    const e = net.q.shift(); net.clock = e.t; e.f();
  }
}
export function begin(net) { cp(net); net.q = []; net.trace = []; net.steps = []; net.storm = false; net.t0 = net.clock; }
const step = (net, d, m, k = 'ok') => { if (net.steps.length < 80) net.steps.push({ d: d?.id, m, k, t: net.clock - net.t0 }); };
const dropped = (net, d, i, m) => { if (i) i.drop++; step(net, d, m, 'ko'); };

// ---------- Niveau 2 ----------
function transmit(net, d, i, fr) {
  const c = net.cp;
  if (i.k === 'po') { const m = Object.values(d.ifs).find(x => c.lag[d.id + '|' + x.n] === i.n); if (!m) return; i.tx++; i = m; }
  const l = linkAt(net, d.id, i.n);
  if (!l || !c.up[d.id + '|' + i.n]) return;
  i.tx++;
  const p = l.a.d === d.id && l.a.i === i.n ? l.b : l.a;
  net.onFrame?.(d, i, fr, 'out');
  if (net.capt) { net.capt.push({ n: net.captN = (net.captN || 0) + 1, t: net.clock, l: l.id, from: d.id, to: p.d, fr: { ...fr, p: { ...fr.p } } }); if (net.capt.length > 600) net.capt.shift(); }
  if (net.trace.length < 400) net.trace.push({ t: net.clock - net.t0, l: l.id, from: d.id, to: p.d, k: fr.et === 'arp' ? 'arp' : fr.p.proto });
  at(net, l.lat, () => receive(net, net.devs[p.d], net.devs[p.d].ifs[p.i], { ...fr, p: { ...fr.p } }));
}
function receive(net, d, i, fr) {
  const c = net.cp; if (!c.up[d.id + '|' + i.n]) return;
  i.rx++; net.onFrame?.(d, i, fr, 'in');
  if (i.sw) {
    const po = c.lag[d.id + '|' + i.n], port = po ? d.ifs[po] : i;
    if (po) port.rx++;
    const v = ingress(net, d, port, fr.tag);
    if (v === null) return dropped(net, d, i, `${short(i.n)} : trame du VLAN ${fr.tag ?? 'natif'} refusée sur ce port`);
    if (!portSec(net, d, port, v, fr)) return;
    if (!c.fwd(d, port.n, v)) return;
    return bridge(net, d, v, port.n, { ...fr, tag: null });
  }
  let li = i;
  if (fr.tag != null) { li = Object.values(d.ifs).find(x => x.k === 'sub' && x.parent === i.n && x.vlan === fr.tag && !x.native); if (!li) return dropped(net, d, i, `${short(i.n)} : aucune sous-interface pour le VLAN ${fr.tag}`); }
  else { const nat = Object.values(d.ifs).find(x => x.k === 'sub' && x.parent === i.n && x.native); if (nat) li = nat; }
  if (li !== i) { if (!c.up[d.id + '|' + li.n]) return; li.rx++; }
  l3frame(net, d, li, fr);
}
export function ingress(net, d, p, tag) {
  const vs = portVlans(net, d, p);
  if (opTrunk(net, d, p)) { const v = tag ?? p.nv; return vs.has(v) ? v : null; }
  return tag == null || tag === p.av ? (vs.has(p.av) ? p.av : null) : null;
}
function portSec(net, d, i, v, fr) {
  const s = i.ps; if (!s?.on || opTrunk(net, d, i)) return true;
  if (s.macs.some(m => m.m === fr.s)) return true;
  if (s.macs.length < s.max) { s.macs.push({ m: fr.s, v, k: s.sticky ? 'SecureSticky' : 'SecureDynamic' }); return true; }
  s.last = fr.s; if (s.viol !== 'protect') s.count = (s.count || 0) + 1;
  if (s.viol === 'shutdown') {
    i.err = 'psecure-violation'; log(net, d, `%PM-4-ERR_DISABLE: psecure-violation error detected on ${short(i.n)}, putting ${short(i.n)} in err-disable state`);
    net.cp = null; cp(net);
  }
  if (s.viol !== 'protect') log(net, d, `%PORT_SECURITY-2-PSECURE_VIOLATION: Security violation occurred, caused by MAC address ${fr.s.slice(0, 4)}.${fr.s.slice(4, 8)}.${fr.s.slice(8)} on port ${i.n}.`);
  dropped(net, d, i, `${short(i.n)} : adresse MAC refusée par port-security`); return false;
}
function bridge(net, d, v, from, fr) {
  const c = net.cp, tbl = d.rt.mac;
  if (from) {
    const e = tbl.find(m => m.v === v && m.m === fr.s);
    if (e) e.i = from; else tbl.push({ v, m: fr.s, i: from });
  }
  const svi = d.ifs['Vlan' + v];
  if (svi && c.up[d.id + '|' + svi.n] && from && (fr.d === svi.mac || fr.d === BC || vips(net, d, svi).some(h => h.mac === fr.d))) { svi.rx++; l3frame(net, d, svi, { ...fr, p: { ...fr.p } }); if (fr.d !== BC) return; }
  const send = p => {
    if (p.n === from || !c.fwd(d, p.n, v) || !portVlans(net, d, p).has(v)) return false;
    transmit(net, d, p, { ...fr, tag: opTrunk(net, d, p) && v !== p.nv ? v : null }); return true;
  };
  const e = fr.d !== BC && tbl.find(m => m.v === v && m.m === fr.d);
  if (e) { if (e.i !== from) send(d.ifs[e.i]); return; }
  for (const p of logical(net, d)) send(p);
}
export const short = n => n.replace('GigabitEthernet', 'Gi').replace('Port-channel', 'Po').replace('Loopback', 'Lo').replace('Vlan', 'Vl').replace('Tunnel', 'Tu');

function sendL2(net, d, i, fr) {
  i.tx++;
  if (i.k === 'svi') return bridge(net, d, i.vlan, null, { ...fr, tag: null });
  if (i.k === 'sub') return transmit(net, d, d.ifs[i.parent], { ...fr, tag: i.native ? null : i.vlan });
  i.tx--; transmit(net, d, i, { ...fr, tag: null });
}

// Adresses virtuelles HSRP dont cette interface est le routeur actif.
export const vips = (net, d, i) => net.cp.hs[d.id + '|' + i.n]?.filter(h => h.st === 'Active') || [];
export const mine = (net, d, a) => owns(d, a) || Object.values(d.ifs).some(i => i.hsrp && vips(net, d, i).some(h => h.ip === a));

// ---------- ARP ----------
function l3frame(net, d, i, fr) {
  if (fr.et === 'arp') {
    const a = fr.p; if (i.ip === null) return;
    const onLink = inNet(a.sip, i.ip, i.len);
    if (a.sip && onLink && (a.tip === i.ip || d.rt.arp[a.sip])) d.rt.arp[a.sip] = { m: a.smac, i: i.n };
    const vip = i.hsrp && vips(net, d, i).find(h => h.ip === a.tip); if (vip && a.op === 1) return sendL2(net, d, i, { s: vip.mac, d: a.smac, et: 'arp', p: { op: 2, sip: a.tip, smac: vip.mac, tip: a.sip, tmac: a.smac } });
    if (a.op === 1 && a.tip === i.ip && a.sip !== i.ip) sendL2(net, d, i, { s: i.mac, d: a.smac, et: 'arp', p: { op: 2, sip: i.ip, smac: i.mac, tip: a.sip, tmac: a.smac } });
    if (a.op === 2 && d.rt.pend[a.sip]) { const l = d.rt.pend[a.sip]; delete d.rt.pend[a.sip]; for (const p of l) sendL2(net, d, p.i, { s: p.i.mac, d: a.smac, et: 'ip', p: p.pkt }); }
    return;
  }
  if (fr.d !== i.mac && fr.d !== BC && !(i.hsrp && vips(net, d, i).some(h => h.mac === fr.d))) return;
  ipIn(net, d, i, fr.p);
}
function l3send(net, d, i, nh, pkt) {
  if (i.k === 'tun') return tunnelOut(net, d, i, pkt);
  if (i.k === 'loop') return;
  const e = d.rt.arp[nh];
  if (e && e.i === i.n) return sendL2(net, d, i, { s: i.mac, d: e.m, et: 'ip', p: pkt });
  if (d.rt.pend[nh]) return void d.rt.pend[nh].push({ i, pkt });
  d.rt.pend[nh] = [{ i, pkt }];
  step(net, d, `cherche l'adresse MAC de ${n2ip(nh)} (ARP) sur ${short(i.n)}`, 'info');
  sendL2(net, d, i, { s: i.mac, d: BC, et: 'arp', p: { op: 1, sip: i.ip, smac: i.mac, tip: nh, tmac: '000000000000' } });
  at(net, 3000, () => {
    const l = d.rt.pend[nh]; if (!l) return; delete d.rt.pend[nh];
    dropped(net, d, i, `aucune réponse ARP de ${n2ip(nh)} sur ${short(i.n)}`);
    for (const p of l) icmpErr(net, d, p.pkt, 'unreach', 'host', i);
  });
}

// ---------- Niveau 3 ----------
export const owns = (d, a) => Object.values(d.ifs).some(i => i.ip === a && !i.shut);
const flow = p => `${p.proto.toUpperCase()} ${n2ip(p.src)}${p.sport != null && p.proto !== 'icmp' ? ':' + p.sport : ''} vers ${n2ip(p.dst)}${p.dport != null && p.proto !== 'icmp' ? ':' + p.dport : ''}`;

export function aclEval(d, name, p) {
  const a = d.acls[name]; if (!a || !a.rules.length) return { act: 'permit', none: true };
  const port = (o, v) => !o || (o.op === 'eq' ? v === o.a : o.op === 'gt' ? v > o.a : o.op === 'lt' ? v < o.a : o.op === 'neq' ? v !== o.a : v >= o.a && v <= o.b);
  for (const r of a.rules) {
    if (r.remark) continue;
    if (!wmatch(p.src, r.src, r.swc)) continue;
    if (a.type === 'ext') {
      if (r.proto !== 'ip' && r.proto !== p.proto) continue;
      if (!wmatch(p.dst, r.dst, r.dwc)) continue;
      if ((r.sport || r.dport) && !(port(r.sport, p.sport) && port(r.dport, p.dport))) continue;
      if (r.est && !/[AR]/.test(p.fl || '')) continue;
      if (r.icmp && r.icmp !== { echo: 'echo', reply: 'echo-reply', unreach: 'unreachable', ttl: 'time-exceeded' }[p.type]) continue;
    }
    return { act: r.act, r };
  }
  return { act: 'deny', implicit: true };
}
function acl(net, d, i, dir, p) {
  const n = dir === 'in' ? i.ain : i.aout; if (!n || d.kind === 'firewall') return true;
  const e = aclEval(d, n, p); if (e.r) e.r.hits = (e.r.hits || 0) + 1;
  if (e.act === 'permit') return true;
  dropped(net, d, i, `${flow(p)} bloqué par l'ACL ${n} (${dir === 'in' ? 'entrée' : 'sortie'} de ${short(i.n)}${e.implicit ? ', refus implicite' : ', règle ' + e.r.seq})`);
  if (dir === 'in' || true) icmpErr(net, d, p, 'unreach', 'admin', i);
  return false;
}
function icmpErr(net, d, p, type, code, i) {
  if (p.proto === 'icmp' && p.type !== 'echo') return;
  const orig = { src: p.src, dst: p.dst, proto: p.proto, sport: p.sport, dport: p.dport };
  if (owns(d, p.src) && p.origin === d.id) return deliverErr(net, d, { type, code, orig, src: i?.ip ?? p.src, ttl: 64 });
  if (d.kind === 'firewall') return;
  const r = lookup(net, d, p.src); if (!r) return;
  const src = type === 'ttl' && i?.ip ? i.ip : d.ifs[r.ifn].ip ?? i?.ip; if (src == null) return;
  ipOut(net, d, { src, dst: p.src, proto: 'icmp', type, code, orig, ttl: 255 });
}
export function ipOut(net, d, p) {
  const r = lookup(net, d, p.dst);
  if (!r) { step(net, d, `aucune route vers ${n2ip(p.dst)}`, 'ko'); if (p.origin === d.id) deliverErr(net, d, { type: 'unreach', code: 'noroute', orig: { ...p }, src: p.src }); return; }
  l3send(net, d, d.ifs[r.ifn], r.gw ?? p.dst, p);
}
function ipIn(net, d, i, p) {
  const isB = p.dst === 0xffffffff || (i.ip !== null && i.len < 31 && p.dst === bcast(i.ip, i.len));
  if (d.kind === 'firewall') return fwIn(net, d, i, p, isB);
  if (!acl(net, d, i, 'in', p)) return;
  if (i.nat === 'outside') natIn(net, d, i, p);
  if (mine(net, d, p.dst) || isB) return local(net, d, i, p);
  if (!l3dev(d)) return isHost(d) ? undefined : dropped(net, d, i, `${flow(p)} ignoré : le routage n'est pas actif (ip routing)`);
  if (p.ttl <= 1) { step(net, d, 'TTL expiré, réponse ICMP « time exceeded »', 'info'); return icmpErr(net, d, p, 'ttl', '', i); }
  p.ttl--;
  const r = lookup(net, d, p.dst);
  if (!r) { dropped(net, d, i, `aucune route vers ${n2ip(p.dst)}`); return icmpErr(net, d, p, 'unreach', 'net', i); }
  const o = d.ifs[r.ifn];
  if (i.nat === 'inside' && o.nat === 'outside') natOut(net, d, o, p);
  if (!acl(net, d, o, 'out', p)) return;
  step(net, d, `${flow(p)} : route ${n2ip(r.net)}/${r.len} (${r.src}) par ${short(o.n)}${r.gw ? ' via ' + n2ip(r.gw) : ''}`);
  l3send(net, d, o, r.gw ?? p.dst, p);
}

// ---------- NAT Cisco IOS ----------
const newPort = (tbl, proto, ig, want) => { let p = want; while (tbl.some(e => e.proto === proto && e.ig === ig && e.igp === p)) p = p >= 65000 ? 1024 : p + 1; return p; };
function natOut(net, d, o, p) {
  const T = d.rt.nat, err = p.proto === 'icmp' && p.orig;
  if (err) { const e = T.find(e => e.proto === p.orig.proto && e.il === p.orig.dst && e.ilp === p.orig.dport); if (e) { p.orig = { ...p.orig, dst: e.ig }; if (p.src === e.il) p.src = e.ig; } }
  const ex = T.find(e => e.proto === p.proto && e.il === p.src && e.ilp === p.sport && e.og === p.dst && e.ogp === p.dport);
  const put = e => { step(net, d, `NAT : ${n2ip(p.src)}:${p.sport ?? ''} devient ${n2ip(e.ig)}:${e.igp ?? ''}`, 'info'); p.src = e.ig; if (e.igp != null) p.sport = e.igp; };
  if (ex) return put(ex);
  for (const r of d.nat.rules) {
    const e = { proto: p.proto, il: p.src, ilp: p.sport, og: p.dst, ogp: p.dport };
    if (r.t === 'static') {
      if (r.il !== p.src || (r.proto && (r.proto !== p.proto || r.ilp !== p.sport))) continue;
      e.ig = r.ig ?? d.ifs[r.igIf]?.ip; e.igp = r.proto ? r.igp : p.sport;
    } else {
      if (aclEval(d, r.acl, p).act !== 'permit' || !d.acls[r.acl]?.rules.length) continue;
      if (r.pool) {
        const pl = d.nat.pools[r.pool]; if (!pl) continue;
        if (r.over) e.ig = pl.a; else { e.ig = T.find(x => x.il === p.src && x.pool === r.pool)?.ig; for (let a = pl.a; e.ig == null && a <= pl.b; a++) if (!T.some(x => x.ig === a)) e.ig = a; if (e.ig == null) return void step(net, d, `NAT : le pool ${r.pool} est épuisé`, 'ko'); e.pool = r.pool; }
      } else e.ig = d.ifs[r.ifn]?.ip;
      if (e.ig == null) continue;
      e.igp = r.over && p.sport != null ? newPort(T, p.proto, e.ig, p.sport) : p.sport;
    }
    r.hits = (r.hits || 0) + 1; T.push(e); if (T.length > 300) T.shift(); return put(e);
  }
}
function natIn(net, d, i, p) {
  const T = d.rt.nat;
  if (p.proto === 'icmp' && p.orig) {
    const e = T.find(e => e.proto === p.orig.proto && e.ig === p.orig.src && e.igp === p.orig.sport);
    if (e) { p.dst = e.il; p.orig = { ...p.orig, src: e.il, sport: e.ilp }; } return;
  }
  const port = p.dport, e = T.find(e => e.proto === p.proto && e.ig === p.dst && e.igp === port && e.og === p.src);
  const put = (il, ilp) => { step(net, d, `NAT : ${n2ip(p.dst)}:${port ?? ''} est rendu à ${n2ip(il)}:${ilp ?? ''}`, 'info'); p.dst = il; if (ilp != null) p.dport = ilp; };
  if (e) return put(e.il, e.ilp);
  for (const r of d.nat.rules) if (r.t === 'static') {
    const ig = r.ig ?? d.ifs[r.igIf]?.ip;
    if (ig !== p.dst || (r.proto && (r.proto !== p.proto || r.igp !== port))) continue;
    const il = r.il, ilp = r.proto ? r.ilp : port; r.hits = (r.hits || 0) + 1;
    T.push({ proto: p.proto, il, ilp, ig, igp: port, og: p.src, ogp: p.sport }); return put(il, ilp);
  }
}

// ---------- Pare-feu à états ----------
const fwLog = (net, d, i, p, m, why) => { log(net, d, m); dropped(net, d, i, `${flow(p)} refusé : ${why}`); };
export function fwDecide(net, d, i, p) {
  if (!i.nameif) return { ok: false, why: `l'interface ${short(i.n)} n'a pas de zone (nameif)` };
  let dst = p.dst, dport = p.dport, un = null;
  for (const r of d.nat.rules) if (r.t === 'ostatic' && (r.to === i.nameif || r.to === 'any')) {
    const ig = r.igIf ? i.ip : r.ig; if (ig !== p.dst || (r.proto && (r.proto !== p.proto || r.igp !== p.dport))) continue;
    dst = d.objs[r.obj]?.host; if (dst == null) continue; if (r.proto) dport = r.ilp; un = r; break;
  }
  const r = lookup(net, d, dst); if (!r) return { ok: false, why: `aucune route vers ${n2ip(dst)}` };
  const o = d.ifs[r.ifn]; if (!o.nameif) return { ok: false, why: `l'interface de sortie ${short(o.n)} n'a pas de zone` };
  const q = { ...p, dst, dport }, an = d.agroups[i.nameif]; let rule = null;
  if (an) {
    const e = aclEval(d, an, q); rule = e.r;
    if (e.act !== 'permit') return { ok: false, acl: an, rule, o, why: `règle ${e.implicit ? 'implicite de fin' : e.r.seq} de l'ACL ${an}` };
  } else if (!(i.sec > o.sec) && !(i.sec === o.sec && d.sameSec)) return { ok: false, implicit: true, o, why: `niveau de sécurité ${i.sec} (${i.nameif}) vers ${o.sec} (${o.nameif}), aucune ACL ne l'autorise` };
  let src = p.src, sport = p.sport, sn = null;
  for (const pass of ['odyn', 'ostatic', 'obj']) {
    for (const x of d.nat.rules) {
      if (sn || (x.t === 'dyn' ? (x.obj ? 'obj' : 'odyn') : x.t) !== pass) continue;
      const ob = x.obj && d.objs[x.obj];
      if (x.t === 'ostatic') {
        if (x.from !== i.nameif || x.to !== o.nameif || ob?.host !== p.src || (x.proto && (x.proto !== p.proto || x.ilp !== p.sport))) continue;
        src = x.igIf ? o.ip : x.ig; if (x.proto) sport = x.igp; sn = x;
      } else {
        if ((x.from !== i.nameif && x.from !== 'any') || x.to !== o.nameif) continue;
        if (x.obj && !(ob?.host === p.src || (ob?.len != null && inNet(p.src, ob.net, ob.len)))) continue;
        src = o.ip; if (sport != null) sport = newPort(d.rt.conns.filter(c => c.nat).map(c => ({ proto: c.proto, ig: c.gs, igp: c.gsp })), p.proto, src, sport); sn = x;
      }
    }
  }
  return { ok: true, o, r, dst, dport, src, sport, un, sn, acl: an, rule };
}
function fwIn(net, d, i, p, isB) {
  if (isB) return;
  const C = d.rt.conns;
  if (p.proto === 'icmp' && p.orig) {
    const c = C.find(c => c.proto === p.orig.proto && ((c.gs === p.orig.src && c.gsp === p.orig.sport) || (c.d === p.orig.src && c.dp === p.orig.sport)));
    if (!c) return dropped(net, d, i, 'message ICMP sans connexion associée');
    if (c.gs === p.orig.src) { p.dst = c.s; p.orig = { ...p.orig, src: c.s, sport: c.sp }; }
    return ipOut(net, d, p);
  }
  const f = C.find(c => c.proto === p.proto && c.s === p.src && c.sp === p.sport && c.gd === p.dst && c.gdp === p.dport);
  if (f && !(p.fl === 'S')) { p.src = f.gs; p.sport = f.gsp; p.dst = f.d; p.dport = f.dp; f.pk++; f.fl = 'UIO'; return ipOut(net, d, p); }
  const b = C.find(c => c.proto === p.proto && c.d === p.src && c.dp === p.sport && c.gs === p.dst && c.gsp === p.dport);
  if (b) { p.src = b.gd; p.sport = b.gdp; p.dst = b.s; p.dport = b.sp; b.pk++; step(net, d, `réponse autorisée : connexion déjà connue`); return ipOut(net, d, p); }
  if (p.dst === i.ip && !d.nat.rules.some(r => r.t === 'ostatic' && (r.igIf ? r.to === i.nameif : r.ig === p.dst) && (!r.proto || (r.proto === p.proto && r.igp === p.dport)))) {
    if (i.nameif && p.proto === 'icmp' && p.type === 'echo') return local(net, d, i, p);
    if (p.proto !== 'icmp') return fwLog(net, d, i, p, `%ASA-7-710005: ${p.proto.toUpperCase()} request discarded from ${n2ip(p.src)}/${p.sport} to ${i.nameif}:${n2ip(p.dst)}/${p.dport}`, 'le pare-feu n\'écoute pas ce port');
    return local(net, d, i, p);
  }
  if (owns(d, p.dst) && p.dst !== i.ip) return dropped(net, d, i, 'une interface distante du pare-feu ne répond pas');
  if (p.proto === 'tcp' && p.fl !== 'S') return fwLog(net, d, i, p, `%ASA-6-106015: Deny TCP (no connection) from ${n2ip(p.src)}/${p.sport} to ${n2ip(p.dst)}/${p.dport} on interface ${i.nameif}`, 'paquet TCP hors connexion');
  const x = fwDecide(net, d, i, p); if (x.rule) x.rule.hits = (x.rule.hits || 0) + 1;
  if (!x.ok) return fwLog(net, d, i, p, `%ASA-4-106023: Deny ${p.proto} src ${i.nameif}:${n2ip(p.src)}/${p.sport ?? 0} dst ${x.o?.nameif || '?'}:${n2ip(p.dst)}/${p.dport ?? 0}${x.acl ? ` by access-group "${x.acl}"` : ''}`, x.why);
  for (const r of [x.un, x.sn]) if (r) r.hits = (r.hits || 0) + 1;
  C.push({ proto: p.proto, s: p.src, sp: p.sport, gs: x.src, gsp: x.sport, gd: p.dst, gdp: p.dport, d: x.dst, dp: x.dport, fi: i.nameif, fo: x.o.nameif, nat: x.src !== p.src || x.dst !== p.dst, pk: 1, fl: 'saA' });
  if (C.length > 200) C.shift();
  step(net, d, `${flow(p)} autorisé de ${i.nameif} vers ${x.o.nameif}${x.sn ? `, source traduite en ${n2ip(x.src)}` : ''}${x.un ? `, destination traduite en ${n2ip(x.dst)}` : ''}`);
  Object.assign(p, { src: x.src, sport: x.sport, dst: x.dst, dport: x.dport });
  l3send(net, d, x.o, x.r.gw ?? p.dst, p);
}

// ---------- Tunnels GRE et IPsec ----------
function tunnelOut(net, d, i, pkt) {
  const t = net.cp.tun[d.id + '|' + i.n]; if (!t?.up) return dropped(net, d, i, `${short(i.n)} est inactif : ${t?.why || ''}`);
  i.tx++; i.enc = (i.enc || 0) + 1;
  step(net, d, `${i.prot ? 'chiffre' : 'encapsule'} le paquet dans ${short(i.n)} vers ${n2ip(t.dst)}`, 'info');
  const o = { src: t.src, dst: t.dst, proto: i.prot ? 'esp' : 'gre', ttl: 255, inner: pkt };
  const r = lookup(net, d, t.dst); if (r) l3send(net, d, d.ifs[r.ifn], r.gw ?? t.dst, o);
}

// ---------- Réception locale et services ----------
export const listening = d => {
  const s = d.services.filter(x => !x.off).map(x => ({ ...x }));
  if (!isHost(d)) {
    if (['ssh', 'all'].includes(d.vty.transport) && d.rsa) s.push({ proto: 'tcp', port: 22, name: 'ssh', vty: 1 });
    if (['telnet', 'all'].includes(d.vty.transport)) s.push({ proto: 'tcp', port: 23, name: 'telnet', vty: 1 });
    if (d.http) s.push({ proto: 'tcp', port: 80, name: 'http' });
  }
  return s;
};
// Petite variation du temps de réponse, comme sur un vrai lien.
const rtt = (net, q) => (net.clock - q.t0) * (1 + Math.random() * .16) + Math.random() * .06;
const deliverErr = (net, d, e) => { const q = net.probe; if (q && q.d === d.id && e.orig.proto === q.proto && e.orig.sport === q.sport) q.res.push({ k: e.type, code: e.code, from: e.src, t: rtt(net, q), ttl: e.ttl }); };
function local(net, d, i, p) {
  const back = x => ipOut(net, d, { src: p.dst === 0xffffffff || !mine(net, d, p.dst) ? i.ip : p.dst, dst: p.src, proto: p.proto, ttl: d.kind === 'windows' ? 128 : isHost(d) ? 64 : 255, sport: p.dport, dport: p.sport, origin: d.id, ...x });
  if (p.proto === 'esp' || p.proto === 'gre') {
    const t = Object.values(d.ifs).find(x => x.k === 'tun' && net.cp.tun[d.id + '|' + x.n]?.up && net.cp.tun[d.id + '|' + x.n].dst === p.src && !!x.prot === (p.proto === 'esp'));
    if (!t) return dropped(net, d, i, 'tunnel inconnu, paquet ignoré');
    t.rx++; t.dec = (t.dec || 0) + 1; step(net, d, `${t.prot ? 'déchiffre' : 'décapsule'} le paquet reçu par ${short(t.n)}`, 'info'); return ipIn(net, d, t, { ...p.inner });
  }
  const q = net.probe;
  if (p.proto === 'icmp') {
    if (p.type === 'echo') { step(net, d, `répond au ping de ${n2ip(p.src)}`); return back({ type: 'reply', size: p.size }); }
    if (p.orig) return deliverErr(net, d, { type: p.type, code: p.code, orig: p.orig, src: p.src, ttl: p.ttl });
    if (q && q.d === d.id && q.proto === 'icmp' && p.dport === q.sport) q.res.push({ k: 'reply', from: p.src, t: rtt(net, q), ttl: p.ttl });
    return;
  }
  if (p.proto === 'tcp') {
    if (p.fl === 'S') {
      const s = listening(d).find(s => s.proto === 'tcp' && s.port === p.dport);
      if (s?.vty && d.vty.acl && aclEval(d, d.vty.acl, p).act !== 'permit') { step(net, d, `accès VTY refusé par l'ACL ${d.vty.acl}`, 'ko'); return back({ fl: 'RA' }); }
      step(net, d, s ? `accepte la connexion sur le port ${p.dport} (${s.name})` : `refuse la connexion : aucun service sur le port ${p.dport}`, s ? 'ok' : 'ko');
      return back({ fl: s ? 'SA' : 'RA' });
    }
    if (p.fl === 'PA' && p.req) { const s = listening(d).find(s => s.port === p.dport); return back({ fl: 'PA', body: s?.body ?? s?.name ?? '' }); }
    if (q && q.d === d.id && q.proto === 'tcp' && p.dport === q.sport) {
      if (p.fl === 'SA') { q.res.push({ k: 'open', from: p.src, t: rtt(net, q) }); back({ fl: 'A' }); if (q.req) back({ fl: 'PA', req: q.req }); }
      else if (p.fl === 'RA') q.res.push({ k: 'refused', from: p.src, t: rtt(net, q) });
      else if (p.body !== undefined) { q.res.push({ k: 'body', body: p.body }); back({ fl: 'FA' }); }
    }
    return;
  }
  if (p.proto === 'udp') {
    if (q && q.d === d.id && q.proto === 'udp' && p.dport === q.sport) return void q.res.push({ k: 'data', ans: p.ans, from: p.src, t: rtt(net, q) });
    const s = d.services.find(s => s.proto === 'udp' && s.port === p.dport && !s.off);
    if (s?.name === 'dns') { step(net, d, `répond à la requête DNS « ${p.qname} »`); return back({ ans: d.records[p.qname.toLowerCase()] ?? null, qname: p.qname }); }
    if (!s) icmpErr(net, d, p, 'unreach', 'port', i);
  }
}

// ---------- Actions de haut niveau ----------
let seq = 40000;
export function srcFor(net, d, dst) { const r = lookup(net, d, dst); return r ? { ip: d.ifs[r.ifn].ip, r } : null; }
export function probe(net, d, o) {
  // Les étapes et l'animation s'accumulent : begin() est appelé une fois par commande.
  if (!net.q) begin(net); cp(net);
  if (owns(d, o.dst)) {
    if (o.proto === 'icmp') return [{ k: 'reply', from: o.dst, t: 0.05, ttl: 64 }];
    const s = listening(d).find(s => s.port === o.dport && s.proto === o.proto);
    if (o.proto === 'tcp') return s ? [{ k: 'open', from: o.dst, t: 0.05 }, { k: 'body', body: s.body ?? s.name }] : [{ k: 'refused', from: o.dst, t: 0.05 }];
    return s?.name === 'dns' ? [{ k: 'data', ans: d.records[o.qname.toLowerCase()] ?? null, from: o.dst, t: 0 }] : [];
  }
  const s = srcFor(net, d, o.dst), sport = seq++ % 20000 + 40000;
  const q = net.probe = { d: d.id, proto: o.proto, sport, res: [], t0: net.clock, req: o.req };
  if (!s) { step(net, d, `aucune route vers ${n2ip(o.dst)}`, 'ko'); return [{ k: 'unreach', code: 'noroute', from: null }]; }
  if (s.ip == null) return [{ k: 'unreach', code: 'noroute', from: null }];
  ipOut(net, d, { src: o.src ?? s.ip, dst: o.dst, proto: o.proto, ttl: o.ttl || (d.kind === 'windows' ? 128 : isHost(d) ? 64 : 255), sport, dport: o.dport ?? (o.proto === 'icmp' ? undefined : 33434), type: o.proto === 'icmp' ? 'echo' : undefined, fl: o.proto === 'tcp' ? 'S' : undefined, size: o.size || 56, qname: o.qname, origin: d.id });
  run(net); net.probe = null; return q.res;
}
export const ping = (net, d, dst, o = {}) => probe(net, d, { proto: 'icmp', dst, ...o })[0] || { k: 'timeout' };
export function trace(net, d, dst, o = {}) {
  const hops = [];
  for (let ttl = 1; ttl <= (o.max || 30); ttl++) {
    const tries = [0, 1, 2].map(() => probe(net, d, { proto: o.proto || 'udp', dst, ttl })[0] || { k: 'timeout' }), r = tries.find(x => x.k !== 'timeout');
    hops.push({ ttl, r: r || { k: 'timeout' }, ts: tries.map(x => x.t) });
    if (r && r.k !== 'ttl') break;
    if (ttl >= 6 && hops.slice(-5).every(h => h.r.k === 'timeout')) break;
  }
  return hops;
}
export function resolve(net, d, name, server) {
  const n = ip2n(name); if (n !== null) return { ip: n };
  const s = server ?? d.dns[0]; if (s == null) return { err: 'noserver' };
  const r = probe(net, d, { proto: 'udp', dst: s, dport: 53, qname: name })[0];
  if (!r || r.k !== 'data') return { err: 'timeout', server: s };
  return r.ans == null ? { err: 'nx', server: s } : { ip: r.ans, server: s };
}
// DHCP : le client diffuse, un routeur ou un relais (ip helper-address) répond.
export function dhcp(net, d, ifn) {
  begin(net); const i = d.ifs[ifn]; if (!net.cp.up[d.id + '|' + ifn]) return { err: 'le lien est inactif' };
  const serve = (srv, rif) => {
    for (const pl of Object.values(srv.dhcp.pools)) {
      if (pl.net == null || !inNet(rif.ip, pl.net, pl.len)) continue;
      for (let a = netOf(pl.net, pl.len) + 1; a < bcast(pl.net, pl.len); a++) {
        if (srv.dhcp.excl.some(e => a >= e.a && a <= e.b)) continue;
        if (Object.values(net.devs).some(x => x !== d && owns(x, a))) continue;
        srv.dhcp.leases = (srv.dhcp.leases || []).filter(l => l.m !== i.mac && l.ip !== a); srv.dhcp.leases.push({ ip: a, m: i.mac });
        return { ip: a, len: pl.len, gw: pl.gw ?? null, dns: pl.dns || [], srv: rif.ip, by: srv.id };
      }
    }
  };
  for (const p of l2reach(net, d, ifn)) {
    const r = net.devs[p.d], rif = r.ifs[p.i]; if (rif.ip === null || !l3dev(r)) continue;
    const o = serve(r, rif); if (o) return o;
    if (rif.helper) {
      const h = Object.values(net.devs).find(x => owns(x, rif.helper));
      if (h && ping(net, r, rif.helper, { src: rif.ip }).k === 'reply') { const o = serve(h, rif); if (o) return o; }
    }
  }
  return { err: 'aucune offre reçue' };
}
export { lookup, ifUp, l2reach, opTrunk, portVlans, logical };
