// NetLab Academy. © 2026 Eddy Dumoni. Tous droits réservés. Voir LICENSE.
// Plan de contrôle : état des liens, EtherChannel, spanning tree, OSPF, BGP, tunnels et tables de routage.
// Tout est recalculé à partir de la configuration dès qu'elle change.
import { inNet, netOf, wmatch, n2ip } from './ip.js';
import { peerOf, isHost, l3dev, aclEval, linkAt } from './moteur.js';

const K = (d, i) => d + '|' + i;
export const ifUp = (net, d, i) => !!net.cp?.up[K(d.id, i.n)];

// ---------- Ports ----------
export function opTrunk(net, d, p) {
  if (!p.sw) return false;
  if (p.mode === 'trunk') return true;
  if (p.mode === 'access') return false;
  const q = peerPort(net, d, p); if (!q || !q.p.sw) return false;
  return q.p.mode === 'trunk' || (p.mode === 'desirable' && q.p.mode !== 'access') || (p.mode === 'auto' && q.p.mode === 'desirable');
}
export function portVlans(net, d, p) {
  const ex = Object.keys(d.vlans).map(Number);
  return opTrunk(net, d, p) ? new Set(p.allow ? ex.filter(v => p.allow.includes(v)) : ex) : new Set(ex.includes(p.av) ? [p.av] : []);
}
const members = (net, d, po) => Object.values(d.ifs).filter(x => net.cp.lag[K(d.id, x.n)] === po);
export function peerPort(net, d, p) {
  if (p.k === 'po') { const m = members(net, d, p.n)[0]; return m ? peerPort1(net, d, m) : null; }
  return peerPort1(net, d, p);
}
function peerPort1(net, d, p) {
  const q = peerOf(net, d.id, p.n); if (!q) return null;
  const e = net.devs[q.d], po = net.cp.lag[K(q.d, q.i)];
  return { d: e, p: po ? e.ifs[po] : e.ifs[q.i], l: q.l };
}
// Ports logiques actifs d'un switch : les membres d'un EtherChannel comptent pour un seul port.
export const logical = (net, d) => Object.values(d.ifs).filter(p => p.sw && net.cp.up[K(d.id, p.n)] && !net.cp.lag[K(d.id, p.n)]);

function physical(net) {
  const c = net.cp, okIf = (d, i) => d.power && !i.shut && !i.err;
  for (const d of Object.values(net.devs)) for (const i of Object.values(d.ifs)) if (i.k === 'phys') {
    const q = peerOf(net, d.id, i.n);
    c.up[K(d.id, i.n)] = !!(q && !q.l.down && okIf(d, i) && okIf(net.devs[q.d], net.devs[q.d].ifs[q.i]));
  }
  // EtherChannel : les deux extrémités doivent utiliser des modes compatibles.
  const fam = m => m === 'on' ? 'on' : m === 'active' || m === 'passive' ? 'lacp' : 'pagp';
  for (const d of Object.values(net.devs)) for (const i of Object.values(d.ifs)) if (i.ch && i.k === 'phys') {
    const q = peerOf(net, d.id, i.n), j = q && net.devs[q.d].ifs[q.i], po = 'Port-channel' + i.ch.g, k = K(d.id, i.n);
    c.lagWhy[k] = !d.ifs[po] ? 'Port-channel absent' : d.ifs[po].shut ? 'Port-channel arrêté' : !c.up[k] ? 'lien inactif' : !j?.ch ? 'aucun channel-group en face'
      : fam(j.ch.m) !== fam(i.ch.m) ? 'protocoles incompatibles' : fam(i.ch.m) !== 'on' && !['active', 'desirable'].includes(i.ch.m) && !['active', 'desirable'].includes(j.ch.m) ? 'aucun côté ne lance la négociation' : '';
    if (!c.lagWhy[k] && !net.devs[q.d].ifs['Port-channel' + j.ch.g]?.shut) {
      const first = Object.values(d.ifs).find(x => c.lag[K(d.id, x.n)] === po), fq = first && peerOf(net, d.id, first.n);
      if (fq && (fq.d !== q.d || net.devs[fq.d].ifs[fq.i].ch?.g !== j.ch.g)) c.lagWhy[k] = 'le voisin est différent'; else { c.lag[k] = po; c.up[K(d.id, po)] = true; }
    }
  }
}

// ---------- Spanning tree, un arbre par VLAN ----------
const cost = p => p.cost ?? (p.k === 'po' ? 3 : 4);
export const portId = p => (p.pprio ?? 128) * 256 + (p.k === 'po' ? 64 : 0) + +p.n.match(/(\d+)$/)[1];
function stp(net) {
  const c = net.cp, sws = Object.values(net.devs).filter(d => d.kind === 'switch' && d.power);
  const vl = new Set(sws.flatMap(d => Object.keys(d.vlans).map(Number)));
  const lg = new Map(sws.map(d => [d.id, logical(net, d)])), pv = new Map(), pk = (d, p) => d.id + '|' + p.n;
  for (const d of sws) for (const p of lg.get(d.id)) pv.set(pk(d, p), portVlans(net, d, p));
  for (const v of vl) {
    const on = sws.filter(d => d.vlans[v] && !d.stp.off[v]), bid = d => [(d.stp.prio[v] ?? 32768) + v, d.ifs.Vlan1.mac];
    const less = (a, b) => { for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return a[i] < b[i]; return false; };
    const ed = new Map(on.map(d => [d.id, []]));
    for (const d of on) for (const p of lg.get(d.id)) {
      if (!pv.get(pk(d, p)).has(v)) continue;
      const q = peerPort(net, d, p); if (q && ed.has(q.d.id) && q.p.sw && pv.get(pk(q.d, q.p))?.has(v)) ed.get(d.id).push({ p, d: q.d, q: q.p });
    }
    const seen = new Set();
    for (const s of on) if (!seen.has(s.id)) {
      const comp = [s]; seen.add(s.id);
      for (const x of comp) for (const e of ed.get(x.id)) if (!seen.has(e.d.id)) { seen.add(e.d.id); comp.push(e.d); }
      const root = comp.reduce((a, b) => less(bid(b), bid(a)) ? b : a), dist = { [root.id]: 0 };
      for (let k = 0; k < comp.length; k++) for (const x of comp) for (const e of ed.get(x.id)) { const n = (dist[e.d.id] ?? 1e9) + cost(e.p); if (n < (dist[x.id] ?? 1e9)) dist[x.id] = n; }
      for (const x of comp) {
        const o = { root: bid(root), rootDev: root.id, bid: bid(x), cost: dist[x.id], rootPort: null, ports: {} };
        if (x !== root) o.rootPort = ed.get(x.id).reduce((b, e) => { const t = [dist[e.d.id] + cost(e.p), ...bid(e.d), portId(e.q), portId(e.p)]; return !b || less(t, b.t) ? { t, e } : b; }, null).e.p.n;
        for (const p of lg.get(x.id)) if (pv.get(pk(x, p)).has(v)) {
          const e = ed.get(x.id).find(e => e.p === p);
          const des = !e || less([dist[x.id], ...bid(x), portId(p)], [dist[e.d.id], ...bid(e.d), portId(e.q)]);
          const role = p.n === o.rootPort ? 'Root' : des ? 'Desg' : 'Altn';
          o.ports[p.n] = { role, st: role === 'Altn' ? 'BLK' : 'FWD', cost: cost(p), edge: !e };
        }
        (c.stp[x.id] ??= {})[v] = o;
      }
    }
  }
  c.fwd = (d, n, v) => d.stp.off[v] ? true : c.stp[d.id]?.[v]?.ports[n]?.st === 'FWD';
}

// ---------- HSRP : élection par groupe et par segment ----------
function hsrp(net) {
  const c = net.cp, all = []; c.hs = {}; net.hsA ??= {};
  for (const d of Object.values(net.devs)) for (const i of Object.values(d.ifs)) for (const [g, h] of Object.entries(i.hsrp || {})) if (h.ip != null && i.ip !== null && l3dev(d) && !i.shut) {
    const pr = Math.max(0, (h.prio ?? 100) - Object.entries(h.track || {}).reduce((a, [n, v]) => a + (d.ifs[n] && c.up[K(d.id, n)] ? 0 : v), 0));
    all.push({ d, i, g: +g, h, pr, k: K(d.id, i.n), up: !!c.up[K(d.id, i.n)] });
  }
  for (const x of all) {
    const o = { g: x.g, ip: x.h.ip, prio: x.pr, cfg: x.h.prio ?? 100, pre: !!x.h.pre, mac: '00000c07ac' + x.g.toString(16).padStart(2, '0'), st: 'Init', act: null, sby: null }; (c.hs[x.k] ??= []).push(o); if (!x.up) continue;
    const R = l2reach(net, x.d, x.i.n), seg = [x, ...all.filter(y => y !== x && y.up && y.g === x.g && y.h.ip === x.h.ip && R.some(p => K(p.d, p.i) === y.k))].sort((a, b) => b.pr - a.pr || b.i.ip - a.i.ip);
    const cur = seg.find(y => net.hsA[y.k + '|' + y.g]), act = cur && cur !== seg[0] && !(seg[0].h.pre && seg[0].pr > cur.pr) ? cur : seg[0]; // sans preempt, l'actif garde son rôle
    const sb = seg.filter(y => y !== act)[0]; o.act = act; o.sby = sb; o.st = act === x ? 'Active' : sb === x ? 'Standby' : 'Listen';
  }
  const now = {}; for (const [k, l] of Object.entries(c.hs)) for (const h of l) { if (h.st === 'Active') now[k + '|' + h.g] = 1; h.actIp = h.act?.i.ip; h.sbyIp = h.sby?.i.ip; h.actMe = h.act && K(h.act.d.id, h.act.i.n) === k; h.sbyMe = h.sby && K(h.sby.d.id, h.sby.i.n) === k; delete h.act; delete h.sby; }
  if (JSON.stringify(now) !== JSON.stringify(net.hsA)) for (const d of Object.values(net.devs)) d.rt.mac = d.rt.mac.filter(m => !m.m.startsWith('00000c07ac'));
  net.hsA = now;
}

function l3up(net) {
  const c = net.cp;
  for (const d of Object.values(net.devs)) for (const i of Object.values(d.ifs)) {
    const k = K(d.id, i.n);
    if (i.k === 'svi') c.up[k] = d.power && !i.shut && !!d.vlans[i.vlan] && logical(net, d).some(p => portVlans(net, d, p).has(i.vlan) && c.fwd(d, p.n, i.vlan));
    if (i.k === 'sub') c.up[k] = !i.shut && !!i.vlan && !!c.up[K(d.id, i.parent)];
    if (i.k === 'loop') c.up[k] = d.power && !i.shut;
  }
}

// Interfaces de niveau 3 qui reçoivent une diffusion émise par cette interface.
export function l2reach(net, d, ifn) {
  const c = net.cp, i = d.ifs[ifn], out = [], seen = new Set(); if (!c.up[K(d.id, ifn)]) return out;
  if (i.k === 'tun') { const t = c.tun[K(d.id, ifn)]; return t?.peer ? [t.peer] : []; }
  const arrive = (dv, p, tag) => {
    const q = peerOf(net, dv.id, p.n); if (!q || !c.up[K(dv.id, p.n)]) return;
    const e = net.devs[q.d], r = e.ifs[q.i];
    if (r.sw) {
      const po = c.lag[K(e.id, r.n)], pt = po ? e.ifs[po] : r, vs = portVlans(net, e, pt), v = opTrunk(net, e, pt) ? tag ?? pt.nv : tag == null || tag === pt.av ? pt.av : null;
      if (v !== null && vs.has(v) && c.fwd(e, pt.n, v)) flood(e, v, pt.n);
    } else {
      const s = Object.values(e.ifs).find(x => x.k === 'sub' && x.parent === r.n && (tag == null ? x.native : x.vlan === tag && !x.native));
      const t = s || (tag == null ? r : null); if (t && c.up[K(e.id, t.n)] && !(e === d && t.n === ifn)) out.push({ d: e.id, i: t.n });
    }
  };
  const flood = (sw, v, from) => {
    if (seen.has(sw.id + v)) return; seen.add(sw.id + v);
    const svi = sw.ifs['Vlan' + v]; if (svi && from && c.up[K(sw.id, svi.n)]) out.push({ d: sw.id, i: svi.n });
    for (const p of logical(net, sw)) if (p.n !== from && portVlans(net, sw, p).has(v) && c.fwd(sw, p.n, v)) {
      const ph = p.k === 'po' ? members(net, sw, p.n)[0] : p; arrive(sw, ph, opTrunk(net, sw, p) && v !== p.nv ? v : null);
    }
  };
  if (i.k === 'svi') flood(d, i.vlan, null); else if (i.k === 'sub') arrive(d, d.ifs[i.parent], i.native ? null : i.vlan); else if (i.k === 'phys') arrive(d, i, null);
  return out;
}

// ---------- Table de routage ----------
export function lookup(net, d, dst) {
  let b = null;
  for (const r of net.cp.rib[d.id] || []) if (inNet(dst, r.net, r.len) && (!b || r.len > b.len)) b = r;
  if (!b) return null; const h = b.nh[0]; return { ...b, ifn: h.ifn, gw: h.gw };
}
const l3 = (net, d) => Object.values(d.ifs).filter(i => i.ip !== null && net.cp.up[K(d.id, i.n)]);
function base(net, d) {
  const o = [];
  for (const i of l3(net, d)) {
    o.push({ net: netOf(i.ip, i.len), len: i.len, src: 'C', ad: 0, metric: 0, nh: [{ ifn: i.n, gw: null }] });
    if (!isHost(d) && i.len < 32) o.push({ net: i.ip, len: 32, src: 'L', ad: 0, metric: 0, nh: [{ ifn: i.n, gw: null }] });
  }
  return o;
}
const viaOf = (rib, a, skip) => { // résout un prochain saut, au besoin par récursion
  let t = a;
  for (let k = 0; k < 6; k++) {
    const r = rib.filter(r => r !== skip && r.len > 0 && inNet(t, r.net, r.len)).sort((x, y) => y.len - x.len)[0];
    if (!r) return null; if (r.nh[0].gw == null) return { ifn: r.nh[0].ifn, gw: t }; t = r.nh[0].gw;
    if (r.src !== 'S' && r.src !== 'B') return { ifn: r.nh[0].ifn, gw: t };
  }
  return null;
};
const pick = list => { // meilleure distance administrative, puis meilleure métrique
  const m = new Map();
  for (const r of list) {
    const k = r.net + '/' + r.len + (r.src === 'L' ? 'L' : ''), b = m.get(k);
    if (!b || r.ad < b.ad || (r.ad === b.ad && r.metric < b.metric)) m.set(k, { ...r, nh: [...r.nh] });
    else if (r.ad === b.ad && r.metric === b.metric && r.src === b.src && r.src !== 'C') for (const h of r.nh) if (!b.nh.some(x => x.gw === h.gw && x.ifn === h.ifn)) b.nh.push(h);
  }
  return [...m.values()].sort((a, b) => a.net - b.net || a.len - b.len);
};
function statics(net, d, rib) {
  const o = [];
  for (const s of d.statics) {
    const h = s.ifn ? (net.cp.up[K(d.id, s.ifn)] ? { ifn: s.ifn, gw: s.via ?? null } : null) : viaOf(rib, s.via);
    if (h) o.push({ net: s.net, len: s.len, src: 'S', ad: s.ad ?? 1, metric: 0, nh: [{ ...h, via: s.via }] });
  }
  return o;
}

// ---------- OSPF ----------
export function ospfIfs(net, d) {
  const o = [];
  for (const [pid, p] of Object.entries(d.ospf)) for (const i of l3(net, d)) {
    const n = p.nets.find(n => wmatch(i.ip, n.ip, n.wc)), area = i.oarea ?? n?.area; if (area == null || o.some(x => x.i === i)) continue;
    o.push({ d, i, pid, area, pas: p.passive[i.n] ?? !!p.passiveDef, cost: i.ocost ?? (i.k === 'loop' ? 1 : i.k === 'tun' ? 1000 : 1) });
  }
  return o;
}
const rid = (net, d, set) => set ?? Math.max(0, ...(l3(net, d).filter(i => i.k === 'loop').map(i => i.ip)), ...(l3(net, d).some(i => i.k === 'loop') ? [] : l3(net, d).map(i => i.ip)));
function ospfAdj(net) {
  const c = net.cp, all = Object.values(net.devs).filter(d => Object.keys(d.ospf).length && l3dev(d)).flatMap(d => { c.orid[d.id] = rid(net, d, Object.values(d.ospf)[0].rid); return ospfIfs(net, d); });
  c.oifs = all; c.oadj = []; c.owhy = [];
  const okAcl = x => !x.i.ain || x.d.kind === 'firewall' || aclEval(x.d, x.i.ain, { src: 0, dst: 0xe0000005, proto: 'ospf' }).act === 'permit';
  for (const a of all) for (const p of l2reach(net, a.d, a.i.n)) {
    const b = all.find(x => x.d.id === p.d && x.i.n === p.i); if (!b) continue;
    const h = i => i.ohello ?? 10, dd = i => i.odead ?? 4 * h(i);
    const why = a.pas || b.pas ? 'interface passive' : a.i.len !== b.i.len || netOf(a.i.ip, a.i.len) !== netOf(b.i.ip, b.i.len) ? 'sous-réseaux ou masques différents' : a.area !== b.area ? `aires différentes (${a.area} et ${b.area})`
      : h(a.i) !== h(b.i) || dd(a.i) !== dd(b.i) ? 'temporisateurs hello ou dead différents' : c.orid[a.d.id] === c.orid[b.d.id] ? 'router-id identique' : !okAcl(a) || !okAcl(b) ? 'OSPF bloqué par une ACL'
      : (a.i.mtu || 1500) !== (b.i.mtu || 1500) ? 'MTU différentes' : '';
    if (why) c.owhy.push({ a, b, why }); else c.oadj.push({ a, b });
  }
  for (const a of all) { // élection DR/BDR par segment
    const seg = [a, ...c.oadj.filter(x => x.a === a).map(x => x.b)].filter(x => (x.i.oprio ?? 1) > 0).sort((x, y) => (y.i.oprio ?? 1) - (x.i.oprio ?? 1) || c.orid[y.d.id] - c.orid[x.d.id]);
    a.p2p = a.i.k === 'tun' || a.i.onet === 'point-to-point'; a.dr = seg[0]; a.bdr = seg[1];
  }
}
function spf(net, from, area) { // Dijkstra dans une aire : distance et prochains sauts vers chaque routeur
  const c = net.cp, D = { [from]: { m: 0, nh: [] } }, done = new Set();
  for (;;) {
    const u = Object.keys(D).filter(x => !done.has(x)).sort((a, b) => D[a].m - D[b].m)[0]; if (!u) return D; done.add(u);
    for (const { a, b } of c.oadj) if (a.d.id === u && a.area === area) {
      const m = D[u].m + a.cost, w = b.d.id, nh = u === from ? [{ ifn: a.i.n, gw: b.i.ip }] : D[u].nh;
      if (!D[w] || m < D[w].m) D[w] = { m, nh: [...nh] }; else if (m === D[w].m && !done.has(w)) for (const h of nh) if (!D[w].nh.some(x => x.gw === h.gw)) D[w].nh.push(h);
    }
  }
}
function ospf(net, ribs) {
  const c = net.cp, R = [...new Set(c.oifs.map(x => x.d.id))], areas = {}, S = {};
  for (const x of c.oifs) (areas[x.d.id] ??= new Set()).add(x.area);
  for (const r of R) { S[r] = {}; for (const a of areas[r]) S[r][a] = spf(net, r, a); }
  const abr = r => areas[r].size > 1 && areas[r].has(0), pre = x => x.i.k === 'loop' && x.i.onet !== 'point-to-point' ? [x.i.ip, 32] : [netOf(x.i.ip, x.i.len), x.i.len];
  const intra = {};
  for (const r of R) for (const a of areas[r]) for (const x of c.oifs) if (x.area === a && S[r][a][x.d.id]) {
    const [n, l] = pre(x), D = S[r][a][x.d.id], m = D.m + x.cost, k = n + '/' + l, T = (intra[r] ??= {}); T[k] ??= {};
    if (!T[k][a] || m < T[k][a].m) T[k][a] = { m, nh: [...D.nh], n, l }; else if (m === T[k][a].m) for (const h of D.nh) if (!T[k][a].nh.some(z => z.gw === h.gw)) T[k][a].nh.push(h);
  }
  // Inter-aires : l'ABR résume ses aires dans l'aire 0, puis l'aire 0 dans ses aires.
  const inter = {};
  const add = (r, k, v) => { const b = (inter[r] ??= {})[k]; if (!b || v.m < b.m) inter[r][k] = v; };
  const pass = (r, area, get) => { for (const b of R) if (b !== r && abr(b) && areas[b].has(area) && S[r][area][b]) for (const [k, v] of get(b)) add(r, k, { m: S[r][area][b].m + v.m, nh: S[r][area][b].nh, n: v.n, l: v.l }); };
  for (const r of R) if (areas[r].has(0)) pass(r, 0, b => Object.entries(intra[b]).flatMap(([k, t]) => Object.entries(t).filter(([a]) => +a !== 0).map(([, v]) => [k, v])));
  for (const r of R) if (!abr(r)) for (const a of areas[r]) if (a !== 0) pass(r, a, b => [...Object.entries(intra[b]).flatMap(([k, t]) => Object.entries(t).filter(([z]) => +z !== a).map(([, v]) => [k, v])), ...Object.entries(inter[b] || {})]);
  const toR = (r, t) => { // chemin vers un ASBR
    let b = null; const up = v => { if (v && (!b || v.m < b.m)) b = v; };
    for (const a of areas[r]) up(S[r][a][t]);
    if (b) return b;
    for (const a of areas[r]) for (const x of R) if (abr(x) && S[r][a][x] && x !== r) {
      for (const a2 of areas[x]) { const y = S[x][a2][t]; if (y) up({ m: S[r][a][x].m + y.m, nh: S[r][a][x].nh });
        else for (const z of R) if (abr(z) && S[x][a2][z]) for (const a3 of areas[z]) { const w = S[z][a3][t]; if (w) up({ m: S[r][a][x].m + S[x][a2][z].m + w.m, nh: S[r][a][x].nh }); } }
    }
    return b;
  };
  const ext = [];
  for (const r of R) {
    const d = net.devs[r], p = Object.values(d.ospf)[0];
    for (const [src, o] of Object.entries(p.redis)) for (const e of ribs[r]) {
      const ok = { connected: e.src === 'C', static: e.src === 'S', bgp: e.src === 'B', eigrp: e.src[0] === 'D' || (e.src === 'C' && c.eifs.some(x => x.d.id === r && netOf(x.i.ip, x.i.len) === e.net)) }[src]; if (!ok || !e.len) continue;
      if (c.oifs.some(x => x.d.id === r && x.i.ip !== null && netOf(x.i.ip, x.i.len) === e.net && x.i.len === e.len)) continue;
      ext.push({ r, n: e.net, l: e.len, m: o.metric ?? (src === 'bgp' ? 1 : 20), t: o.type || 2 });
    }
    if (p.defOrig && (p.defOrig.always || ribs[r].some(e => !e.len && !e.src.startsWith('O')))) ext.push({ r, n: 0, l: 0, m: p.defOrig.metric ?? 1, t: 2 });
  }
  c.oext = ext; const out = {};
  for (const r of R) {
    const L = out[r] = [], had = new Set(), ad = Object.values(net.devs[r].ospf)[0].ad ?? 110;
    for (const [k, t] of Object.entries(intra[r])) { const v = Object.values(t).sort((a, b) => a.m - b.m)[0]; had.add(k); if (v.nh.length) L.push({ net: v.n, len: v.l, src: 'O', ad, metric: v.m, nh: v.nh }); }
    for (const [k, v] of Object.entries(inter[r] || {})) if (!had.has(k)) { had.add(k); L.push({ net: v.n, len: v.l, src: 'O IA', ad, metric: v.m, nh: v.nh }); }
    const best = {};
    for (const e of ext) if (e.r !== r && !had.has(e.n + '/' + e.l)) {
      const p = toR(r, e.r); if (!p) continue; const v = { ...e, p, tot: e.t === 1 ? e.m + p.m : e.m }, k = e.n + '/' + e.l, b = best[k];
      if (!b || v.t < b.t || (v.t === b.t && (v.tot < b.tot || (v.tot === b.tot && p.m < b.p.m)))) best[k] = v;
    }
    for (const v of Object.values(best)) L.push({ net: v.n, len: v.l, src: 'O E' + v.t, ad, metric: v.tot, fwd: v.p.m, nh: v.p.nh });
  }
  return out;
}

// ---------- EIGRP : métrique classique, successeurs et successeurs potentiels ----------
export const eMet = v => 256 * (Math.floor(1e7 / v.bw) + v.dl);
export function eigrpIfs(net, d) {
  const o = [], df = { loop: [8e6, 500], tun: [100, 5000] };
  for (const [as, p] of Object.entries(d.eigrp)) for (const i of l3(net, d)) if (p.nets.some(n => wmatch(i.ip, n.ip, n.wc))) { const [b, l] = df[i.k] || [1e6, 1]; o.push({ d, i, as: +as, bw: i.bw ?? b, dl: i.dl ?? l, pas: p.passive[i.n] ?? !!p.passiveDef }); }
  return o;
}
function eigrp(net, ribs) {
  const c = net.cp, I = Object.values(net.devs).filter(d => Object.keys(d.eigrp).length && l3dev(d)).flatMap(d => eigrpIfs(net, d)), key = x => x.d.id + '|' + x.as, out = {}; c.eifs = I; c.eadj = []; c.ewhy = []; c.etop = {};
  const okA = x => !x.i.ain || x.d.kind === 'firewall' || aclEval(x.d, x.i.ain, { src: 0, dst: 0xe000000a, proto: 'eigrp' }).act === 'permit';
  for (const a of I) for (const p of l2reach(net, a.d, a.i.n)) for (const b of I.filter(x => x.d.id === p.d && x.i.n === p.i)) {
    const why = a.as !== b.as ? `numéros d'AS différents (${a.as} et ${b.as})` : a.pas || b.pas ? 'interface passive' : netOf(a.i.ip, a.i.len) !== netOf(b.i.ip, b.i.len) || a.i.len !== b.i.len ? 'sous-réseaux différents' : !okA(a) || !okA(b) ? 'EIGRP bloqué par une ACL' : '';
    if (why) c.ewhy.push({ a, b, why }); else c.eadj.push({ a, b });
  }
  const seed = {}; for (const x of I) { const S = seed[key(x)] ??= {}, n = netOf(x.i.ip, x.i.len); S[n + '/' + x.i.len] = { net: n, len: x.i.len, bw: x.bw, dl: x.dl, conn: x.i.n, m: eMet(x) }; }
  for (const k of Object.keys(seed)) {
    const [r, as] = k.split('|'), p = net.devs[r].eigrp[as];
    for (const [src, o] of Object.entries(p.redis)) for (const e of ribs[r] || []) {
      if (!{ connected: e.src === 'C', static: e.src === 'S', ospf: e.src[0] === 'O' || (e.src === 'C' && c.oifs.some(f => f.d.id === r && netOf(f.i.ip, f.i.len) === e.net)), bgp: e.src === 'B' }[src] || seed[k][e.net + '/' + e.len]) continue;
      const s = o.metric || p.defMet || (src === 'connected' || src === 'static' ? { bw: 1e6, dl: 1 } : null); if (!s) continue; // OSPF et BGP exigent une métrique de départ
      seed[k][e.net + '/' + e.len] = { net: e.net, len: e.len, bw: s.bw, dl: s.dl, ext: 1, m: eMet(s), redis: 1 };
    }
  }
  let T = Object.fromEntries(Object.entries(seed).map(([k, s]) => [k, Object.fromEntries(Object.entries(s).map(([p, v]) => [p, [v]]))])); const best = l => l.reduce((a, b) => (b.ext || 0) < (a.ext || 0) || ((b.ext || 0) === (a.ext || 0) && b.m < a.m) ? b : a);
  for (let n = 0, prev = ''; n < 24; n++) {
    const N = Object.fromEntries(Object.entries(seed).map(([k, s]) => [k, Object.fromEntries(Object.entries(s).map(([p, v]) => [p, [v]]))]));
    for (const { a, b } of c.eadj) for (const [p, l] of Object.entries(T[key(b)])) { const x = best(l); if (x.gw != null && x.via === key(a)) continue; const v = { net: x.net, len: x.len, ext: x.ext, bw: Math.min(a.bw, x.bw), dl: a.dl + x.dl, rd: x.m, gw: b.i.ip, ifn: a.i.n, via: key(b) }; v.m = eMet(v); (N[key(a)][p] ??= []).push(v); }
    T = N; const j = JSON.stringify(Object.values(T).map(t => Object.values(t).map(l => best(l).m))); if (j === prev) break; prev = j;
  }
  for (const [k, t] of Object.entries(T)) { const r = k.split('|')[0]; c.etop[k] = t; for (const l of Object.values(t)) { const b = best(l); if (b.conn || b.redis) continue; (out[r] ??= []).push({ net: b.net, len: b.len, src: b.ext ? 'D EX' : 'D', ad: b.ext ? 170 : 90, metric: b.m, nh: l.filter(v => v.gw != null && v.m === b.m && !!v.ext === !!b.ext).map(v => ({ ifn: v.ifn, gw: v.gw })) }); } }
  return out;
}

// ---------- Politiques BGP : prefix-lists et route-maps ----------
const plOk = (d, n, r) => { const e = (d.plists[n] || []).find(e => inNet(r.net, e.net, e.len) && r.len >= e.len && (e.ge == null && e.le == null ? r.len === e.len : r.len >= (e.ge ?? e.len) && r.len <= (e.le ?? 32))); return e?.act === 'permit'; };
export function policy(d, n, r) {
  for (const e of d.rmaps[n] || []) {
    if ((e.pl && !plOk(d, e.pl, r)) || (e.acl && aclEval(d, e.acl, { src: r.net }).act !== 'permit')) continue;
    return e.act === 'deny' ? null : { ...r, lp: e.lp ?? r.lp, med: e.med ?? r.med, w: e.w ?? r.w, pre: e.prep || r.pre };
  }
  return null;
}

// ---------- BGP ----------
export function bgpPeers(net, ribs) {
  const out = {};
  const src = (d, ip, n) => { if (n.usrc) return d.ifs[n.usrc]?.ip ?? null; const r = ribs[d.id].filter(r => r.len && inNet(ip, r.net, r.len)).sort((a, b) => b.len - a.len)[0]; return r ? { ip: d.ifs[r.nh[0].ifn].ip, c: r.src === 'C' } : null; };
  const S = {}, B = Object.values(net.devs).filter(d => d.bgp && l3dev(d));
  for (const d of B) for (const [k, n] of Object.entries(d.bgp.neigh)) { const ip = +k, r = ribs[d.id].filter(r => r.len && inNet(ip, r.net, r.len)).sort((a, b) => b.len - a.len)[0]; const s = src(d, ip, n); S[d.id + k] = { ip: typeof s === 'number' ? s : s?.ip, dir: r?.src === 'C', r }; }
  for (const d of B) {
    out[d.id] = {};
    for (const [k, n] of Object.entries(d.bgp.neigh)) {
      const ip = +k, s = S[d.id + k], ib = n.as === d.bgp.as; let why = '', st = 'Active';
      const e = B.find(x => l3(net, x).some(i => i.ip === ip)), m = e && s.ip != null && e.bgp.neigh[s.ip], es = e && s.ip != null && S[e.id + s.ip];
      if (n.shut) { st = 'Idle (Admin)'; why = 'voisin désactivé'; } else if (!n.as) { st = 'Idle'; why = 'remote-as absent'; }
      else if (!s.r || s.ip == null) { st = 'Idle'; why = `aucune route vers ${n2ip(ip)}`; }
      else if (!ib && !s.dir && !n.multihop) { st = 'Idle'; why = 'voisin eBGP non connecté directement (ebgp-multihop)'; }
      else if (!e) why = `aucun routeur BGP à l'adresse ${n2ip(ip)}`;
      else if (!m) why = `${e.id} n'a pas de voisin ${n2ip(s.ip)}`;
      else if (m.shut) why = `voisin désactivé sur ${e.id}`;
      else if (n.as !== e.bgp.as) { st = 'Idle'; why = `remote-as ${n.as}, mais ${e.id} est dans l'AS ${e.bgp.as}`; }
      else if (m.as !== d.bgp.as) { st = 'Idle'; why = `${e.id} attend l'AS ${m.as}, pas ${d.bgp.as}`; }
      else if (es.ip !== ip) why = `${e.id} répond avec ${es.ip == null ? 'aucune adresse' : n2ip(es.ip)}, pas ${n2ip(ip)} (update-source)`;
      else if (!ib && !es.dir && !m.multihop) why = `ebgp-multihop manque sur ${e.id}`;
      else if (!bgpAcl(d, e, s, ip) || !bgpAcl(e, d, es, s.ip)) why = 'TCP 179 bloqué par une ACL';
      else st = 'Established';
      out[d.id][k] = { ip, as: n.as, st, why, src: s.ip, peer: e?.id, ib, n };
    }
  }
  return out;
}
const bgpAcl = (d, e, s, ip) => { const i = Object.values(e.ifs).find(i => i.ip === ip); if (!i?.ain) return true; const p = { src: s.ip, dst: ip, proto: 'tcp', fl: 'A' }; return aclEval(e, i.ain, { ...p, sport: 50000, dport: 179 }).act === 'permit' && aclEval(e, i.ain, { ...p, sport: 179, dport: 50000 }).act === 'permit'; };
function bgp(net, ribs) {
  const c = net.cp, P = c.bgp = bgpPeers(net, ribs), ids = Object.keys(P); let T = {};
  const nhOk = (r, a) => viaOf(ribs[r].filter(x => x.src !== 'B'), a);
  const best = l => l.filter(p => p.ok).sort((a, b) => b.w - a.w || b.lp - a.lp || (b.loc - a.loc) || a.as.length - b.as.length || a.org.localeCompare(b.org) || (a.as[0] === b.as[0] ? a.med - b.med : 0) || (a.ib - b.ib) || a.rid - b.rid)[0];
  for (const r of ids) {
    const d = net.devs[r], g = d.bgp, L = T[r] = {}; c.brid[r] = rid(net, d, g.rid);
    const put = (e, org) => { L[e.net + '/' + e.len] ??= [{ net: e.net, len: e.len, nh: e.nh[0].gw ?? 0, as: [], lp: 100, w: 32768, med: e.metric || 0, org, loc: 1, ib: 0, rid: c.brid[r], ok: true, from: null }]; };
    for (const n of g.nets) { const e = ribs[r].find(e => e.net === n.net && e.len === n.len && e.src !== 'B' && e.src !== 'L'); if (e) put(e, 'i'); }
    for (const e of ribs[r]) if ((g.redis.connected && e.src === 'C') || (g.redis.static && e.src === 'S' && e.len) || (g.redis.ospf && (e.src === 'O' || e.src === 'O IA'))
      || (g.redis.eigrp && (e.src[0] === 'D' || (e.src === 'C' && c.eifs.some(x => x.d.id === r && netOf(x.i.ip, x.i.len) === e.net))))
      || (g.redis.ospf && e.src === 'C' && c.oifs.some(x => x.d.id === r && netOf(x.i.ip, x.i.len) === e.net))) put(e, '?');
  }
  for (let k = 0, prev = ''; k < 15; k++) {
    const N = {};
    for (const r of ids) { N[r] = {}; for (const [p, l] of Object.entries(T[r])) { const o = l.filter(x => x.loc); if (o.length) N[r][p] = o; } }
    for (const r of ids) for (const s of Object.values(P[r])) if (s.st === 'Established') {
      const me = net.devs[r].bgp, sn = net.devs[s.peer].bgp.neigh[s.src];
      for (const [p, l] of Object.entries(T[s.peer])) {
        const b = best(l); if (!b || b.from === s.src) continue;
        if (s.ib && b.ib && !sn.rrc && !b.rrc) continue;
        const as = s.ib ? b.as : [net.devs[s.peer].bgp.as, ...b.as]; if (as.includes(me.as)) continue;
        const nh = !s.ib || sn.nhs || !b.nh ? s.ip : b.nh, sd = net.devs[s.peer], rd = net.devs[r];
        if ((sn.plo && !plOk(sd, sn.plo, b)) || (s.n.pli && !plOk(rd, s.n.pli, b))) continue;
        let q = { net: b.net, len: b.len, nh, as, lp: s.ib ? b.lp : s.n.lp ?? 100, w: s.n.w ?? 0, med: b.loc || s.ib ? b.med : 0, org: b.org, loc: 0, ib: s.ib ? 1 : 0, rrc: !!s.n.rrc, rid: c.brid[s.peer], from: s.ip, ok: !!nhOk(r, nh) };
        if (sn.rmo) { const z = policy(sd, sn.rmo, { ...q, lp: b.lp }); if (!z) continue; q = { ...q, med: z.med, lp: s.ib ? z.lp : q.lp, as: !z.pre ? q.as : s.ib ? [...z.pre, ...q.as] : [q.as[0], ...z.pre, ...q.as.slice(1)] }; }
        if (s.n.rmi) { q = policy(rd, s.n.rmi, { ...q, pre: null }); if (!q) continue; if (q.pre) q.as = [...q.pre, ...q.as]; delete q.pre; }
        (N[r][p] ??= []).push(q);
      }
    }
    T = N; const j = JSON.stringify(T); if (j === prev) break; prev = j;
  }
  c.btab = T; const out = {};
  for (const r of ids) out[r] = Object.values(T[r]).map(l => { const b = best(l); if (!b) return null; l.forEach(x => x.best = x === b); if (b.loc) return null; return { net: b.net, len: b.len, src: 'B', ad: b.ib ? 200 : 20, metric: b.med, nh: [{ ...nhOk(r, b.nh), via: b.nh }] }; }).filter(Boolean);
  return out;
}

// ---------- Tunnels ----------
function tunnels(net, ribs) {
  const o = {}, T = Object.values(net.devs).flatMap(d => Object.values(d.ifs).filter(i => i.k === 'tun').map(i => ({ d, i })));
  const srcIp = ({ d, i }) => i.tsrc?.ip ?? (i.tsrc?.ifn && net.cp.up[K(d.id, i.tsrc.ifn)] ? d.ifs[i.tsrc.ifn].ip : null);
  const reach = (d, a) => ribs[d.id].some(r => inNet(a, r.net, r.len) && d.ifs[r.nh[0].ifn]?.k !== 'tun');
  const sec = (d, i, to) => { const p = d.crypto.prof[i.prot], t = p && d.crypto.ts[p.ts]; return { pol: Object.values(d.crypto.pol), key: d.crypto.keys[to] ?? d.crypto.keys[0], ts: t && [...t.t].sort().join(' ') + (t.mode || 'tunnel') }; };
  for (const x of T) {
    const { d, i } = x, src = srcIp(x), dst = i.tdst, k = K(d.id, i.n); let why = '';
    const y = T.find(y => y.d !== d && srcIp(y) === dst && y.i.tdst === src);
    if (i.shut) why = 'interface arrêtée'; else if (src == null) why = 'source absente ou inactive'; else if (dst == null) why = 'destination absente'; else if (!reach(d, dst)) why = `aucune route vers ${n2ip(dst)}`;
    else if (i.prot) {
      const a = sec(d, i, dst); if (!a.ts) why = 'profil ou transform-set IPsec absent';
      else if (!y || y.i.shut) why = 'aucun tunnel correspondant en face'; else if (!y.i.prot) why = 'le pair ne protège pas son tunnel'; else {
        const b = sec(y.d, y.i, src), m = p => [p.enc || 'des', p.hash || 'sha', p.grp || 1, p.auth || 'rsa-sig'].join();
        why = !a.pol.some(p => b.pol.some(q => m(p) === m(q))) ? 'aucune politique ISAKMP commune (phase 1)' : !a.key || a.key !== b.key ? 'clé pré-partagée différente (phase 1)' : a.ts !== b.ts ? 'transform-set différent (phase 2)' : (i.tmode || 'gre') !== (y.i.tmode || 'gre') ? 'modes de tunnel différents' : '';
      }
    }
    o[k] = { up: !why, why, src, dst, peer: !why && y && !y.i.shut ? { d: y.d.id, i: y.i.n } : null };
  }
  return o;
}

// ---------- Calcul complet ----------
export function calcule(net) {
  const c = net.cp = { up: {}, lag: {}, lagWhy: {}, stp: {}, rib: {}, tun: {}, orid: {}, brid: {}, bgp: {}, btab: {}, oifs: [], oadj: [], owhy: [], oext: [], eifs: [], eadj: [], ewhy: [], etop: {}, hs: {}, fwd: () => true };
  const D = Object.values(net.devs);
  for (let guard = 0; guard < 5; guard++) { // bpduguard peut couper des ports : on recalcule alors
    c.up = {}; c.lag = {}; c.stp = {}; physical(net); let hit = false;
    for (const d of D) if (d.kind === 'switch') for (const p of Object.values(d.ifs)) if (p.bg && p.k === 'phys' && c.up[K(d.id, p.n)] && net.devs[peerOf(net, d.id, p.n).d].kind === 'switch') { p.err = 'bpduguard'; hit = true; }
    if (!hit) break;
  }
  stp(net); l3up(net); hsrp(net);
  let ospfR = {}, bgpR = {}, eigR = {}, prev = '';
  for (let k = 0; k < 10; k++) {
    for (const d of D) {
      const dyn = [...(ospfR[d.id] || []), ...(bgpR[d.id] || []), ...(eigR[d.id] || [])], b = [...base(net, d), ...dyn];
      let r = pick([...b, ...statics(net, d, b)]); r = pick([...b, ...statics(net, d, r)]); c.rib[d.id] = r;
    }
    c.tun = tunnels(net, c.rib); for (const [k2, t] of Object.entries(c.tun)) c.up[k2] = t.up;
    c.orid = {}; ospfAdj(net); ospfR = ospf(net, c.rib); eigR = eigrp(net, c.rib); bgpR = bgp(net, c.rib);
    const j = JSON.stringify([c.rib, c.tun]); if (j === prev) break; prev = j;
  }
  // Les entrées apprises devenues impossibles sont retirées.
  for (const d of D) {
    d.rt.mac = d.rt.mac.filter(m => d.ifs[m.i] && c.up[K(d.id, m.i)] && c.fwd(d, m.i, m.v) && portVlans(net, d, d.ifs[m.i]).has(m.v) && !c.lag[K(d.id, m.i)]);
    for (const [a, e] of Object.entries(d.rt.arp)) if (!c.up[K(d.id, e.i)] || !l2reach(net, d, e.i).some(p => { const i = net.devs[p.d].ifs[p.i]; return (i.ip === +a && i.mac === e.m) || c.hs[K(p.d, p.i)]?.some(h => h.st === 'Active' && h.ip === +a && h.mac === e.m); })) delete d.rt.arp[a];
  }
}
