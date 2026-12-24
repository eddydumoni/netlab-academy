// NetLab Academy. © 2026 Eddy Dumoni. Tous droits réservés. Voir LICENSE.
// Centre de support : une panne aléatoire est injectée dans un réseau qui fonctionne.
// On compare toutes les communications avant et après. Une panne n'est retenue que si sa réparation est vérifiée.
import { load, save, touch, cp, begin, ping, probe, resolve, isHost, l3dev, linkAt, short, opTrunk, portVlans } from './moteur.js';
import { runLine, newSess } from './console.js'; import { runCfg } from './ios.js'; import { build, scById } from './scenarios.js'; import { n2ip, cidr, maskStr, inNet } from './ip.js';

export const BASES = ['sw-vlan', 'm06', 'm07', 'm09', 'm10', 'm12', 'rt-ospf', 'rt-svi', 'rt-acl', 'rt-redis', 'rt-eigrp', 'fw-nat', 'fw-zones', 'fw-vpn', 'os-win'];
const NS = { http: 'site web', https: 'site HTTPS', ssh: 'SSH', dns: 'DNS', api: 'API', mysql: 'base de données', smtp: 'messagerie' }, UN = { http: 'nginx', https: 'nginx', dns: 'named', smtp: 'postfix' };
export const base = id => { const sc = scById(id), n = build(sc), S = {}; for (const [d, t] of sc.sol) { S[d] ??= { ...newSess(), mode: 'priv' }; for (const l of t.split('\n')) runLine(n, d, S[d], l); } for (const d of Object.values(n.devs)) { d.rt.logs = []; d.rt.conns = []; d.rt.nat = []; } n.hist = []; return n; };

export function flux(net) { // toutes les communications entre postes
  const n = load(save(net)); n.cp = null; cp(n); const H = Object.values(n.devs).filter(isHost), o = {};
  for (const a of H) for (const b of H) { if (a === b) continue; const ip = Object.values(b.ifs)[0].ip; if (ip == null) continue; begin(n); o[`${a.id}|${b.id}|ping`] = a.power && ping(n, a, ip).k === 'reply'; for (const s of b.services) if (s.proto === 'tcp') { begin(n); o[`${a.id}|${b.id}|${s.name}`] = a.power && probe(n, a, { proto: 'tcp', dst: ip, dport: s.port })[0]?.k === 'open'; } }
  for (const a of H) for (const b of H) { const q = Object.keys(b.records)[0]; if (q && a.dns.length) { begin(n); o[`${a.id}|${b.id}|dns`] = resolve(n, a, q).ip != null; } } return o;
}
export function applique(net, ops) {
  for (const o of ops) {
    if (o.cable) net.links.find(l => l.id === o.cable).down = o.v; else if (o.power) net.devs[o.power].power = o.v; else if (o.len) Object.values(net.devs[o.len].ifs)[0].len = o.v;
    else { const s = { ...newSess(), mode: 'priv' }; for (const l of o.c) runLine(net, o.d, s, l); } touch(net);
  }
}
const cf = (d, ...c) => ({ d: d.id, c: ['configure terminal', ...c, 'end'] });
export function candidats(net) {
  const c = cp(net), o = [], add = (co, d, txt, casse, fix) => o.push({ co, d: d?.id, txt, casse: [].concat(casse), fix: [].concat(fix) }), up = (d, i) => c.up[d.id + '|' + i.n];
  for (const l of net.links) add('le câblage', net.devs[l.a.d], `Le câble entre ${l.a.d} et ${l.b.d} était débranché.`, { cable: l.id, v: true }, { cable: l.id, v: false });
  for (const d of Object.values(net.devs)) {
    if (isHost(d)) {
      const i = Object.values(d.ifs)[0], g = d.statics.find(s => !s.len)?.via, W = d.kind === 'windows', pose = (gw, len) => W ? { d: d.id, c: [`netsh interface ip set address "Ethernet0" static ${n2ip(i.ip)} ${maskStr(len)} ${gw != null ? n2ip(gw) : ''}`.trim()] } : { d: d.id, c: ['ip addr flush dev eth0', `ip addr add ${cidr(i.ip, len)} dev eth0`, ...(gw != null ? [`ip route add default via ${n2ip(gw)}`] : [])] };
      if (i.dhcp || i.ip == null) { /* adresse fournie par le DHCP */ } else { if (g != null) add('la configuration IP d\'un poste', d, `La passerelle de ${d.id} était fausse.`, pose(g + 7, i.len), pose(g, i.len)); if (i.len <= 26) add('la configuration IP d\'un poste', d, `Le masque de ${d.id} était en /29 au lieu de /${i.len}.`, { len: d.id, v: 29 }, pose(g, i.len)); }
      for (const n of new Set(d.services.filter(s => s.name !== 'ssh').map(s => UN[s.name] || s.name))) add('les services d\'un serveur', d, `Le service ${n} était arrêté sur ${d.id}.`, { d: d.id, c: ['systemctl stop ' + n] }, { d: d.id, c: ['systemctl start ' + n] });
      continue;
    }
    const L = runCfg(net, d).split('\n'), I = Object.values(d.ifs), fw = d.kind === 'firewall';
    add('l\'alimentation', d, `${d.id} était éteint.`, { power: d.id, v: false }, { power: d.id, v: true });
    for (const i of I) if (up(d, i) && !i.ch && i.k !== 'loop' && !(i.k === 'svi' && i.ip == null)) add(i.k === 'phys' ? 'la couche physique' : 'la couche 3', d, `L'interface ${i.n} de ${d.id} était arrêtée (shutdown).`, cf(d, `interface ${i.n}`, 'shutdown'), cf(d, `interface ${i.n}`, 'no shutdown'));
    if (d.kind === 'switch') {
      for (const i of I) if (i.sw && up(d, i) && !c.lag[d.id + '|' + i.n]) {
        const f = `interface ${i.n}`;
        if (opTrunk(net, d, i)) { for (const v of portVlans(net, d, i)) if (v !== 1) add('la couche 2 (VLAN et trunks)', d, `Le VLAN ${v} n'était plus autorisé sur le trunk ${short(i.n)} de ${d.id}.`, cf(d, f, `switchport trunk allowed vlan remove ${v}`), cf(d, f, i.allow ? `switchport trunk allowed vlan add ${v}` : 'no switchport trunk allowed vlan')); if (i.mode === 'trunk') add('la couche 2 (VLAN et trunks)', d, `Le port ${short(i.n)} de ${d.id} était en mode access au lieu de trunk.`, cf(d, f, 'switchport mode access'), cf(d, f, 'switchport mode trunk')); }
        else if (i.av !== 1) add('la couche 2 (VLAN et trunks)', d, `Le port ${short(i.n)} de ${d.id} était dans le VLAN 1 au lieu du ${i.av}.`, cf(d, f, 'switchport access vlan 1'), cf(d, f, `switchport access vlan ${i.av}`));
      }
      for (const [v, n] of Object.entries(d.vlans)) if (+v !== 1) add('la couche 2 (VLAN et trunks)', d, `Le VLAN ${v} avait été supprimé sur ${d.id}.`, cf(d, `no vlan ${v}`), cf(d, `vlan ${v}`, `name ${n}`));
      if (d.ipRouting) add('la couche 3', d, `Le routage était désactivé sur ${d.id} (ip routing).`, cf(d, 'no ip routing'), cf(d, 'ip routing'));
    }
    for (const l of L.filter(l => /^(ip route|route \w+ \d)/.test(l))) add('le routage', d, `La route « ${l} » avait disparu de ${d.id}.`, cf(d, 'no ' + l), cf(d, l));
    for (const [p, q] of Object.entries(d.ospf)) { for (const n of q.nets) { const t = `network ${n2ip(n.ip)} ${n2ip(n.wc)} area `; add('le routage dynamique', d, `Un réseau OSPF de ${d.id} était dans l'aire ${n.area + 5} au lieu de ${n.area}.`, cf(d, `router ospf ${p}`, 'no ' + t + n.area, t + (n.area + 5)), cf(d, `router ospf ${p}`, 'no ' + t + (n.area + 5), t + n.area)); }
      for (const a of c.oadj.filter(a => a.a.d === d)) { const n = a.a.i.n; add('le routage dynamique', d, `Le temporisateur hello d'OSPF était modifié sur ${short(n)} de ${d.id}.`, cf(d, `interface ${n}`, 'ip ospf hello-interval 25'), cf(d, `interface ${n}`, 'no ip ospf hello-interval')); if (!q.passiveDef) add('le routage dynamique', d, `${short(n)} de ${d.id} était passive pour OSPF.`, cf(d, `router ospf ${p}`, `passive-interface ${n}`), cf(d, `router ospf ${p}`, `no passive-interface ${n}`)); } }
    for (const a of c.eadj.filter(a => a.a.d === d)) add('le routage dynamique', d, `${short(a.a.i.n)} de ${d.id} était passive pour EIGRP.`, cf(d, `router eigrp ${a.a.as}`, `passive-interface ${a.a.i.n}`), cf(d, `router eigrp ${a.a.as}`, `no passive-interface ${a.a.i.n}`));
    if (d.bgp) { for (const [k, n] of Object.entries(d.bgp.neigh)) { const t = `neighbor ${n2ip(+k)}`; add('le routage dynamique', d, `Le voisin BGP ${n2ip(+k)} de ${d.id} avait un mauvais remote-as.`, cf(d, `router bgp ${d.bgp.as}`, `${t} remote-as ${n.as + 1}`), cf(d, `router bgp ${d.bgp.as}`, `${t} remote-as ${n.as}`)); add('le routage dynamique', d, `Le voisin BGP ${n2ip(+k)} était désactivé sur ${d.id}.`, cf(d, `router bgp ${d.bgp.as}`, `${t} shutdown`), cf(d, `router bgp ${d.bgp.as}`, `no ${t} shutdown`)); } for (const n of d.bgp.nets) { const t = `network ${n2ip(n.net)} mask ${maskStr(n.len)}`; add('le routage dynamique', d, `${d.id} n'annonçait plus ${cidr(n.net, n.len)} en BGP.`, cf(d, `router bgp ${d.bgp.as}`, 'no ' + t), cf(d, `router bgp ${d.bgp.as}`, t)); } }
    if (!fw) for (const [n, a] of Object.entries(d.acls)) { const m = `ip access-list ${a.type === 'std' ? 'standard' : 'extended'} ${n}`; if (a.rules.some(r => r.seq === 5)) continue; for (const h of Object.values(net.devs).filter(isHost)) { const ip = Object.values(h.ifs)[0].ip; if (ip != null) add('le filtrage', d, `Une règle de l'ACL ${n} de ${d.id} bloquait ${h.id}.`, cf(d, m, a.type === 'std' ? `5 deny host ${n2ip(ip)}` : `5 deny ip host ${n2ip(ip)} any`), cf(d, m, 'no 5')); } }
    for (const i of I) if (i.nat && !fw) add('la traduction d\'adresses', d, `ip nat ${i.nat} manquait sur ${short(i.n)} de ${d.id}.`, cf(d, `interface ${i.n}`, 'no ip nat'), cf(d, `interface ${i.n}`, `ip nat ${i.nat}`));
    if (fw) for (const [z, n] of Object.entries(d.agroups)) { add('le filtrage', d, `L'ACL ${n} n'était plus appliquée à la zone ${z} de ${d.id}.`, cf(d, `no access-group ${n} in interface ${z}`), cf(d, `access-group ${n} in interface ${z}`)); add('le filtrage', d, `Un refus général était en tête de l'ACL ${n} de ${d.id}.`, cf(d, `access-list ${n} line 1 extended deny ip any any`), cf(d, `no access-list ${n} extended deny ip any any`)); }
    if (d.kind === 'router') for (const [a, k] of Object.entries(d.crypto.keys)) add('le VPN', d, `La clé pré-partagée de ${d.id} avait changé.`, cf(d, `crypto isakmp key AncienneCle address ${n2ip(+a)}`), cf(d, `crypto isakmp key ${k} address ${n2ip(+a)}`));
  }
  return o;
}
const egal = (a, b) => Object.keys(a).every(k => a[k] === b[k]);
export function tirer(niv, rnd = Math.random, seule) {
  const P = l => l[rnd() * l.length | 0];
  for (let essai = 0; essai < 60; essai++) {
    const id = seule || P(BASES), n = base(id), av = flux(n), F = []; let cur = av;
    for (let k = 0; k < 40 && F.length < niv; k++) {
      const f = P(candidats(n).filter(f => !F.some(g => g.d === f.d) && (niv === 1 || !['le câblage', 'l\'alimentation'].includes(f.co)))); if (!f) break; const t = load(save(n)); t.cp = null; applique(t, f.casse); const x = flux(t); if (!Object.keys(av).some(k => cur[k] && !x[k])) continue;
      const r = load(save(t)); r.cp = null; applique(r, f.fix); if (!egal(cur, flux(r))) continue; applique(n, f.casse); F.push(f); cur = x;
    }
    if (F.length < niv) continue; const ko = Object.keys(av).filter(k => av[k] && !cur[k]), s = ko.filter(k => !k.endsWith('ping') && !k.endsWith('ssh')); return { base: id, F, av, sym: P(s.length ? s : ko), nko: ko.length, niv, num: 1000 + (rnd() * 9000 | 0) };
  }
  return null;
}
export function ticket(T, fini) {
  const [a, b, s] = T.sym.split('|'), dit = s === 'ping' ? `${a} ne joint plus ${b}` : s === 'ssh' ? `La connexion SSH de ${a} vers ${b} échoue` : s === 'dns' ? `${a} ne résout plus les noms avec le serveur ${b}` : `${a} n'ouvre plus le service « ${NS[s] || s} » de ${b}`, memo = new WeakMap(), fl = x => memo.get(x.net) || (memo.set(x.net, flux(x.net)), memo.get(x.net));
  return { id: 'ticket', m: 'support', n: T.niv, min: 10 * T.niv, t: `Ticket ${T.num}`, T, fini, neuf: () => { const n = base(T.base); for (const f of T.F) applique(n, f.casse); for (const d of Object.values(n.devs)) { d.rt.logs = []; d.rt.arp = {}; d.rt.mac = []; d.rt.conns = []; d.rt.nat = []; } n.hist = []; return n; },
    ctx: `${dit}. Cela fonctionnait hier. ${T.nko > 6 ? 'D\'autres utilisateurs appellent déjà.' : 'Personne d\'autre ne s\'est plaint pour l\'instant.'}`, goal: `Trouver ${T.niv > 1 ? `les ${T.niv} causes` : 'la cause'} et rétablir le service, sans ouvrir ce qui était filtré.`,
    cmds: ['ping', 'traceroute', 'show ip interface brief', 'show interfaces trunk', 'show vlan brief', 'show ip route', 'show ip ospf neighbor', 'show access-lists', 'show running-config', 'ip addr', 'ip route', 'systemctl status nginx'],
    steps: [{ t: 'La communication signalée est rétablie', p: 50, ok: x => fl(x)[T.sym], a: `Cherchez du côté de : ${[...new Set(T.F.map(f => f.co))].join(', ')}.` }, { t: 'Tout fonctionne comme avant, et ce qui était filtré le reste', p: 50, ok: x => egal(T.av, fl(x)), a: `Équipement${T.niv > 1 ? 's' : ''} en cause : ${T.F.map(f => f.d).join(', ')}.` }],
    sol: T.F.flatMap(f => f.fix.map(o => o.cable ? ['Topologie', 'Rebrancher le câble'] : o.power ? [o.power, 'Rallumer l\'équipement'] : [o.d, o.c.join('\n')])), why: T.F.map(f => f.txt).join(' ') };
}
