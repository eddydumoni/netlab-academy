// NetLab Academy. © 2026 Eddy Dumoni. Tous droits réservés. Voir LICENSE.
// Messages système des équipements : on compare l'état du réseau avant et après chaque action.
import { cp, log, isHost, short } from './moteur.js';
import { n2ip } from './ip.js';

export const emit = (net, d, m) => { log(net, d, m); (net.events ??= []).push({ d: d.id, m }); };
function photo(net) {
  const c = cp(net), o = { i: {}, a: {} };
  for (const d of Object.values(net.devs)) if (!isHost(d) && d.power) for (const i of Object.values(d.ifs)) if (i.k !== 'sub') o.i[d.id + '|' + i.n] = i.shut ? 'admin' : c.up[d.id + '|' + i.n] ? 'up' : 'down';
  for (const { a, b } of c.oadj) o.a[`O|${a.d.id}|${a.i.n}|${c.orid[b.d.id]}|${a.pid}`] = 1;
  for (const { a, b } of c.eadj) o.a[`E|${a.d.id}|${a.i.n}|${b.i.ip}|${a.as}`] = 1;
  for (const [d, l] of Object.entries(c.bgp)) for (const s of Object.values(l)) if (s.st === 'Established') o.a[`B|${d}||${s.ip}|`] = 1;
  for (const [k, l] of Object.entries(c.hs)) for (const h of l) o.a[`H|${k}|${h.g}|${h.st}`] = 1;
  return o;
}
export function journal(net) {
  const p = net.prev, n = net.prev = photo(net); if (!p) return;
  const D = id => net.devs[id];
  for (const [k, s] of Object.entries(n.i)) {
    const o = p.i[k]; if (o === s || (o === undefined && s !== 'up')) continue; const [id, i] = k.split('|'), d = D(id), f = d.ifs[i];
    if (s === 'admin') emit(net, d, `%LINK-5-CHANGED: Interface ${i}, changed state to administratively down`);
    else if (f.k !== 'tun' && !(s === 'down' && o === 'admin')) emit(net, d, `%LINK-3-UPDOWN: Interface ${i}, changed state to ${s}`);
    if ((s === 'up') !== (o === 'up')) emit(net, d, `%LINEPROTO-5-UPDOWN: Line protocol on Interface ${i}, changed state to ${s === 'up' ? 'up' : 'down'}`);
  }
  const dit = (k, up) => {
    const [t, id, i, x, y] = k.split('|'), d = D(id); if (!d?.power) return;
    if (t === 'O') emit(net, d, `%OSPF-5-ADJCHG: Process ${y}, Nbr ${n2ip(+x)} on ${i} from ${up ? 'LOADING to FULL, Loading Done' : 'FULL to DOWN, Neighbor Down: ' + (n.i[id + '|' + i.split('.')[0]] === 'up' ? 'Dead timer expired' : 'Interface down or detached')}`);
    if (t === 'E') emit(net, d, `%DUAL-5-NBRCHANGE: EIGRP-IPv4 ${y}: Neighbor ${n2ip(+x)} (${i}) is ${up ? 'up: new adjacency' : 'down: ' + (n.i[id + '|' + i.split('.')[0]] === 'up' ? 'holding time expired' : 'interface down')}`);
    if (t === 'B') emit(net, d, `%BGP-5-ADJCHANGE: neighbor ${n2ip(+x)} ${up ? 'Up' : 'Down ' + (net.cp.bgp[id]?.[x] ? 'Peer closed the session' : 'Neighbor deleted')}`);
  };
  for (const k of Object.keys(p.a)) if (!n.a[k]) dit(k, false);
  for (const k of Object.keys(n.a)) if (!p.a[k]) {
    if (k[0] !== 'H') { dit(k, true); continue; } const [, id, i, g, s] = k.split('|'), o = Object.keys(p.a).find(z => z.startsWith(`H|${id}|${i}|${g}|`))?.split('|')[4];
    if (s === 'Active' || o === 'Active') emit(net, D(id), `%HSRP-5-STATECHANGE: ${i} Grp ${g} state ${o || 'Init'} -> ${s}`);
  }
}
