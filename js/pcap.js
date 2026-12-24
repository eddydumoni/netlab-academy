// NetLab Academy. © 2026 Eddy Dumoni. Tous droits réservés. Voir LICENSE.
// Construit de vrais octets Ethernet, 802.1Q, ARP, IPv4, TCP, UDP, ICMP, GRE et ESP, et un fichier pcap lisible par Wireshark.
import { n2ip, macColon } from './ip.js'; import { short } from './moteur.js';
const b16 = n => [(n >> 8) & 255, n & 255], b32 = n => [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255], mac = m => m.match(/../g).map(h => parseInt(h, 16)), txt = s => [...new TextEncoder().encode(s)];
const som = a => { let s = 0; for (let i = 0; i < a.length; i += 2) s += (a[i] << 8) + (a[i + 1] || 0); while (s >> 16) s = (s & 0xffff) + (s >> 16); return ~s & 0xffff; };
const NP = { icmp: 1, tcp: 6, udp: 17, gre: 47, esp: 50 }, FL = { S: 2, SA: 18, A: 16, PA: 24, FA: 17, RA: 20 };
let ident = 1;
function ip(p, ctx) {
  let d; const nom = q => [...q.split('.').flatMap(l => [l.length, ...txt(l)]), 0];
  if (p.proto === 'icmp') {
    if (p.orig) { const o = p.orig, h = tete({ src: o.src, dst: o.dst, proto: o.proto, ttl: 1 }, 28); d = [p.type === 'ttl' ? 11 : 3, p.type === 'ttl' ? 0 : { net: 0, host: 1, port: 3, admin: 13 }[p.code] ?? 0, 0, 0, 0, 0, 0, 0, ...h, ...(o.proto === 'icmp' ? [8, 0, 0, 0, ...b16(o.sport || 0), 0, 1] : [...b16(o.sport || 0), ...b16(o.dport || 0), 0, 8, 0, 0])]; }
    else d = [p.type === 'echo' ? 8 : 0, 0, 0, 0, ...b16(p.sport ?? p.dport ?? 0), 0, 1, ...Array.from({ length: 48 }, (_, i) => 16 + i)];
    d.splice(2, 2, ...b16(som(d)));
  } else if (p.proto === 'tcp' || p.proto === 'udp') {
    let body = [];
    if (p.proto === 'tcp') {
      const k = [p.src, p.sport, p.dst, p.dport].join(), r = [p.dst, p.dport, p.src, p.sport].join(), F = ctx.f; F[k] ??= { s: 1000 + (p.sport || 0) }; F[r] ??= { s: 5000 + (p.dport || 0) };
      body = p.req ? txt(`${p.req === 'x' ? 'GET /' : p.req} HTTP/1.1\r\nHost: ${n2ip(p.dst)}\r\n\r\n`) : p.body ? txt(p.dport > 1023 && [80, 8080].includes(p.sport) ? `HTTP/1.1 200 OK\r\nContent-Length: ${txt(p.body).length}\r\n\r\n${p.body}` : String(p.body)) : [];
      // Une même trame vue sur plusieurs câbles garde le même numéro de séquence.
      const u = F[k].vu ??= {}, z = p.fl + (p.req ? 'r' : '') + (p.body !== undefined ? 'b' : ''); if (!u[z]) { u[z] = { s: F[k].s, a: p.fl === 'S' ? 0 : F[r].s }; F[k].s += body.length + (/[SF]/.test(p.fl) ? 1 : 0); }
      d = [...b16(p.sport), ...b16(p.dport), ...b32(u[z].s), ...b32(u[z].a), 0x50, FL[p.fl] || 16, 0xfa, 0xf0, 0, 0, 0, 0, ...body];
    } else {
      if (p.qname) { const a = p.ans !== undefined; body = [...b16(p.sport === 53 ? p.dport : p.sport), ...(a ? [0x81, p.ans == null ? 0x83 : 0x80] : [1, 0]), 0, 1, 0, a && p.ans != null ? 1 : 0, 0, 0, 0, 0, ...nom(p.qname), 0, 1, 0, 1, ...(a && p.ans != null ? [0xc0, 12, 0, 1, 0, 1, 0, 0, 14, 16, 0, 4, ...b32(p.ans)] : [])]; } else body = Array(32).fill(0x40);
      d = [...b16(p.sport), ...b16(p.dport), ...b16(8 + body.length), 0, 0, ...body];
    }
    const c = som([...b32(p.src), ...b32(p.dst), 0, NP[p.proto], ...b16(d.length), ...d]); d.splice(p.proto === 'tcp' ? 16 : 6, 2, ...b16(c || 0xffff));
  } else if (p.proto === 'gre') d = [0, 0, 8, 0, ...ip(p.inner, ctx)];
  else { const n = ctx.esp = (ctx.esp || 0) + 1, L = Math.ceil((ip(p.inner, { f: {} }).length + 2) / 16) * 16 + 32; let x = (n * 2654435761 + p.src) >>> 0; d = [...b32(0x4e4c0000 + (p.src & 0xffff)), ...b32(n), ...Array.from({ length: L }, () => (x = Math.imul(x ^ (x >>> 13), 1597334677) >>> 0) >>> 24)]; } // contenu illisible, comme avec un vrai ESP
  return [...tete(p, 20 + d.length), ...d];
}
const tete = (p, len) => { const h = [0x45, 0, ...b16(len), ...b16(ident++ & 0xffff), 0, 0, p.ttl || 64, NP[p.proto] || 0, 0, 0, ...b32(p.src), ...b32(p.dst)]; h.splice(10, 2, ...b16(som(h))); return h; };
export function octets(fr, ctx = { f: {} }) {
  const v = fr.tag != null ? [0x81, 0, ...b16(fr.tag)] : [], p = fr.p, d = fr.et === 'arp' ? [0x08, 0x06, 0, 1, 8, 0, 6, 4, 0, p.op, ...mac(p.smac), ...b32(p.sip), ...mac(p.tmac), ...b32(p.tip)] : [8, 0, ...ip(p, ctx)], o = [...mac(fr.d), ...mac(fr.s), ...v, ...d]; while (o.length < 60) o.push(0); return o;
}
export function pcap(list, base = Date.now()) {
  const le = n => [n & 255, (n >>> 8) & 255, (n >>> 16) & 255, (n >>> 24) & 255], o = [...le(0xa1b2c3d4), 2, 0, 4, 0, ...le(0), ...le(0), ...le(65535), ...le(1)], ctx = { f: {} }, t0 = list[0]?.t || 0;
  for (const c of list) { const b = octets(c.fr, ctx), us = Math.round((c.t - t0) * 1000) + (base % 1000) * 1000; o.push(...le(Math.floor(base / 1000) + Math.floor(us / 1e6)), ...le(us % 1e6), ...le(b.length), ...le(b.length)); for (const x of b) o.push(x); }
  return new Uint8Array(o);
}
const SV = { 80: 'HTTP', 8080: 'HTTP', 443: 'TLS', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS', 3306: 'MySQL' }, FT = { S: '[SYN]', SA: '[SYN, ACK]', A: '[ACK]', PA: '[PSH, ACK]', FA: '[FIN, ACK]', RA: '[RST, ACK]' };
export function resume(fr) {
  const p = fr.p; if (fr.et === 'arp') return { src: n2ip(p.sip), dst: fr.d === 'ffffffffffff' ? 'Diffusion' : n2ip(p.tip), pr: 'ARP', i: p.op === 1 ? `Qui a ${n2ip(p.tip)} ? Répondre à ${n2ip(p.sip)}` : `${n2ip(p.sip)} est à ${macColon(p.smac)}` };
  const o = { src: n2ip(p.src), dst: n2ip(p.dst), pr: p.proto.toUpperCase(), i: '' };
  if (p.proto === 'icmp') o.i = p.orig ? (p.type === 'ttl' ? 'TTL expiré en transit' : `Destination injoignable (${{ net: 'réseau', host: 'hôte', port: 'port', admin: 'filtrée' }[p.code] || p.code})`) : `${p.type === 'echo' ? 'Demande' : 'Réponse'} d'écho, ttl=${p.ttl}`;
  if (p.proto === 'tcp') { o.i = `${p.sport} → ${p.dport} ${FT[p.fl]}`; const s = SV[p.dport] || SV[p.sport]; if (p.fl === 'PA' && s) { o.pr = s; o.i = p.req ? (s === 'HTTP' ? 'GET / HTTP/1.1' : 'Données client') : s === 'HTTP' ? 'HTTP/1.1 200 OK' : 'Données serveur'; } }
  if (p.proto === 'udp') { o.i = `${p.sport} → ${p.dport}`; if (p.qname) { o.pr = 'DNS'; o.i = p.ans === undefined ? `Requête A ${p.qname}` : `Réponse A ${p.qname} ${p.ans == null ? 'nom inexistant' : n2ip(p.ans)}`; } }
  if (p.proto === 'esp') o.i = 'Contenu chiffré'; if (p.proto === 'gre') { const r = resume({ et: 'ip', p: p.inner }); o.i = `Contient ${r.pr} ${r.src} → ${r.dst}`; } return o;
}
export function couches(fr) { // détail par couche, comme dans un analyseur
  const p = fr.p, m = x => x === 'ffffffffffff' ? 'ff:ff:ff:ff:ff:ff (diffusion)' : macColon(x), o = [['Ethernet II', [['Source', m(fr.s)], ['Destination', m(fr.d)], ['Type', fr.et === 'arp' ? '0x0806 (ARP)' : '0x0800 (IPv4)']]]];
  if (fr.tag != null) o.push(['802.1Q', [['VLAN', fr.tag]]]); if (fr.et === 'arp') { o.push(['ARP', [['Opération', p.op === 1 ? 'demande (1)' : 'réponse (2)'], ['MAC émetteur', m(p.smac)], ['IP émetteur', n2ip(p.sip)], ['IP cible', n2ip(p.tip)]]]); return o; }
  const V = (p, t = '') => { o.push([`IPv4${t}`, [['Source', n2ip(p.src)], ['Destination', n2ip(p.dst)], ['TTL', p.ttl], ['Protocole', `${p.proto.toUpperCase()} (${NP[p.proto]})`]]]); if (p.proto === 'tcp') o.push(['TCP', [['Port source', p.sport], ['Port destination', p.dport], ['Drapeaux', FT[p.fl]]].concat(p.req ? [['Données', p.req === 'x' ? 'données client' : p.req]] : p.body ? [['Données', String(p.body).slice(0, 200)]] : [])]); if (p.proto === 'udp') o.push(['UDP', [['Port source', p.sport], ['Port destination', p.dport]].concat(p.qname ? [['DNS', p.qname + (p.ans ? ' = ' + n2ip(p.ans) : '')]] : [])]); if (p.proto === 'icmp') o.push(['ICMP', p.orig ? [['Type', p.type === 'ttl' ? '11 (durée dépassée)' : '3 (injoignable)'], ['Paquet d\'origine', `${p.orig.proto.toUpperCase()} vers ${n2ip(p.orig.dst)}`]] : [['Type', p.type === 'echo' ? '8 (demande)' : '0 (réponse)'], ['Identifiant', p.sport ?? p.dport]]]); if (p.proto === 'esp') o.push(['ESP', [['Contenu', 'chiffré, illisible sans la clé']]]); if (p.proto === 'gre') { o.push(['GRE', [['Protocole', '0x0800 (IPv4)']]]); V(p.inner, ' encapsulé'); } }; V(p); return o;
}
