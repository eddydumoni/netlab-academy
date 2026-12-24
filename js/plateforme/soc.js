// NetLab Academy. © 2026 Eddy Dumoni. Tous droits réservés. Voir LICENSE.
// Analyse de journaux. Le moteur de règles s'applique à tout journal fourni : jeu d'exemple, réseau simulé, ou fichier importé.
// Formats lus : sshd (syslog ou ISO), Cisco ASA, Suricata EVE, Zeek conn.log en JSON, alertes Wazuh.
const MOIS = { Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5, Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11 };
export const MAX = 50000;
function date(l, an) {
  let m = /^(\d{4}-\d\d-\d\dT[\d:.]+(?:Z|[+-]\d\d:?\d\d)?)/.exec(l); if (m) return Date.parse(m[1]);
  m = /^(?:<\d+>)?([A-Z][a-z]{2})\s+(\d+)\s+(?:(\d{4})\s+)?(\d\d):(\d\d):(\d\d)/.exec(l); return m && m[1] in MOIS ? new Date(+m[3] || an, MOIS[m[1]], +m[2], +m[4], +m[5], +m[6]).getTime() : null;
}
const json = l => { try { const o = JSON.parse(l); return o && typeof o === 'object' && !Array.isArray(o) ? o : null; } catch { return null; } };
const quand = v => typeof v === 'number' ? v * 1000 : Date.parse(v);
export function lireLigne(l, an = new Date().getFullYear()) {
  if (l[0] === '{') {
    const o = json(l); if (!o) return null;
    if (o.event_type) { const e = { t: quand(o.timestamp), src: 'suricata', ip: o.src_ip, dst: o.dest_ip, port: o.dest_port, brut: l }; return o.event_type === 'alert' && o.alert ? { ...e, type: 'ids', sev: +o.alert.severity || 3, msg: String(o.alert.signature || 'Alerte sans nom'), eq: o.host || 'suricata' } : { ...e, type: 'flux', msg: `${o.event_type} ${o.proto || ''}`.trim(), eq: o.host || 'suricata' }; }
    if (o['id.orig_h']) return { t: quand(o.ts), src: 'zeek', type: 'flux', ip: o['id.orig_h'], dst: o['id.resp_h'], port: o['id.resp_p'], etat: o.conn_state, msg: `${o.proto || ''} ${o.service || ''} ${o.conn_state || ''}`.replace(/\s+/g, ' ').trim(), eq: 'zeek', brut: l };
    if (o.rule?.level != null) return { t: quand(o.timestamp), src: 'wazuh', type: 'ids', sev: o.rule.level >= 12 ? 1 : o.rule.level >= 7 ? 2 : 3, ip: o.data?.srcip, msg: String(o.rule.description || ''), eq: o.agent?.name || 'wazuh', brut: l };
    return null;
  }
  const t = date(l, an); if (t == null || Number.isNaN(t)) return null; const eq = /(?:\d\d:\d\d:\d\d\S*)\s+([\w.-]+)/.exec(l)?.[1] || '?';
  let m = /sshd(?:-session)?\[\d+\]: (Failed|Accepted) (\S+) for (invalid user )?(\S*) from ([\da-fA-F:.]+) port (\d+)/.exec(l);
  if (m) return { t, src: 'sshd', type: m[1] === 'Failed' ? 'echec' : 'succes', ip: m[5], user: m[4], inconnu: !!m[3], port: 22, eq, msg: m[1] === 'Failed' ? `Échec SSH pour ${m[4] || '(vide)'}${m[3] ? ', compte inconnu' : ''}` : `Connexion SSH de ${m[4]} (${m[2]})`, brut: l };
  m = /%ASA-\d-(106023|106001): (?:Deny|Inbound) (tcp|udp|icmp|TCP|UDP)\b.*? (?:src |from )(?:[\w-]+:)?([\d.]+)(?:\/(\d+))? (?:dst |to )(?:[\w-]+:)?([\d.]+)(?:\/(\d+))?/.exec(l);
  if (m) return { t, src: 'asa', type: 'refus', ip: m[3], dst: m[5], port: +m[6] || null, eq, msg: `Refus ${m[2].toLowerCase()} vers ${m[5]}${m[6] ? ':' + m[6] : ''}`, brut: l };
  m = /(%[A-Z0-9_]+-\d-[A-Z0-9_]+): (.*)$/.exec(l); return { t, src: m ? 'cisco' : 'syslog', type: 'info', eq, msg: m ? `${m[1]} ${m[2]}` : l.replace(/^.*?\d\d:\d\d:\d\d\S*\s+\S+\s+/, ''), brut: l };
}
export function lire(txt, an) {
  const L = String(txt).split(/\r?\n/).filter(l => l.trim()), ev = []; let ignore = 0; for (const l of L.slice(0, MAX)) { const e = lireLigne(l.trim(), an); if (e && Number.isFinite(e.t)) ev.push(e); else ignore++; }
  ev.sort((a, b) => a.t - b.t); return { ev, ignore, coupe: Math.max(0, L.length - MAX) };
}
export const REGLES = {
  force: { t: 'Force brute SSH', niv: 'majeure', mitre: 'T1110.001', d: '5 échecs ou plus depuis la même adresse en 2 minutes' },
  spray: { t: 'Password spraying', niv: 'majeure', mitre: 'T1110.003', d: '5 comptes différents ou plus essayés depuis la même adresse en 10 minutes' },
  compromis: { t: 'Connexion réussie après une force brute', niv: 'critique', mitre: 'T1078', d: 'Connexion acceptée depuis une adresse qui vient de cumuler 5 échecs' },
  ports: { t: 'Scan de ports', niv: 'majeure', mitre: 'T1046', d: '10 ports différents ou plus sur une même cible en 1 minute' },
  hotes: { t: 'Balayage d\'hôtes', niv: 'majeure', mitre: 'T1018', d: '10 cibles différentes ou plus en 1 minute' },
  root: { t: 'Connexion directe de root', niv: 'mineure', mitre: 'T1078.003', d: 'Session SSH ouverte par le compte root' },
  ids: { t: 'Alerte d\'un moteur externe', niv: 'majeure', mitre: null, d: 'Alerte transmise par Suricata ou Wazuh' },
};
// Plus grand nombre de valeurs distinctes dans une fenêtre glissante, avec les événements concernés.
function fenetre(l, ms, f) { let i = 0, best = { n: 0, l: [] }; const c = new Map(); for (let j = 0; j < l.length; j++) { const k = f(l[j], j); c.set(k, (c.get(k) || 0) + 1); while (l[j].t - l[i].t > ms) { const z = f(l[i], i); c.get(z) === 1 ? c.delete(z) : c.set(z, c.get(z) - 1); i++; } if (c.size > best.n) best = { n: c.size, l: l.slice(i, j + 1) }; } return best; }
const groupe = (l, f) => { const m = new Map(); for (const e of l) { const k = f(e); if (k == null) continue; m.has(k) ? m.get(k).push(e) : m.set(k, [e]); } return m; };
export function detecter(ev) {
  const A = [], add = (r, ip, l, txt, cle = '') => A.push({ id: `${r}|${ip}|${cle}|${l[0].t}`, r, ...REGLES[r], ip, n: l.length, debut: l[0].t, fin: l.at(-1).t, txt, preuves: l.slice(-8).map(e => e.brut) });
  for (const [ip, l] of groupe(ev.filter(e => e.type === 'echec'), e => e.ip)) {
    const w = fenetre(l, 120e3, (e, j) => j), u = fenetre(l, 600e3, e => e.user); if (u.n >= 5) add('spray', ip, u.l, `${u.n} comptes essayés depuis ${ip}`); if (w.n >= 5 && u.n < 5) add('force', ip, w.l, `${w.n} échecs en 2 minutes depuis ${ip}`);
    const ok = ev.find(e => e.type === 'succes' && e.ip === ip && l.filter(x => x.t <= e.t && e.t - x.t <= 600e3).length >= 5); if (ok) add('compromis', ip, [ok], `${ok.user} s'est connecté à ${ok.eq} depuis ${ip} après ${l.filter(x => x.t <= ok.t).length} échecs`);
  }
  const f = ev.filter(e => (e.type === 'refus' || e.type === 'flux') && e.dst);
  for (const [k, l] of groupe(f.filter(e => e.port), e => e.ip + '>' + e.dst)) { const w = fenetre(l, 60e3, e => e.port); if (w.n >= 10) add('ports', l[0].ip, w.l, `${w.n} ports testés sur ${l[0].dst} en moins d'une minute`, k); }
  for (const [ip, l] of groupe(f, e => e.ip)) { const w = fenetre(l, 60e3, e => e.dst); if (w.n >= 10) add('hotes', ip, w.l, `${w.n} machines testées en moins d'une minute`); }
  for (const [ip, l] of groupe(ev.filter(e => e.type === 'succes' && e.user === 'root'), e => e.ip)) add('root', ip, l, `root s'est connecté ${l.length} fois depuis ${ip}`);
  for (const [k, l] of groupe(ev.filter(e => e.type === 'ids'), e => e.src + e.msg + e.ip)) { add('ids', l[0].ip || '?', l, `${l[0].src === 'wazuh' ? 'Wazuh' : 'Suricata'} : ${l[0].msg}`, k); A.at(-1).niv = ['critique', 'majeure', 'mineure'][Math.min(3, Math.max(1, l[0].sev)) - 1]; }
  const R = { critique: 0, majeure: 1, mineure: 2 }; return A.sort((a, b) => R[a.niv] - R[b.niv] || b.fin - a.fin);
}
// Jeu d'exemple : une activité normale, puis une attaque. Les adresses externes sont réservées à la documentation (RFC 5737).
export function exemple(fin = Date.now()) {
  const L = [], z = n => String(n).padStart(2, '0'), iso = t => new Date(t).toISOString(), t0 = fin - 3600e3, M = Object.keys(MOIS), sys = t => { const d = new Date(t); return `${M[d.getMonth()]} ${d.getDate()} ${z(d.getHours())}:${z(d.getMinutes())}:${z(d.getSeconds())}`; };
  const ssh = (t, h, m) => L.push([t, `${iso(t)} ${h} sshd[${2000 + L.length}]: ${m}`]), P = (t, ip, dst, p) => L.push([t, `${sys(t)} FW1 %ASA-4-106023: Deny tcp src outside:${ip}/${40000 + L.length} dst dmz:${dst}/${p} by access-group "DEPUIS_INTERNET"`]);
  for (let i = 0; i < 24; i++) ssh(t0 + i * 145e3, ['DC1', 'MON1', 'WEB1'][i % 3], `Accepted publickey for ${['eddy', 'sauvegarde', 'ansible'][i % 3]} from 10.10.20.${20 + i % 3} port ${50000 + i} ssh2: ED25519 SHA256:exemple`);
  ssh(t0 + 400e3, 'DC1', 'Failed password for eddy from 10.10.10.12 port 51111 ssh2'); ssh(t0 + 412e3, 'DC1', 'Accepted password for eddy from 10.10.10.12 port 51112 ssh2');
  [21, 22, 23, 25, 53, 80, 110, 135, 139, 443, 445, 1433, 3306, 3389, 5900, 8080].forEach((p, i) => P(t0 + 1500e3 + i * 1500, '203.0.113.77', '172.16.0.10', p));
  for (let i = 0; i < 14; i++) ssh(t0 + 1800e3 + i * 4000, 'WEB1', `Failed password for ${i % 4 ? 'deploy' : 'deploy'} from 203.0.113.77 port ${42000 + i} ssh2`); ssh(t0 + 1862e3, 'WEB1', 'Accepted password for deploy from 203.0.113.77 port 42100 ssh2');
  ['admin', 'test', 'oracle', 'postgres', 'guest', 'ubuntu', 'pi'].forEach((u, i) => ssh(t0 + 2500e3 + i * 30e3, 'DC1', `Failed password for invalid user ${u} from 198.51.100.23 port ${43000 + i} ssh2`));
  L.push([t0 + 1870e3, JSON.stringify({ timestamp: iso(t0 + 1870e3), event_type: 'alert', src_ip: '172.16.0.10', dest_ip: '203.0.113.77', dest_port: 4444, proto: 'TCP', host: 'sonde-dmz', alert: { signature: 'LAB Connexion sortante inhabituelle depuis la DMZ', severity: 1 } })]);
  return L.sort((a, b) => a[0] - b[0]).map(l => l[1]).join('\n');
}
