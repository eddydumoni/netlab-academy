// NetLab Academy. © 2026 Eddy Dumoni. Tous droits réservés. Voir LICENSE.
// Sessions distantes : SSH et Telnet ouvrent réellement la console de l'autre équipement.
import { probe, isHost, short } from './moteur.js'; import { n2ip } from './ip.js';
export const hache = s => { let a = 0x811c9dc5, b = 0x1000193; for (const c of 'netlab' + s) { a = Math.imul(a ^ c.charCodeAt(0), 0x01000193) >>> 0; b = Math.imul(b + c.charCodeAt(0), 0x85ebca6b) >>> 0; } return '$nl$' + a.toString(36) + b.toString(36); };
export const demande = (s, m, f, hide = true) => { s.ask = { m, hide, f }; return ''; };
export const banniere = d => { const l = (d.misc || []).find(l => /^banner motd/.test(l)); return l ? l.replace(/^banner motd\s+(\S)(.*?)\1?$/, '$2') + '\n' : ''; };

// Renvoie null si le port ne répond pas : l'appelant affiche alors l'erreur de son système.
export function connecter(net, d, s, { dst, port, user, ssh }) {
  const r = probe(net, d, { proto: 'tcp', dst, dport: port })[0]; if (r?.k !== 'open') return { ko: r };
  const id = [...net.steps].reverse().find(e => /^accepte la connexion/.test(e.m))?.d ?? d.id, T = net.devs[id], ip = n2ip(dst); s.src = null;
  const ouvre = mode => { s.remote = { id, dst, port, s: { mode: mode || 'user', ifs: [], hist: [], vty: 1 } }; return banniere(T) + (isHost(T) ? `Linux ${T.hostname} 6.12 x86_64\nVous êtes connecté à ${T.hostname}. Tapez exit pour revenir.` : ''); };
  const refus = `${user}@${ip}: Permission denied (publickey,password).`;
  if (ssh) {
    const ok = isHost(T) ? p => p === 'lab' && 'user' : p => T.users[user]?.h === hache(p) && (T.users[user].priv === 15 ? 'priv' : 'user');
    const essai = n => demande(s, `${user}@${ip}'s password: `, p => { const m = ok(p); return m ? ouvre(m) : n < 3 ? (essai(n + 1), 'Permission denied, please try again.') : refus; }); return { out: essai(1) };
  }
  if (isHost(T)) return { out: `Trying ${ip}...\nConnected to ${ip}.\nConnection closed by foreign host.` };
  const h = `Trying ${ip} ... Open\n${banniere(T)}`, v = T.vty;
  if (v.login === 'none') return { out: h + ouvre() };
  if (v.login === 'local') { const tour = n => demande(s, 'Username: ', u => demande(s, 'Password: ', p => T.users[u]?.h === hache(p) ? ouvre(T.users[u].priv === 15 ? 'priv' : 'user') : n < 3 ? (tour(n + 1), '% Login invalid\n') : `% Login invalid\n[Connection to ${ip} closed by foreign host]`), false); tour(1); return { out: h + 'User Access Verification\n' }; }
  if (!v.pass) return { out: h + `\nPassword required, but none set\n[Connection to ${ip} closed by foreign host]` };
  const tour = n => demande(s, 'Password: ', p => p === v.pass ? ouvre() : n < 3 ? (tour(n + 1), '') : `% Bad passwords\n[Connection to ${ip} closed by foreign host]`); tour(1); return { out: h + 'User Access Verification\n' };
}
