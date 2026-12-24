// NetLab Academy. © 2026 Eddy Dumoni. Tous droits réservés. Voir LICENSE.
// Point d'entrée commun à toutes les consoles.
import { begin, isHost, probe } from './moteur.js';
import { exec, help, prompt, newSess, apply } from './ios.js';
import { hostExec, hostPrompt, HOSTW } from './hote.js';
import { journal } from './journal.js';
export { newSess, journal };
// Équipement et session réellement utilisés, à travers les SSH et Telnet imbriqués.
export const cible = (net, id, s) => { while (s.remote) { id = s.remote.id; s = s.remote.s; } return { id, s, d: net.devs[id] }; };
export const promptOf = (d, s, net) => { if (s.remote && net) { const c = cible(net, d.id, s); d = c.d; s = c.s; } return s.ask ? s.ask.m : isHost(d) ? hostPrompt(d) : prompt(d, s); };
export const cache = (net, id, s) => !!cible(net, id, s).s.ask?.hide;

function ligne(net, id, s, line) {
  const d = net.devs[id];
  if (s.remote) {
    const m = s.remote, T = net.devs[m.id]; if (!T?.power || probe(net, d, { proto: 'tcp', dst: m.dst, dport: m.port })[0]?.k !== 'open') { s.remote = null; return { out: 'client_loop: send disconnect: Broken pipe', err: 1 }; }
    begin(net); const r = ligne(net, m.id, m.s, line); if (m.s.closed) { s.remote = null; r.out = (r.out ? r.out + '\n' : '') + (isHost(d) ? 'Connection closed.' : `[Connection to ${T.hostname} closed by foreign host]`); } return r;
  }
  if (s.ask) { const a = s.ask; s.ask = null; const o = a.f(line.trim()); return { out: typeof o === 'string' ? o : o?.out || '' }; }
  const h = line.trim() && { d: id, c: line.trim() }; if (h) { s.hist.push(h.c); if (s.vty) h.via = 1; net.hist.push(h); if (net.hist.length > 400) net.hist.shift(); }
  if (isHost(d) && s.vty && /^(exit|logout)$/.test(line.trim())) { s.closed = 1; return { out: '' }; }
  const r = isHost(d) ? hostExec(net, d, s, line) : exec(net, d, s, line); if (h) h.ok = !r.err; return r;
}
export function runLine(net, id, s, line) { begin(net); net.events = []; const r = ligne(net, id, s, line); net.steps ||= []; if (net.prev) journal(net); return r; }

// Exécute un bloc de configuration sur un équipement (scénarios, import).
export function script(net, id, txt) {
  const d = net.devs[id]; if (!isHost(d)) return apply(net, d, txt); const s = newSess(), bad = [];
  for (const l of txt.split('\n')) if (l.trim()) { const r = hostExec(net, d, s, l); if (/Error|invalid|not found|not recognized|Syntaxe|failed/i.test(r.out)) bad.push(`${id}: ${l.trim()} -> ${r.out}`); } return bad;
}
export function helpOf(net, id, s, line) {
  const c = cible(net, id, s), d = c.d; if (c.s.ask) return { words: [], args: [] }; if (!isHost(d)) return help(net, d, c.s, line); const w = HOSTW[d.kind === 'windows' ? 'windows' : 'linux'].filter(c => c.startsWith(line.trimStart())); return { words: w, args: [], part: line.trimStart(), full: true };
}
