// Point d'entrée commun à toutes les consoles.
import { begin, isHost } from './moteur.js';
import { exec, help, prompt, newSess, apply } from './ios.js';
import { hostExec, hostPrompt, HOSTW } from './hote.js';
export { newSess };
export const promptOf = (d, s) => isHost(d) ? hostPrompt(d) : prompt(d, s);
export function runLine(net, id, s, line) {
  const d = net.devs[id]; begin(net); if (line.trim()) { s.hist.push(line.trim()); net.hist.push({ d: id, c: line.trim() }); if (net.hist.length > 400) net.hist.shift(); }
  const r = isHost(d) ? hostExec(net, d, s, line) : exec(net, d, s, line); if (net.hist.length && line.trim()) net.hist.at(-1).ok = !r.err; net.steps = net.steps || []; return r;
}
// Exécute un bloc de configuration sur un équipement (scénarios, import).
export function script(net, id, txt) {
  const d = net.devs[id]; if (!isHost(d)) return apply(net, d, txt); const s = newSess(), bad = [];
  for (const l of txt.split('\n')) if (l.trim()) { const r = hostExec(net, d, s, l); if (/Error|invalid|not found|not recognized|Syntaxe|failed/i.test(r.out)) bad.push(`${id}: ${l.trim()} -> ${r.out}`); } return bad;
}
export function helpOf(net, id, s, line) {
  const d = net.devs[id]; if (!isHost(d)) return help(net, d, s, line); const w = HOSTW[d.kind === 'windows' ? 'windows' : 'linux'].filter(c => c.startsWith(line.trimStart())); return { words: w, args: [], part: line.trimStart(), full: true };
}
