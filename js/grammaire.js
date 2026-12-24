// NetLab Academy. © 2026 Eddy Dumoni. Tous droits réservés. Voir LICENSE.
// Analyse des commandes : chaque commande est décrite par un motif, d'où l'on tire
// les abréviations, l'aide « ? », la complétion et les messages d'erreur.
import { ip2n, maskLen, vlanList } from './ip.js';

const IFN = [['GigabitEthernet', 'g'], ['Vlan', 'v'], ['Port-channel', 'po'], ['Loopback', 'lo'], ['Tunnel', 'tu']];
export function ifName(s) {
  const m = /^([a-z-]+)\s*(\d[\d/.]*)$/i.exec(s || ''); if (!m) return null;
  const e = IFN.find(([n, min]) => n.toLowerCase().startsWith(m[1].toLowerCase()) && m[1].length >= min.length); return e ? e[0] + m[2] : null;
}
const T = {
  ip: s => ip2n(s), mask: s => maskLen(s), wild: s => ip2n(s), word: s => s, vlans: s => vlanList(s),
  if: s => ifName(s), num: (s, r) => /^\d+$/.test(s) && (!r || (+s >= r[0] && +s <= r[1])) ? +s : null, len: s => /^\/?\d+$/.test(s) && +s.replace('/', '') <= 32 ? +s.replace('/', '') : null,
};
const LBL = { ip: 'A.B.C.D', mask: 'A.B.C.D  Masque', wild: 'A.B.C.D  Masque inverse', word: 'WORD', rest: 'LINE', vlans: 'WORD  Liste de VLAN, par exemple 10,20', if: 'Nom d\'interface', len: '/nn' };

// « a [b] {x:c|d} <n:num1-10> <r:rest> » -> liste de motifs sans option
function expand(s) {
  const m = /\[([^\]]*)\]/.exec(s); if (!m) return [s.trim().split(/\s+/)];
  return [...expand(s.replace(m[0], ' ')), ...expand(s.replace(m[0], ' ' + m[1] + ' '))];
}
const tok = t => {
  let m = /^<(\w+):([a-z]+)(?:(\d+)-(\d+))?>$/.exec(t); if (m) return { n: m[1], t: m[2], r: m[3] ? [+m[3], +m[4]] : null };
  m = /^\{(\w+):(.+)\}$/.exec(t); if (m) return { n: m[1], alt: m[2].split('|') };
  return { lit: t };
};
export class Grammar {
  constructor() { this.r = []; }
  add(modes, pat, f, o = {}) { for (const p of expand(pat)) this.r.push({ modes: modes.split(' '), p: p.map(tok), f, ...o }); return this; }
  // Avance dans les motifs mot après mot ; renvoie les états encore possibles.
  walk(mode, toks, no) {
    let st = this.r.filter(r => r.modes.includes(mode) && (!no || r.no)).map(r => ({ r, i: 0, a: {}, skip: 0 }));
    for (let k = 0; k < toks.length; k++) {
      const w = toks[k], lw = w.toLowerCase(), ex = [], pre = [], arg = [], words = new Set();
      for (const s of st) {
        if (s.skip) { arg.push({ ...s, skip: s.skip - 1, keep: 1 }); continue; }
        const t = s.r.p[s.i]; if (!t) { if (no && s.i) arg.push(s); continue; }
        const lits = t.lit ? [t.lit] : t.alt; if (lits) {
          const e = lits.find(l => l.toLowerCase() === lw), h = e ? [e] : lits.filter(l => l.toLowerCase().startsWith(lw)); if (!h.length) continue;
          if (!e) h.forEach(x => words.add(x)); (e ? ex : pre).push({ ...s, i: s.i + 1, a: t.n ? { ...s.a, [t.n]: h[0] } : s.a }); continue;
        }
        if (t.t === 'rest') { arg.push({ ...s, i: s.r.p.length, a: { ...s.a, [t.n]: toks.slice(k).join(' ') }, skip: toks.length - k - 1 }); continue; }
        let v = T[t.t](w, t.r), sk = 0;
        if (t.t === 'if' && v == null && toks[k + 1]) { v = ifName(w + toks[k + 1]); sk = 1; }
        if (v != null) arg.push({ ...s, i: s.i + 1, a: { ...s.a, [t.n]: v }, skip: sk });
      }
      const kept = arg.filter(s => s.keep).map(({ keep, ...s }) => s);
      const nx = ex.length ? [...ex, ...kept] : pre.length ? [...pre, ...kept] : arg.map(({ keep, ...s }) => s);
      if (!nx.length) return { bad: k };
      if (!ex.length && words.size > 1) return { amb: k, st: nx };
      st = nx;
    }
    return { st };
  }
  match(mode, toks, no) {
    const w = this.walk(mode, toks, no); if (!w.st || w.amb != null) return w;
    const f = w.st.filter(s => !s.skip && (s.i === s.r.p.length || (no && s.i >= (s.r.no === true ? 1 : s.r.no)))).sort((a, b) => (b.i === b.r.p.length) - (a.i === a.r.p.length) || (b.i - a.i) || a.r.p.length - b.r.p.length);
    return f.length ? { hit: f[0] } : { inc: true };
  }
  next(mode, toks, part, no) {
    const w = this.walk(mode, toks, no); if (!w.st || w.amb != null) return w;
    const o = new Map(); let cr = !toks.length ? false : w.st.some(s => !s.skip && s.i === s.r.p.length);
    for (const s of w.st) { const t = s.r.p[s.i]; if (s.skip || !t) continue; for (const l of t.lit ? [t.lit] : t.alt || []) if (l.toLowerCase().startsWith(part.toLowerCase())) o.set(l, 1); if (t.t && !part) o.set('<' + (t.t === 'num' ? (t.r ? t.r.join('-') : '0-4294967295') : LBL[t.t]) + '>', 0); }
    return { o, cr };
  }
}
