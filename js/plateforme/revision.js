// NetLab Academy. © 2026 Eddy Dumoni. Tous droits réservés. Voir LICENSE.
// Révisions : tirage, examen blanc et cartes mémoire espacées (méthode de Leitner).
const JOUR = 864e5; export const DELAIS = [0, 1, 3, 7, 14, 30], PAR_QUESTION = 90;
export const melange = (a, rnd = Math.random) => { a = [...a]; for (let i = a.length - 1; i > 0; i--) { const j = rnd() * (i + 1) | 0; [a[i], a[j]] = [a[j], a[i]]; } return a; };
// Entraînement : d'abord les questions ratées, puis les nouvelles, puis les réussies.
export const serie = (l, quiz, n = 10, rnd) => melange(l, rnd).sort((a, b) => (quiz[a.q] || 0) - (quiz[b.q] || 0)).slice(0, n);
export function examen(l, n, rnd) { // répartit les questions entre les thèmes
  const T = {}; for (const x of melange(l, rnd)) (T[x.th] ??= []).push(x); const o = [], K = melange(Object.keys(T), rnd); while (o.length < Math.min(n, l.length)) for (const k of K) if (T[k].length && o.length < n) o.push(T[k].pop()); return melange(o, rnd).map(x => ({ ...x, choix: melange(x.o, rnd), rep: null }));
}
export function corriger(l) { const T = {}; let ok = 0; for (const x of l) { const j = x.rep === x.o[0], t = T[x.th] ??= { ok: 0, n: 0 }; t.n++; if (j) { ok++; t.ok++; } } return { ok, n: l.length, pct: Math.round(ok / l.length * 100), T, rate: l.filter(x => x.rep !== x.o[0]) }; }
export const dues = (l, C, t = Date.now()) => l.filter(x => !C[x.q] || C[x.q].t <= t).sort((a, b) => (C[a.q]?.t ?? Infinity) - (C[b.q]?.t ?? Infinity));
export const noter = (c, su, t = Date.now()) => { const b = su ? Math.min((c?.b ?? 0) + 1, DELAIS.length - 1) : 0; return { b, t: su ? t + DELAIS[b] * JOUR : t + 6e5 }; };
