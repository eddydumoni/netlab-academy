// NetLab Academy. © 2026 Eddy Dumoni. Tous droits réservés. Voir LICENSE.
// Progression et brouillons gardés dans le navigateur. Tout fonctionne aussi sans stockage.
const mem = {}; export const get = (k, d) => { try { const v = localStorage.getItem('netlab.' + k); return v ? JSON.parse(v) : mem[k] ?? d; } catch { return mem[k] ?? d; } };
export const put = (k, v) => { mem[k] = v; try { localStorage.setItem('netlab.' + k, JSON.stringify(v)); } catch { /* stockage indisponible */ } };
export const prog = () => get('prog', {}); export const note = (id, s) => { const p = prog(); p[id] = Math.max(p[id] || 0, s); put('prog', p); };
export const quiz = () => get('quiz', {});
