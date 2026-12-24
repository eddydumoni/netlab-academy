// NetLab Academy. © 2026 Eddy Dumoni. Tous droits réservés. Voir LICENSE.
// Outils communs aux pages : gabarits échappés par défaut, actions, onglets, graphiques et défis.
import { esc } from '../topo.js'; import { get, put } from '../stock.js'; import { toast } from '../atelier.js';
class Brut { constructor(s) { this.s = s; } toString() { return this.s; } }
export const brut = s => new Brut(s);
const val = v => v instanceof Brut ? v.s : Array.isArray(v) ? v.map(val).join('') : v == null || v === false ? '' : esc(v);
export const h = (s, ...v) => new Brut(s.reduce((a, x, i) => a + val(v[i - 1]) + x)); // tout ce qui est inséré est échappé, sauf un autre gabarit

let fermer = null; export const quitterVue = () => { fermer?.(); fermer = null; };
export const surSortie = f => { const a = fermer; fermer = () => { a?.(); f(); }; };
// Affiche une page et relie ses actions. Un élément data-a="nom" appelle actions.nom(élément, données).
export function monter(M, rendu, actions) {
  const r = document.createElement('div'); r.className = 'page'; M.replaceChildren(r); M.scrollTop = 0;
  const maj = () => {
    const f = document.activeElement, id = r.contains(f) ? f.id : '', cle = r.contains(f) && !id && f.dataset.a ? `[data-a="${f.dataset.a}"]${f.dataset.k != null ? `[data-k="${CSS.escape(f.dataset.k)}"]` : ''}` : '', sel = id && 'selectionStart' in f ? f.selectionStart : null, sc = [...r.querySelectorAll('[data-sc]')].map(e => [e.dataset.sc, e.scrollTop, e.scrollLeft]); r.innerHTML = rendu(); if (cle) r.querySelector(cle)?.focus({ preventScroll: true });
    if (id) { const e = document.getElementById(id); e?.focus({ preventScroll: true }); try { if (sel != null) e.setSelectionRange(sel, sel); } catch { /* champ sans curseur */ } } for (const [k, t, l] of sc) { const e = r.querySelector(`[data-sc="${k}"]`); if (e) { e.scrollTop = t; e.scrollLeft = l; } } actions.apres?.(r);
  };
  const lance = async (e, d) => { const f = actions[e.dataset.a]; if (!f) return; try { if (await f(e, d) !== false && r.isConnected) maj(); } catch (x) { toast(x.message); } };
  r.addEventListener('click', e => { const b = e.target.closest('[data-a]'); if (b && !b.matches('form,select,input,textarea') && !b.disabled) { if (b.tagName === 'A') e.preventDefault(); lance(b); } });
  r.addEventListener('change', e => { if (e.target.matches('select[data-a],input[data-a]:not([data-vif])')) lance(e.target); }); r.addEventListener('input', e => { if (e.target.matches('[data-vif]')) lance(e.target); });
  r.addEventListener('submit', e => { e.preventDefault(); lance(e.target, Object.fromEntries(new FormData(e.target))); }); maj(); return maj;
}
export const tete = (t, d, mode = 'Simulation') => h`<header class="tete"><div><h1>${t}</h1><p class="lead">${d}</p></div>${mode && h`<span class="mode ${mode === 'Réel' ? 'reel' : ''}">${mode}</span>`}</header>`;
export const onglets = (l, cur, a = 'onglet') => h`<div class="ong" role="tablist">${l.map(([k, t]) => h`<button role="tab" data-a="${a}" data-k="${k}" aria-selected="${k === cur}">${t}</button>`)}</div>`;
export const choix = (id, l, cur, a, x = '') => h`<select id="${id}" data-a="${a}" ${brut(x)}>${l.map(o => { const [v, t] = Array.isArray(o) ? o : [o, o]; return h`<option value="${v}" ${String(v) === String(cur) ? brut('selected') : ''}>${t}</option>`; })}</select>`;
export const table = (c, l, vide = 'Rien à afficher.') => l.length ? h`<div class="scroll"><table><thead><tr>${c.map(x => h`<th>${x}</th>`)}</tr></thead><tbody>${l}</tbody></table></div>` : h`<p class="mut">${vide}</p>`;
export const niv = n => h`<span class="niv ${n}"><i></i>${n}</span>`; export const etat = (ok, t) => h`<span class="niv ${ok ? 'bon' : 'critique'}"><i></i>${t}</span>`;
export const etapes = E => h`<ol class="trace">${E.map(e => h`<li class="${e.ok ? 'ok' : 'ko'}"><b>${e.ok ? 'OK' : 'Arrêt'}</b><span>${e.t}${e.d ? h` : <span class="mut">${e.d}</span>` : ''}</span></li>`)}</ol>`;
export const chiffres = l => h`<div class="kpi">${l.map(([v, t, c]) => h`<div class="${c || ''}"><b>${v}</b><span>${t}</span></div>`)}</div>`;
export const heure = t => new Date(t).toLocaleTimeString('fr-FR'), dateH = t => new Date(t).toLocaleString('fr-FR', { dateStyle: 'short', timeStyle: 'medium' });
export const telecharger = (nom, txt, type = 'text/plain') => { const a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([txt], { type })); a.download = nom; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 2000); return false; };
export const couleurDiff = d => h`<pre class="diff" tabindex="0">${d.map(([s, l]) => h`<span class="${s === '+' ? 'plus' : s === '-' ? 'moins' : ''}">${s} ${l}</span>`)}</pre>`;
// Courbe à une seule série : l'infobulle donne chaque valeur, et le tableau voisin donne la dernière.
export function courbe(l, unite, nom, { w = 260, ht = 54, max } = {}) {
  const n = l.length, v = l.filter(x => x != null); if (!v.length) return h`<p class="mut sm">Pas encore de mesure.</p>`; const M = max ?? Math.max(...v) * 1.15 ?? 1, X = i => n < 2 ? w / 2 : 4 + i * (w - 8) / (n - 1), Y = x => ht - 4 - (x / (M || 1)) * (ht - 10); let d = '', haut = false; l.forEach((x, i) => { if (x == null) { haut = false; return; } d += `${haut ? 'L' : 'M'}${X(i).toFixed(1)} ${Y(x).toFixed(1)}`; haut = true; }); const p = (w - 8) / Math.max(1, n - 1);
  return h`<svg class="courbe" viewBox="0 0 ${w} ${ht}" role="img" aria-label="${nom}, dernière valeur ${v.at(-1).toFixed(1)} ${unite}"><path class="base" d="M0 ${ht - 4}H${w}"/><path class="trait" d="${d}"/>${l.at(-1) != null && h`<circle cx="${X(n - 1)}" cy="${Y(l.at(-1))}" r="4"/>`}${l.map((x, i) => h`<rect x="${X(i) - p / 2}" y="0" width="${p}" height="${ht}"><title>${x == null ? 'Aucune réponse' : `${x.toFixed(1)} ${unite}`}</title></rect>`)}</svg>`;
}
export function barres(l, nom) { const M = Math.max(1, ...l.map(x => x.n)), w = 640, ht = 120, p = w / l.length; return h`<div class="barres"><svg viewBox="0 0 ${w} ${ht + 1}" role="img" aria-label="${nom}">${l.map((x, i) => { const y = x.n / M * (ht - 6), W = Math.min(24, p - 2); return h`<g><rect class="zone" x="${i * p}" y="0" width="${p}" height="${ht}"/><path d="M${i * p + (p - W) / 2} ${ht}v${-Math.max(0, y - 3)}q0-3 3-3h${W - 6}q3 0 3 3v${Math.max(0, y - 3)}z" ${x.n ? '' : brut('visibility="hidden"')}/><title>${x.t} : ${x.n} événement${x.n > 1 ? 's' : ''}</title></g>`; })}<path class="base" d="M0 ${ht}H${w}"/></svg><p><span>${l[0].t}</span><span>maximum ${M}</span><span>${l.at(-1).t}</span></p></div>`; }
export const jauge = (v, max, t) => { const p = Math.min(100, v / max * 100); return h`<div class="jauge"><span>${t}</span><span class="bar"><i style="width:${p.toFixed(0)}%"></i></span></div>`; };

// ---------- Défis : un scénario modifie l'état du module, et une fonction vérifie le résultat ----------
export const reussis = () => get('defis', {});
export function defis(liste, D, { sol } = {}) {
  const R = reussis(), d = liste.find(x => x.id === D?.id); if (!d) return h`<div class="labs">${liste.map(x => h`<a class="lab" href="#" data-a="defi" data-k="${x.id}"><div><h3>${x.t}</h3><p>${x.ctx}</p></div><span class="sc ${R[x.id] ? 'ok' : ''}">${R[x.id] ? 'Résolu' : 'À faire'}</span></a>`)}</div>`;
  return h`<section class="defi ${D.ok ? 'gagne' : ''}"><div class="row"><h2 style="margin-right:auto">${d.t}</h2><button data-a="defiQuitter">Quitter le scénario</button></div><p>${d.ctx}</p><p><b>Objectif :</b> ${d.goal}</p>${D.ok ? h`<p><b>Résolu.</b> ${d.why}</p>` : h`<div class="row"><button class="pri" data-a="defiVerifier">Vérifier</button>${D.aide ? h`<span>${d.aide}</span>` : h`<button data-a="defiAide">Indice</button>`}</div>${D.rate && h`<p class="ko">L'objectif n'est pas encore atteint.</p>`}${sol && D.aide && d.sol && h`<details><summary>Solution</summary><pre>${d.sol.join('\n')}</pre></details>`}`}</section>`;
}
// Actions communes. S.etat est l'état du module, S.defi le scénario en cours, neuf(d) un état de départ.
export const actionsDefis = (S, liste, neuf, garder) => ({
  defi: b => { const d = liste.find(x => x.id === b.dataset.k); S.etat = neuf(d); d.casse(S.etat); S.defi = { id: d.id }; S.ong = d.ong || S.ongDefi || S.ong; garder(); }, defiQuitter: () => { S.defi = null; S.etat = neuf(); garder(); }, defiAide: () => { S.defi.aide = true; garder(); },
  defiVerifier: () => { const d = liste.find(x => x.id === S.defi.id); S.defi.ok = !!d.ok(S.etat); S.defi.rate = !S.defi.ok; if (S.defi.ok) put('defis', { ...reussis(), [d.id]: Date.now() }); garder(); },
});
// État d'un module, gardé dans le navigateur. Une sauvegarde illisible est ignorée.
export const memoire = (cle, defaut, forme) => { let e = get('m.' + cle); try { if (e && !forme(e.etat)) e = null; } catch { e = null; } const S = e || { etat: defaut(), defi: null }; return [S, () => put('m.' + cle, { etat: S.etat, defi: S.defi })]; };
