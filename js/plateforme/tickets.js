// NetLab Academy. © 2026 Eddy Dumoni. Tous droits réservés. Voir LICENSE.
// Gestion des incidents : modèle, contrôles et rapport.
export const NIVEAUX = { P1: 'Critique', P2: 'Élevée', P3: 'Moyenne', P4: 'Faible' };
export const STATUTS = ['Nouveau', 'En diagnostic', 'En attente', 'Résolu', 'Clos'];
const CHAMPS = { titre: 120, desc: 2000, equip: 300, diag: 4000, cmds: 6000, reso: 4000, rca: 4000 }, REQUIS = { reso: 'la résolution', rca: 'la cause racine' };
export const suivant = (l, an = new Date().getFullYear()) => { const n = l.filter(t => t.id.startsWith(`INC-${an}-`)).reduce((m, t) => Math.max(m, +t.id.slice(9)), 0) + 1; return `INC-${an}-${String(n).padStart(4, '0')}`; };
export function valider(x) {
  const e = {}, o = {}; for (const [k, max] of Object.entries(CHAMPS)) { const v = String(x[k] ?? '').trim(); if (v.length > max) e[k] = `${max} caractères au maximum`; o[k] = v; }
  if (o.titre.length < 5) e.titre = 'Donnez un titre d\'au moins 5 caractères'; if (!o.desc) e.desc = 'Décrivez le problème'; if (!NIVEAUX[x.niv]) e.niv = 'Choisissez une criticité'; o.niv = x.niv; return { e, o, ok: !Object.keys(e).length };
}
export function creer(l, x, quand = Date.now()) { const v = valider(x); if (!v.ok) return { e: v.e }; const t = { ...v.o, id: suivant(l, new Date(quand).getFullYear()), statut: 'Nouveau', cree: quand, source: x.source || 'Saisie manuelle', hist: [{ t: quand, a: `Ticket créé (${x.source || 'saisie manuelle'})` }] }; return { t, l: [t, ...l] }; }
export function modifier(t, x, quand = Date.now()) {
  const v = valider({ ...t, ...x }); if (!v.ok) return { e: v.e }; const st = x.statut ?? t.statut; if (!STATUTS.includes(st)) return { e: { statut: 'Statut inconnu' } };
  if (['Résolu', 'Clos'].includes(st)) for (const [k, n] of Object.entries(REQUIS)) if (!v.o[k]) return { e: { [k]: `Renseignez ${n} avant de passer le ticket en « ${st} »` } };
  const hist = [...t.hist], noms = { titre: 'Titre', desc: 'Description', equip: 'Équipements', diag: 'Diagnostic', cmds: 'Commandes', reso: 'Résolution', rca: 'Cause racine', niv: 'Criticité' };
  const mod = Object.keys(noms).filter(k => v.o[k] !== t[k]); if (mod.length) hist.push({ t: quand, a: `Modifié : ${mod.map(k => noms[k]).join(', ')}` }); if (st !== t.statut) hist.push({ t: quand, a: `Statut : ${t.statut} → ${st}` });
  return { t: { ...t, ...v.o, statut: st, hist, clos: ['Résolu', 'Clos'].includes(st) ? t.clos ?? quand : undefined } };
}
const d = t => new Date(t).toLocaleString('fr-FR', { dateStyle: 'short', timeStyle: 'short' }), bloc = s => { const f = '`'.repeat(Math.max(3, ...[...s.matchAll(/`+/g)].map(m => m[0].length + 1))); return `${f}\n${s}\n${f}`; };
export const rapport = t => `# Rapport d'intervention ${t.id}

| Champ | Valeur |
| --- | --- |
| Titre | ${t.titre.replace(/\|/g, '\\|')} |
| Criticité | ${t.niv}, ${NIVEAUX[t.niv]} |
| Statut | ${t.statut} |
| Ouvert le | ${d(t.cree)} |
| Résolu le | ${t.clos ? d(t.clos) : 'non résolu'} |
| Origine | ${t.source} |
| Équipements | ${(t.equip || 'non précisés').replace(/\|/g, '\\|')} |

## Problème

${t.desc}

## Diagnostic

${t.diag || 'À compléter.'}

## Commandes utilisées

${t.cmds ? bloc(t.cmds) : 'Aucune commande enregistrée.'}

## Résolution

${t.reso || 'À compléter.'}

## Cause racine (RCA)

${t.rca || 'À compléter.'}

## Historique

${t.hist.map(h => `- ${d(h.t)} : ${h.a}`).join('\n')}
`;
