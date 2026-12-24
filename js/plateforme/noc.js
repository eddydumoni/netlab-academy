// NetLab Academy. © 2026 Eddy Dumoni. Tous droits réservés. Voir LICENSE.
// Supervision : mesures, alertes et connecteur Prometheus.
// Disponibilité, latence et pertes viennent de vrais pings dans le moteur. CPU et mémoire sont générés, et présentés comme tels.
import { cp, begin, ping, isHost, short } from '../moteur.js'; import { candidats, applique, flux } from '../pannes.js'; import { copie, change } from './infra.js';

export const SONDE = 'MON1';
// Un pare-feu ne répond au ping que sur l'interface du côté de la sonde.
const adresse = d => Object.values(d.ifs).find(i => i.nameif === 'inside')?.ip ?? Object.values(d.ifs).find(i => i.ip != null && !i.shut && i.k !== 'loop')?.ip ?? Object.values(d.ifs).find(i => i.ip != null)?.ip ?? null;
const hasard = (id, t) => { let x = t * 7919; for (const c of id) x = (x * 31 + c.charCodeAt(0)) >>> 0; x ^= x >>> 13; return (Math.imul(x, 0x5bd1e995) >>> 0) / 2 ** 32; };

// Une mesure complète du réseau à l'instant t (entier croissant).
export function mesurer(net, t) {
  const c = cp(net), src = net.devs[SONDE], res = [];
  for (const d of Object.values(net.devs)) {
    const ifs = Object.values(d.ifs).filter(i => i.k === 'phys').filter(i => net.links.some(l => (l.a.d === d.id && l.a.i === i.n) || (l.b.d === d.id && l.b.i === i.n))).map(i => ({ n: short(i.n), up: d.power && !!c.up[d.id + '|' + i.n], shut: i.shut, rx: i.rx, tx: i.tx }));
    const ip = adresse(d); let lat = null, perte = null;
    if (d.id === SONDE) { lat = 0; perte = d.power ? 0 : 100; } else if (ip != null && src?.power) { let ok = 0, s = 0; for (let k = 0; k < 4; k++) { begin(net); const r = ping(net, src, ip); if (r.k === 'reply') { ok++; s += r.t; } } perte = 100 - ok * 25; lat = ok ? s / ok : null; }
    const joint = ip == null ? d.power && ifs.some(i => i.up) : perte != null && perte < 100, base = { router: 18, switch: 11, firewall: 27, server: 34 }[d.kind] ?? 9;
    res.push({ id: d.id, kind: d.kind, ip, power: d.power, joint, lat, perte, ifs, cpu: d.power ? Math.round(base + hasard(d.id, t) * 16) : null, mem: d.power ? Math.round(base + 22 + hasard(d.id + 'm', t >> 3) * 8) : null });
  }
  return { t, res, ospf: c.oadj.length / 2, stp: new Set(Object.entries(c.stp).flatMap(([d, v]) => Object.values(v).flatMap(t => Object.entries(t.ports).filter(([, p]) => p.st === 'BLK').map(([i]) => d + i)))).size };
}
// Règles d'alerte. Chaque alerte a une clé stable, qui permet de l'ouvrir et de la fermer une seule fois.
export function alertes(m, seuil = { lat: 60, cpu: 85 }) {
  const o = [];
  for (const d of m.res) {
    const infra = !['linux', 'windows'].includes(d.kind);
    if (!d.power) { o.push({ cle: d.id + '|eteint', niv: 'critique', eq: d.id, txt: `${d.id} est éteint` }); continue; }
    if (!d.joint) o.push({ cle: d.id + '|injoignable', niv: infra ? 'critique' : 'majeure', eq: d.id, txt: `${d.id} ne répond plus à la sonde ${SONDE}` });
    else if (d.perte > 0) o.push({ cle: d.id + '|perte', niv: 'majeure', eq: d.id, txt: `${d.id} perd ${d.perte} % des paquets` });
    if (d.lat > seuil.lat) o.push({ cle: d.id + '|latence', niv: 'mineure', eq: d.id, txt: `Latence de ${d.lat.toFixed(0)} ms vers ${d.id}` });
    if (d.cpu > seuil.cpu) o.push({ cle: d.id + '|cpu', niv: 'mineure', eq: d.id, txt: `CPU de ${d.id} à ${d.cpu} %` });
    if (infra) for (const i of d.ifs) if (!i.up) o.push({ cle: `${d.id}|${i.n}`, niv: 'majeure', eq: d.id, txt: `Interface ${i.n} de ${d.id} coupée${i.shut ? ' (shutdown)' : ''}` });
  }
  if (!m.ospf) o.push({ cle: 'ospf', niv: 'critique', eq: 'CORE1', txt: 'Aucun voisinage OSPF entre le siège et l\'agence' });
  return o;
}
// Compare deux séries d'alertes et tient le journal.
export function suivre(actives, vues, quand) {
  const ev = [], A = new Map(actives.map(a => [a.cle, a])), V = new Map(vues.map(a => [a.cle, a]));
  for (const a of vues) if (!A.has(a.cle)) { A.set(a.cle, { ...a, depuis: quand }); ev.push({ t: quand, type: 'ouverte', ...a }); } else Object.assign(A.get(a.cle), { txt: a.txt, niv: a.niv });
  for (const a of actives) if (!V.has(a.cle)) { A.delete(a.cle); ev.push({ t: quand, type: 'résolue', ...a, duree: quand - a.depuis }); }
  return { actives: [...A.values()], ev };
}
// Injecte une panne tirée au hasard, à condition qu'elle ait un effet et que sa réparation soit vérifiée.
export function panne(net, rnd = Math.random) {
  const av = flux(net), C = candidats(net);
  for (let k = 0; k < 40 && C.length; k++) {
    const f = C.splice(rnd() * C.length | 0, 1)[0], n = copie(net); applique(n, f.casse); const x = flux(n); if (!Object.keys(av).some(z => av[z] && !x[z])) continue;
    applique(n, f.fix); const y = flux(n); if (Object.keys(av).some(z => av[z] !== y[z])) continue;
    applique(net, f.casse); return { txt: f.txt, d: f.d, fix: f.fix, journal: change(net) };
  }
  return null;
}
export const reparer = (net, p) => { applique(net, p.fix); return change(net); };

// ---------- Mode réel : API HTTP de Prometheus, en lecture seule ----------
export function urlSure(txt) {
  let u; try { u = new URL(String(txt).trim()); } catch { throw new Error('Adresse invalide. Exemple : http://localhost:9090'); }
  if (!['http:', 'https:'].includes(u.protocol)) throw new Error('Seuls http et https sont acceptés.');
  if (u.username || u.password) throw new Error('N\'écrivez pas d\'identifiants dans l\'adresse.');
  return u.origin + u.pathname.replace(/\/+$/, '');
}
export const REQUETES = {
  up: 'up',
  cpu: '100 - avg by (instance) (rate(node_cpu_seconds_total{mode="idle"}[2m])) * 100',
  mem: '100 * (1 - node_memory_MemAvailable_bytes / node_memory_MemTotal_bytes)',
  lat: 'probe_duration_seconds * 1000',
  ifs: 'ifOperStatus',
};
export async function prometheus(base, aller = fetch, delai = 6000) {
  const url = urlSure(base), lire = async q => {
    const r = await aller(`${url}/api/v1/query?query=${encodeURIComponent(q)}`, { signal: AbortSignal.timeout(delai), credentials: 'omit' });
    if (!r.ok) throw new Error(`Prometheus a répondu ${r.status}`); const j = await r.json(); if (j.status !== 'success' || !Array.isArray(j.data?.result)) throw new Error(j.error || 'Réponse inattendue'); return j.data.result;
  };
  const [up, ...reste] = await Promise.all(Object.values(REQUETES).map(lire)), D = {};
  for (const s of up) { const k = s.metric.instance || '?'; D[k] ??= { id: k, jobs: [], up: true }; D[k].jobs.push(s.metric.job || ''); if (+s.value[1] !== 1) D[k].up = false; }
  const [cpu, mem, lat, ifs] = reste, pose = (l, k) => l.forEach(s => { const d = D[s.metric.instance]; if (d && Number.isFinite(+s.value[1])) d[k] = +s.value[1]; }); pose(cpu, 'cpu'); pose(mem, 'mem'); pose(lat, 'lat');
  for (const s of ifs) { const d = D[s.metric.instance]; if (d) (d.ifs ??= []).push({ n: s.metric.ifDescr || s.metric.ifName || s.metric.ifIndex, up: +s.value[1] === 1 }); }
  return Object.values(D).sort((a, b) => a.up - b.up || a.id.localeCompare(b.id));
}
