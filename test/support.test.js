// NetLab Academy. © 2026 Eddy Dumoni. Tous droits réservés. Voir LICENSE.
import test from 'node:test'; import assert from 'node:assert/strict';
import { BASES, base, candidats, applique, flux, tirer, ticket } from '../js/pannes.js'; import { load, save } from '../js/moteur.js'; import { check } from '../js/scenarios.js';
const cl = n => { const x = load(save(n)); x.cp = null; return x; };
let utiles = 0;
for (const id of BASES) test('pannes sur ' + id, () => {
  const n = base(id), av = flux(n); assert.ok(Object.values(av).some(Boolean)); let u = 0;
  for (const f of candidats(n)) { const t = cl(n); applique(t, f.casse); const x = flux(t); if (!Object.keys(av).some(k => av[k] && !x[k])) continue; const r = cl(t); applique(r, f.fix); assert.deepEqual(flux(r), av, f.txt); u++; }
  assert.ok(u >= 5, id + ' : ' + u); utiles += u;
});
test('tickets tirés au hasard', () => {
  let g = 7; const rnd = () => (g = (g * 16807) % 2147483647) / 2147483647;
  for (let i = 0; i < 12; i++) { const T = JSON.parse(JSON.stringify(tirer(1 + i % 3, rnd))), sc = ticket(T), n = sc.neuf(); assert.equal(T.F.length, 1 + i % 3); assert.deepEqual(check(sc, n), [false, false]); for (const f of [...T.F].reverse()) applique(n, f.fix); assert.deepEqual(check(sc, n), [true, true], sc.why); }
  console.log('pannes réparables vérifiées :', utiles);
});
