// NetLab Academy. © 2026 Eddy Dumoni. Tous droits réservés. Voir LICENSE.
import test from 'node:test'; import assert from 'node:assert/strict';
import { SCENARIOS, MODELES, build, check } from '../js/scenarios.js'; import { runLine, newSess } from '../js/console.js'; import { runCfg, apply } from '../js/ios.js'; import { isHost, cp } from '../js/moteur.js'; import { exportReel } from '../js/reel.js';
export function solve(sc, net) { const S = {}, err = []; for (const [d, t] of sc.sol) { S[d] ??= { ...newSess(), mode: 'priv' }; for (const l of t.split('\n')) { const r = runLine(net, d, S[d], l); if (r.err) err.push(`${d}> ${l}\n${r.out}`); } } return err; }
for (const sc of SCENARIOS) test(`${sc.id} ${sc.t}`, () => {
  const net = build(sc); assert.deepEqual(net.bad, [], 'configuration de départ');
  assert.equal(sc.steps.reduce((a, s) => a + s.p, 0), 100, 'le total des points vaut 100');
  const a = check(sc, net); assert.deepEqual(a, sc.steps.map(() => false), 'aucun objectif atteint au départ : ' + a);
  assert.deepEqual(solve(sc, net), [], 'commandes de la solution'); const b = check(sc, net); assert.deepEqual(b, sc.steps.map(() => true), 'objectifs après la solution : ' + b); assert.ok(!net.storm);
  for (const d of Object.values(net.devs)) if (!isHost(d)) { const c = runCfg(net, d); assert.deepEqual(apply(net, d, c), [], d.id); assert.equal(runCfg(net, d), c, 'configuration rechargeable de ' + d.id); }
  assert.ok(exportReel(net).startsWith('#!'));
});
for (const [k, m] of Object.entries(MODELES)) test('modèle ' + k, () => { const n = build(m); assert.deepEqual(n.bad, []); cp(n); });
