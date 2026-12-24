// NetLab Academy. © 2026 Eddy Dumoni. Tous droits réservés. Voir LICENSE.
import test from 'node:test'; import assert from 'node:assert/strict'; import { QCM, CERTS } from '../js/qcm.js';
test('QCM bien formés', () => { for (const c of Object.keys(CERTS)) assert.ok(QCM.filter(q => q.c === c).length >= 12, c); for (const q of QCM) { assert.equal(new Set(q.o).size, 4, q.q); assert.ok(q.e.length > 30 && CERTS[q.c]); } assert.equal(new Set(QCM.map(q => q.q)).size, QCM.length); });
