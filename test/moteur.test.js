// NetLab Academy. © 2026 Eddy Dumoni. Tous droits réservés. Voir LICENSE.
import test from 'node:test'; import assert from 'node:assert/strict';
import * as M from '../js/moteur.js'; import { runLine, newSess, script, helpOf } from '../js/console.js'; import { build, scById, MODELES } from '../js/scenarios.js'; import { ip2n } from '../js/ip.js';
const g = i => 'GigabitEthernet0/' + i, run = (n, d, ...l) => { const s = { ...newSess(), mode: 'priv' }; let o; for (const c of l) o = runLine(n, d, s, c).out; return o; };
test('abréviations, erreurs et aide', () => {
  const n = M.newNet(); M.addDev(n, 'R1', 'router'); const s = newSess(), x = l => runLine(n, 'R1', s, l).out;
  assert.match(x('conf t'), /Invalid input/); x('en'); assert.match(x('sh'), /Incomplete/); assert.match(x('c'), /Ambiguous/); assert.match(x('sh ip int brie'), /GigabitEthernet0\/3/); x('conf t'); x('int gi 0/1'); assert.equal(s.mode, 'if'); assert.match(x('ip add 10.0.0.0 255.255.255.0'), /Bad mask/); assert.equal(x('ip add 10.0.0.1 255.255.255.0'), ''); assert.match(x('do sh run int g0/1'), /ip address 10.0.0.1/); x('no ip address'); assert.equal(n.devs.R1.ifs[g(1)].ip, null); x('router ospf 1'); assert.equal(s.mode, 'ospf');
  assert.ok(helpOf(n, 'R1', { ...s, mode: 'priv' }, 'show ip ').words.includes('route')); assert.deepEqual(helpOf(n, 'R1', { ...s, mode: 'priv' }, 'conf').words, ['configure']);
});
test('le spanning tree coupe la boucle, sa désactivation provoque une tempête', () => {
  const n = M.newNet(); for (const s of ['A', 'B', 'C']) M.addDev(n, s, 'switch'); M.addLink(n, 'A', g(1), 'B', g(1)); M.addLink(n, 'B', g(2), 'C', g(2)); M.addLink(n, 'C', g(1), 'A', g(2)); for (const [p, s, a] of [['P', 'A', 1], ['Q', 'B', 2]]) { const d = M.addDev(n, p, 'linux'); d.ifs.eth0.ip = a; d.ifs.eth0.len = 24; M.addLink(n, p, 'eth0', s, g(5)); }
  M.begin(n); assert.equal(M.ping(n, n.devs.P, 2).k, 'reply'); assert.equal(n.storm, false); assert.equal(Object.values(n.cp.stp).flatMap(v => Object.values(v[1].ports)).filter(p => p.st === 'BLK').length, 1);
  for (const s of ['A', 'B', 'C']) script(n, s, 'no spanning-tree vlan 1'); M.begin(n); for (const d of Object.values(n.devs)) d.rt.arp = {}; M.ping(n, n.devs.P, 2); assert.equal(n.storm, true);
});
test('port-security coupe le port quand la carte change', () => {
  const sc = scById('sw-psec'), n = build(sc); run(n, 'SW1', 'conf t', 'int g0/1', 'switchport mode access', 'switchport port-security'); run(n, 'ACCUEIL', 'ping 10.0.0.100'); n.devs.ACCUEIL.ifs.Ethernet0.mac = '0000deadbeef'; M.touch(n); assert.match(run(n, 'ACCUEIL', 'ping 10.0.0.100'), /100% loss/); assert.equal(n.devs.SW1.ifs[g(1)].err, 'psecure-violation'); assert.match(run(n, 'SW1', 'show interfaces status'), /err-disabled/);
});
test('OSPF et BGP se réparent quand un lien tombe', () => {
  const sc = scById('m07'), n = build(sc); for (const [d, t] of sc.sol) run(n, d, ...t.split('\n')); const hops = () => { M.begin(n); return M.trace(n, n.devs.PC1, ip2n('192.168.3.10'), { proto: 'icmp' }).length; }; assert.equal(hops(), 3); n.links.find(l => l.a.i === g(3)).down = true; M.touch(n); assert.equal(hops(), 4);
  const b = scById('rt-bgp'), m = build(b); run(m, ...['EDGE'], ...b.sol[0][1].split('\n')); m.links[0].down = true; M.touch(m); M.begin(m); assert.equal(M.ping(m, m.devs.SRVWEB, ip2n('198.51.100.10')).k, 'reply');
});
test('IPsec masque les adresses internes sur Internet', () => {
  const sc = scById('fw-vpn'), n = build(sc), seen = []; for (const [d, t] of sc.sol) run(n, d, ...t.split('\n')); n.onFrame = (d, i, f) => { if (d.id === 'INET' && f.et === 'ip') seen.push(f.p); }; run(n, 'PC1', 'ping 10.69.0.10'); assert.ok(seen.length && seen.every(p => p.proto === 'esp' && p.src !== ip2n('10.42.0.10'))); run(n, 'STE', 'conf t', 'crypto isakmp key faux address 203.0.113.2'); assert.match(run(n, 'PC1', 'ping 10.69.0.10'), /Received = 0|100% loss|unreachable/);
});
test('le pare-feu refuse un segment hors connexion et journalise', () => { const sc = scById('m11'), n = build(sc); assert.match(run(n, 'PARTENAIRE', 'nc -zv 172.16.5.20 22'), /timed out/); assert.match(run(n, 'FW1', 'show logging'), /106023: Deny tcp/); });
test('sauvegarde et restauration', () => { const n = build(MODELES.campus), m = M.load(M.save(n)); M.begin(m); assert.equal(M.ping(m, m.devs.PC1, ip2n('10.20.0.10')).k, 'reply'); });
