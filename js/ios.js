// NetLab Academy. © 2026 Eddy Dumoni. Tous droits réservés. Voir LICENSE.
// Consoles des routeurs, des switches (style Cisco IOS) et des pare-feu (style Cisco ASA).
import { ip2n, n2ip, mask, maskStr, wildStr, netOf, inNet, macDot, vlanStr, bcast, maskLen } from './ip.js';
import { Grammar, ifName } from './grammaire.js';
import { newIf, touch, cp, log, ping, trace, probe, begin, peerOf, linkAt, short, isHost, baseDev, opTrunk, portVlans, logical, lookup, l2reach, resolve, listening, fwDecide } from './moteur.js';
import { portId, ospfIfs, eigrpIfs, eMet } from './controle.js';
import { hache, demande, connecter } from './distant.js';
import { emit } from './journal.js';

const G = new Grammar(), pad = (s, n) => String(s ?? '').padEnd(n), lp = (s, n) => String(s ?? '').padStart(n);
const R = 'priv user', C = 'config', I = 'if', ACLM = 'acl-std acl-ext', ERR = m => '% ' + m;
const each = (x, f) => { for (const n of x.s.ifs) { const e = f(x.d.ifs[n]); if (e) return e; } touch(x.net); };
const set = (k, v, dv = undefined) => x => each(x, i => { i[k] = x.no ? dv : typeof v === 'function' ? v(x.a, i, x) : v; });
const sw = d => d.kind === 'switch', fw = d => d.kind === 'firewall';
const up = (x, i) => !!x.net.cp.up[x.d.id + '|' + i.n];
const HOSTW = 0, ANYW = 0xffffffff;
const PN = { www: 80, http: 80, https: 443, ssh: 22, telnet: 23, domain: 53, smtp: 25, ftp: 21, bgp: 179, snmp: 161, syslog: 514, tftp: 69, isakmp: 500, ntp: 123, rdp: 3389, pop3: 110 };
const PO = { 80: 'www', 22: '22', 23: 'telnet', 53: 'domain', 25: 'smtp', 21: 'ftp', 179: 'bgp' };

// ---------- Interface vivante ----------
export function ensureIf(net, d, n) {
  if (d.ifs[n]) return d.ifs[n]; let m;
  if ((m = /^Vlan(\d+)$/.exec(n)) && sw(d) && +m[1] >= 1 && +m[1] <= 4094) return d.ifs[n] = newIf(net, n, 'svi', { vlan: +m[1] });
  if (/^Loopback\d+$/.test(n)) return d.ifs[n] = newIf(net, n, 'loop');
  if (/^Tunnel\d+$/.test(n) && d.kind === 'router') return d.ifs[n] = newIf(net, n, 'tun');
  if ((m = /^Port-channel(\d+)$/.exec(n)) && sw(d) && +m[1] >= 1 && +m[1] <= 48) return d.ifs[n] = newIf(net, n, 'po', { sw: true, mode: 'auto', av: 1, nv: 1, allow: null });
  if ((m = /^(GigabitEthernet\d+\/\d+)\.(\d+)$/.exec(n)) && d.ifs[m[1]] && !sw(d)) return d.ifs[n] = newIf(net, n, 'sub', { parent: m[1], vlan: null, mac: d.ifs[m[1]].mac });
  return null;
}

// ---------- Modes ----------
G.add('user', 'enable', x => {
  if (!x.d.secret) { if (x.s.vty) return '% No password set'; x.s.mode = 'priv'; return; }
  const s = x.s, d = x.d, tour = n => demande(s, 'Password: ', p => { if (hache(p) === d.secret) { s.mode = 'priv'; return ''; } if (n < 3) { tour(n + 1); return ''; } return '% Bad secrets'; }); return tour(1);
});
const fermer = x => { if (x.s.vty) x.s.closed = 1; else x.s.mode = 'user'; };
const cfgLog = x => emit(x.net, x.d, `%SYS-5-CONFIG_I: Configured from console by ${x.s.vty ? 'vty0' : 'console'}`);
G.add('priv', 'disable', x => { x.s.mode = 'user'; });
G.add('priv', 'configure [terminal]', x => { x.s.mode = 'config'; return 'Enter configuration commands, one per line.  End with CNTL/Z.'; });
G.add(R, 'exit', fermer); G.add(R, 'logout', fermer); G.add(R, 'show privilege', x => 'Current privilege level is ' + (x.s.mode === 'priv' ? 15 : 1));
const SUB = 'if vlan ospf bgp acl-std acl-ext dhcp line isakmp ts prof obj eigrp rmap';
G.add(SUB, 'exit', x => { x.s.mode = 'config'; }); G.add(C, 'exit', x => { x.s.mode = 'priv'; cfgLog(x); });
G.add(C + ' ' + SUB, 'end', x => { x.s.mode = 'priv'; cfgLog(x); });
G.add(R, 'terminal length <n:num>', () => {}); G.add(R, 'terminal monitor', () => {});
G.add('priv', 'write [memory]', x => saveCfg(x)); G.add('priv', 'copy running-config startup-config', x => 'Destination filename [startup-config]?\n' + saveCfg(x));
const saveCfg = x => { x.d.startup = runCfg(x.net, x.d); return 'Building configuration...\n[OK]'; };
G.add('priv', 'write erase', x => { x.d.startup = null; return '[OK]\nErase of nvram: complete'; }); G.add('priv', 'erase startup-config', x => { x.d.startup = null; return '[OK]\nErase of nvram: complete'; });
G.add('priv', 'reload', x => { reboot(x.net, x.d); x.s.mode = 'user'; return 'System configuration restored from startup-config. Press RETURN to get started.'; });
export function reboot(net, d) {
  const f = baseDev(net, d.id, d.kind); for (const n of Object.keys(f.ifs)) if (d.ifs[n]) f.ifs[n].mac = d.ifs[n].mac;
  const st = d.startup, rsa = d.rsa; for (const k of Object.keys(d)) if (!['x', 'y', 'startup'].includes(k)) d[k] = f[k];
  d.rsa = rsa; touch(net); if (st) apply(net, d, st); touch(net);
}

// ---------- Configuration globale ----------
G.add(C, 'hostname <h:word>', x => { x.d.hostname = x.no ? x.d.id : x.a.h; }, { no: true });
for (const p of ['ip domain-lookup', 'ip domain-name <r:rest>', 'ip domain name <r:rest>', 'service <r:rest>', 'ip ssh version <n:num>', 'banner <r:rest>', 'vtp <r:rest>', 'ip classless', 'ip cef', 'spanning-tree mode {m:pvst|rapid-pvst}', 'cdp run', 'crypto isakmp enable <r:rest>', 'lldp run'])
  G.add(C, p, x => { if (x.a.m) x.d.stp.mode = x.a.m; if (/^(no )?ip domain|banner/.test(x.raw)) x.d.misc = [...(x.d.misc || []).filter(l => l !== x.raw), x.raw]; }, { no: true });
G.add(C, 'enable {k:secret|password} [{t:0|5|8|9}] <p:word>', x => { x.d.secret = x.no ? null : x.a.t > 0 || x.a.p.startsWith('$nl$') ? x.a.p : hache(x.a.p); }, { no: 2 });
G.add(C, 'username <u:word> [privilege <v:num0-15>] {k:secret|password} [{t:0|5|8|9}] <p:word>', x => { if (x.no) delete x.d.users[x.a.u]; else x.d.users[x.a.u] = { h: x.a.p.startsWith('$nl$') ? x.a.p : hache(x.a.p), priv: x.a.v ?? 1 }; }, { no: 2 });
G.add(C, 'crypto key generate rsa [general-keys] [modulus <n:num360-4096>]', x => { if (!(x.d.misc || []).some(l => /^ip domain[ -]name/.test(l))) return '% Please define a domain-name first.'; x.d.rsa = true; const n = x.a.n || 2048; return `The name for the keys will be: ${x.d.hostname}\n% The key modulus size is ${n} bits\n% Generating ${n} bit RSA keys, keys will be non-exportable...\n[OK]`; });
G.add(C, 'crypto key zeroize rsa', x => { x.d.rsa = false; return 'All keys will be removed. SSH is disabled.'; });
G.add(C, 'ip routing', x => { x.d.ipRouting = !x.no; touch(x.net); }, { no: true });
G.add(C, 'ip http server', x => { x.d.http = !x.no; }, { no: true });
G.add(C, 'vlan <v:vlans>', x => {
  for (const v of x.a.v) { if (x.no) { if (v === 1) return ERR('Default VLAN 1 may not be deleted.'); delete x.d.vlans[v]; } else x.d.vlans[v] ??= 'VLAN' + String(v).padStart(4, '0'); }
  if (!x.no) { x.s.mode = 'vlan'; x.s.v = x.a.v[0]; } touch(x.net);
}, { no: true, sw: 1 });
G.add('vlan', 'name <n:word>', x => { x.d.vlans[x.s.v] = x.no ? 'VLAN' + String(x.s.v).padStart(4, '0') : x.a.n; }, { no: true });
G.add('vlan', 'state active', () => {});
G.add(C, 'spanning-tree vlan <v:vlans> priority <p:num0-61440>', x => { if (!x.no && x.a.p % 4096) return ERR('Bridge Priority must be in increments of 4096.'); for (const v of x.a.v) if (x.no) delete x.d.stp.prio[v]; else x.d.stp.prio[v] = x.a.p; touch(x.net); }, { no: 4, sw: 1 });
G.add(C, 'spanning-tree vlan <v:vlans> root {r:primary|secondary}', x => {
  for (const v of x.a.v) { const o = Object.values(x.net.devs).filter(e => sw(e) && e !== x.d && e.vlans[v]).map(e => e.stp.prio[v] ?? 32768), m = Math.min(32768, ...o); x.d.stp.prio[v] = x.a.r === 'secondary' ? 28672 : m > 24576 ? 24576 : Math.max(0, m - 4096); } touch(x.net);
}, { sw: 1 });
G.add(C, 'spanning-tree vlan <v:vlans>', x => { for (const v of x.a.v) if (x.no) x.d.stp.off[v] = 1; else delete x.d.stp.off[v]; touch(x.net); }, { no: 3, sw: 1 });
G.add(C, 'ip default-gateway <g:ip>', x => { x.d.gwL2 = x.no ? null : x.a.g; x.d.statics = x.d.statics.filter(s => !s.dg); if (!x.no) x.d.statics.push({ net: 0, len: 0, via: x.a.g, ad: 1, dg: 1 }); touch(x.net); }, { no: true, sw: 1 });
const route = x => {
  const { n, m, g, i, ad } = x.a; if (netOf(n, m) !== n) return ERR('Inconsistent address and mask');
  const same = s => s.net === n && s.len === m && (g == null || s.via === g) && (i == null || s.ifn === i);
  if (x.no) { const l = x.d.statics.length; x.d.statics = x.d.statics.filter(s => !same(s)); touch(x.net); return l === x.d.statics.length ? ERR('No matching route to delete') : undefined; }
  if (i && !x.d.ifs[i]) return ERR('Invalid interface'); if (g != null && Object.values(x.d.ifs).some(j => j.ip === g)) return ERR("Invalid next hop address (it's this router)");
  x.d.statics = x.d.statics.filter(s => !(same(s))); x.d.statics.push({ net: n, len: m, via: g ?? null, ifn: i ?? null, ad: ad ?? 1 }); touch(x.net);
};
for (const p of ['ip route <n:ip> <m:mask> <g:ip> [<ad:num1-255>]', 'ip route <n:ip> <m:mask> <i:if> [<g:ip>] [<ad:num1-255>]']) G.add(C, p, route, { no: 4, nofw: 1 });

// ---------- Interfaces ----------
const goIf = (x, l) => { x.s.mode = 'if'; x.s.ifs = l; };
G.add(C, 'interface <i:if>', x => {
  if (x.no) { const i = x.d.ifs[x.a.i]; if (!i || i.k === 'phys') return ERR('Invalid interface'); delete x.d.ifs[x.a.i]; if (i.k === 'po') for (const j of Object.values(x.d.ifs)) if ('Port-channel' + j.ch?.g === i.n) delete j.ch; return void touch(x.net); }
  if (!ensureIf(x.net, x.d, x.a.i)) return ERR("Invalid input detected at '^' marker."); goIf(x, [x.a.i]); touch(x.net);
}, { no: true });
G.add(C, 'interface range <r:rest>', x => {
  const out = [];
  for (const p of x.a.r.split(',').map(s => s.trim())) {
    const m = /^([a-z-]+)\s*(\d+\/)?(\d+)(?:\s*-\s*(?:[a-z]+\s*)?(?:\d+\/)?(\d+))?$/i.exec(p); if (!m) return ERR('Invalid interface range');
    for (let k = +m[3]; k <= +(m[4] || m[3]); k++) { const n = ifName(m[1] + (m[2] || '') + k); if (!n || !ensureIf(x.net, x.d, n)) return ERR('Invalid interface range'); out.push(n); }
  }
  goIf(x, out); touch(x.net);
});
G.add(I, 'description <t:rest>', set('desc', a => a.t), { no: true });
G.add(I, 'shutdown', x => each(x, i => { i.shut = !x.no; if (!x.no) i.err = null; else if (i.err && i.wasShut) i.err = null; i.wasShut = !x.no; }), { no: true });
G.add(I, 'ip address <a:ip> <m:mask>', x => each(x, i => {
  if (x.no) { i.ip = i.len = null; return; }
  if (i.sw) return ERR("Invalid input detected at '^' marker.  (port de niveau 2 : utilisez une interface Vlan ou « no switchport »)");
  if (i.k === 'sub' && !i.vlan) return ERR('Configuring IP routing on a LAN subinterface is only allowed if that\nsubinterface is already configured as part of an IEEE 802.10, IEEE 802.1Q,\nor ISL vLAN.');
  if (x.a.m < 31 && (x.a.a === netOf(x.a.a, x.a.m) || x.a.a === bcast(x.a.a, x.a.m))) return ERR(`Bad mask /${x.a.m} for address ${n2ip(x.a.a)}`);
  const o = Object.values(x.d.ifs).find(j => j !== i && j.ip !== null && !j.shut && (inNet(j.ip, x.a.a, x.a.m) || inNet(x.a.a, j.ip, j.len))); if (o) return ERR(`${n2ip(netOf(x.a.a, x.a.m))} overlaps with ${o.n}`);
  i.ip = x.a.a; i.len = x.a.m;
}), { no: 2 });
G.add(I, 'encapsulation dot1Q <v:num1-4094> [native]', x => each(x, i => { if (i.k !== 'sub') return ERR('Invalid interface type'); i.vlan = x.a.v; i.native = /\bnat/.test(x.raw); }), { nofw: 1 });
G.add(I, 'vlan <v:num1-4094>', x => each(x, i => { if (i.k !== 'sub') return ERR('Invalid interface type'); i.vlan = x.a.v; }), { fw: 1 });
G.add(I, 'switchport', x => each(x, i => { if (i.k !== 'phys') return; if (x.no) Object.assign(i, { sw: false }); else Object.assign(i, { sw: true, mode: i.mode || 'auto', ip: null, len: null }); }), { no: true, sw: 1 });
G.add(I, 'switchport mode {m:access|trunk}', set('mode', a => a.m, 'auto'), { no: 2, sw: 1 });
G.add(I, 'switchport mode dynamic {m:auto|desirable}', set('mode', a => a.m), { sw: 1 });
G.add(I, 'switchport nonegotiate', () => {}, { no: true, sw: 1 }); G.add(I, 'switchport trunk encapsulation dot1q', () => {}, { sw: 1 });
G.add(I, 'switchport access vlan <v:num1-4094>', x => { let m; const e = each(x, i => { if (x.no) i.av = 1; else { i.av = x.a.v; if (!x.d.vlans[x.a.v]) { x.d.vlans[x.a.v] = 'VLAN' + String(x.a.v).padStart(4, '0'); m = '% Access VLAN does not exist. Creating vlan ' + x.a.v; } } }); return e || m; }, { no: 3, sw: 1 });
G.add(I, 'switchport trunk native vlan <v:num1-4094>', set('nv', a => a.v, 1), { no: 4, sw: 1 });
G.add(I, 'switchport trunk allowed vlan <v:vlans>', set('allow', a => a.v, null), { no: 4, sw: 1 });
G.add(I, 'switchport trunk allowed vlan {k:all|none}', set('allow', a => a.k === 'all' ? null : []), { sw: 1 });
G.add(I, 'switchport trunk allowed vlan {k:add|remove} <v:vlans>', set('allow', (a, i) => { const c = i.allow; return a.k === 'add' ? c && [...new Set([...c, ...a.v])].sort((p, q) => p - q) : (c || Array.from({ length: 4094 }, (_, k) => k + 1)).filter(v => !a.v.includes(v)); }), { sw: 1 });
G.add(I, 'switchport port-security', x => each(x, i => { if (!x.no && i.mode !== 'access') return `Command rejected: ${i.n} is a dynamic port.`; i.ps = { max: 1, viol: 'shutdown', sticky: false, macs: [], ...(i.ps || {}), on: !x.no }; }), { no: true, sw: 1 });
const ps = f => x => each(x, i => { i.ps ??= { on: false, max: 1, viol: 'shutdown', sticky: false, macs: [] }; return f(i.ps, x); });
G.add(I, 'switchport port-security maximum <n:num1-3072>', ps((p, x) => { p.max = x.no ? 1 : x.a.n; }), { no: 3, sw: 1 });
G.add(I, 'switchport port-security violation {k:protect|restrict|shutdown}', ps((p, x) => { p.viol = x.no ? 'shutdown' : x.a.k; }), { no: 3, sw: 1 });
G.add(I, 'switchport port-security mac-address sticky', ps((p, x) => { p.sticky = !x.no; for (const m of p.macs) if (m.k !== 'SecureConfigured') m.k = x.no ? 'SecureDynamic' : 'SecureSticky'; }), { no: true, sw: 1 });
G.add(I, 'switchport port-security mac-address [sticky] <m:word>', ps((p, x) => { const m = x.a.m.replace(/[.:-]/g, '').toLowerCase(); if (!/^[0-9a-f]{12}$/.test(m)) return ERR('Invalid MAC address'); p.macs = p.macs.filter(e => e.m !== m); if (!x.no) { if (p.macs.length >= p.max) return 'Total secure mac-addresses on interface has reached maximum limit.'; p.macs.push({ m, v: 1, k: /sticky/.test(x.raw) ? 'SecureSticky' : 'SecureConfigured' }); } }), { no: true, sw: 1 });
G.add('priv', 'clear port-security {k:all|dynamic|sticky}', x => { for (const i of Object.values(x.d.ifs)) if (i.ps) i.ps.macs = i.ps.macs.filter(m => m.k === 'SecureConfigured' || (x.a.k === 'dynamic' && m.k === 'SecureSticky')); }, { sw: 1 });
G.add(I, 'spanning-tree portfast [trunk]', set('pf', true), { no: true, sw: 1 });
G.add(I, 'spanning-tree bpduguard {k:enable|disable}', set('bg', a => a.k === 'enable'), { no: 2, sw: 1 });
G.add(I, 'spanning-tree [vlan <v:vlans>] cost <c:num1-65535>', set('cost', a => a.c), { no: true, sw: 1 });
G.add(I, 'spanning-tree [vlan <v:vlans>] port-priority <c:num0-240>', set('pprio', a => a.c), { no: true, sw: 1 });
G.add(I, 'channel-group <g:num1-48> mode {m:active|passive|on|desirable|auto}', x => {
  let c = ''; const e = each(x, i => { if (x.no) { delete i.ch; return; } if (i.k !== 'phys') return ERR('Invalid interface type'); i.ch = { g: x.a.g, m: x.a.m }; const n = 'Port-channel' + x.a.g; if (!x.d.ifs[n]) { Object.assign(ensureIf(x.net, x.d, n), { mode: i.mode, av: i.av, nv: i.nv, allow: i.allow }); c = 'Creating a port-channel interface ' + n; } }); return e || c;
}, { no: true, sw: 1 });
for (const p of ['duplex <r:word>', 'speed <r:word>', 'negotiation auto', 'cdp enable', 'ip virtual-reassembly', 'keepalive <r:rest>', 'media-type <r:word>']) G.add(I, p, () => {}, { no: true });
G.add(I, 'ip mtu <n:num68-9216>', set('mtu', a => a.n), { no: 2 }); G.add(I, 'mtu <n:num68-9216>', set('mtu', a => a.n), { no: true });
G.add(I, 'bandwidth <n:num1-10000000>', set('bw', a => a.n), { no: true }); G.add(I, 'delay <n:num1-16777215>', set('dl', a => a.n), { no: true });
const hs = f => x => { const e = each(x, i => { if (i.sw || i.k === 'loop' || i.k === 'tun') return ERR('HSRP not supported on this interface'); i.hsrp ??= {}; const h = i.hsrp[x.a.g] ??= {}, r = f(h, x, i); if (r) return r; if (x.no && !Object.values(h).some(v => v != null && v !== false)) delete i.hsrp[x.a.g]; if (!Object.keys(i.hsrp).length) delete i.hsrp; }); return e; };
G.add(I, 'standby <g:num0-255> ip <a:ip>', hs((h, x, i) => { if (!x.no) { if (i.ip === null || !inNet(x.a.a, i.ip, i.len)) return ERR('Warning: address is not within a subnet on this interface'); if (x.a.a === i.ip) return ERR('address cannot equal interface IP address'); } h.ip = x.no ? null : x.a.a; }), { no: 3, nofw: 1 });
G.add(I, 'standby <g:num0-255> priority <p:num0-255>', hs((h, x) => { h.prio = x.no ? null : x.a.p; }), { no: 3, nofw: 1 }); G.add(I, 'standby <g:num0-255> preempt', hs((h, x) => { h.pre = !x.no; }), { no: true, nofw: 1 });
G.add(I, 'standby <g:num0-255> track <i:if> [<d:num1-255>]', hs((h, x) => { h.track ??= {}; if (x.no) delete h.track[x.a.i]; else h.track[x.a.i] = x.a.d ?? 10; if (!Object.keys(h.track).length) h.track = null; }), { no: true, nofw: 1 }); G.add(I, 'standby version {v:1|2}', () => {}, { no: true, nofw: 1 });
G.add(I, 'ip access-group <n:word> {k:in|out}', x => each(x, i => { if (x.no) { if (!x.a.k || x.a.k === 'in') i.ain = null; if (!x.a.k || x.a.k === 'out') i.aout = null; } else i[x.a.k === 'in' ? 'ain' : 'aout'] = x.a.n; }), { no: 2, nofw: 1 });
G.add(I, 'ip nat {k:inside|outside}', set('nat', a => a.k, null), { no: 2, nofw: 1 });
G.add(I, 'ip helper-address <h:ip>', set('helper', a => a.h, null), { no: 2, nofw: 1 });
G.add(I, 'ip ospf <p:num1-65535> area <a:num0-4294967295>', x => { const e = each(x, i => { if (x.no) delete i.oarea; else i.oarea = x.a.a; }); if (!x.no) mkOspf(x.d, x.a.p); return e; }, { no: 3, nofw: 1 });
for (const [w, k] of [['cost', 'ocost'], ['priority', 'oprio'], ['hello-interval', 'ohello'], ['dead-interval', 'odead']]) G.add(I, `ip ospf ${w} <n:num0-65535>`, set(k, a => a.n), { no: 3, nofw: 1 });
G.add(I, 'ip ospf network {k:point-to-point|broadcast}', set('onet', a => a.k), { no: 3, nofw: 1 });
G.add(I, 'tunnel source <a:ip>', set('tsrc', a => ({ ip: a.a }), null), { no: 2, nofw: 1 }); G.add(I, 'tunnel source <i:if>', set('tsrc', a => ({ ifn: a.i })), { nofw: 1 });
G.add(I, 'tunnel destination <a:ip>', set('tdst', a => a.a, null), { no: 2, nofw: 1 });
G.add(I, 'tunnel mode {k:gre|ipsec} [{z:ip|ipv4}]', set('tmode', a => a.k, null), { no: 2, nofw: 1 });
G.add(I, 'tunnel protection ipsec profile <p:word>', set('prot', a => a.p, null), { no: 2, nofw: 1 });

// ---------- OSPF ----------
const mkOspf = (d, p) => d.ospf[p] ??= { rid: null, nets: [], passive: {}, redis: {} };
const osp = f => x => { const e = f(x.d.ospf[x.s.pid], x); touch(x.net); return e; };
G.add(C, 'router ospf <p:num1-65535>', x => { if (x.no) delete x.d.ospf[x.a.p]; else { mkOspf(x.d, x.a.p); x.s.mode = 'ospf'; x.s.pid = x.a.p; } touch(x.net); }, { no: true, nofw: 1 });
G.add('ospf', 'router-id <r:ip>', osp((o, x) => { o.rid = x.no ? null : x.a.r; }), { no: true });
G.add('ospf', 'network <n:ip> <w:wild> area <a:num0-4294967295>', osp((o, x) => { o.nets = o.nets.filter(e => !(e.ip === x.a.n && e.wc === x.a.w)); if (!x.no) o.nets.push({ ip: x.a.n, wc: x.a.w, area: x.a.a }); }), { no: 3 });
G.add('ospf', 'passive-interface default', osp((o, x) => { o.passiveDef = !x.no; o.passive = {}; }), { no: true });
G.add('ospf', 'passive-interface <i:if>', osp((o, x) => { if (!!o.passiveDef === !x.no) delete o.passive[x.a.i]; else o.passive[x.a.i] = !x.no; }), { no: true });
G.add('ospf', 'default-information originate [always] [metric <m:num0-16777214>]', osp((o, x) => { o.defOrig = x.no ? null : { always: /alw/.test(x.raw), metric: x.a.m }; }), { no: true });
G.add('ospf', 'redistribute {s:connected|static} [subnets] [metric <m:num0-16777214>] [metric-type <t:num1-2>] [subnets]', osp((o, x) => { if (x.no) delete o.redis[x.a.s]; else o.redis[x.a.s] = { metric: x.a.m, type: x.a.t }; }), { no: 2 });
G.add('ospf', 'redistribute bgp <n:num> [subnets] [metric <m:num0-16777214>] [metric-type <t:num1-2>] [subnets]', osp((o, x) => { if (x.no) delete o.redis.bgp; else if (x.d.bgp && x.d.bgp.as !== x.a.n) return ERR(`BGP is already running; AS is ${x.d.bgp.as}`); else o.redis.bgp = { metric: x.a.m, type: x.a.t }; }), { no: 2 });
G.add('ospf', 'auto-cost reference-bandwidth <n:num>', () => {}, { no: true }); G.add('ospf', 'log-adjacency-changes', () => {}, { no: true });
G.add('ospf', 'distance <n:num1-255>', osp((o, x) => { o.ad = x.no ? undefined : x.a.n; }), { no: true });

G.add('ospf', 'redistribute eigrp <n:num1-65535> [subnets] [metric <m:num0-16777214>] [metric-type <t:num1-2>] [subnets]', osp((o, x) => { if (x.no) delete o.redis.eigrp; else o.redis.eigrp = { metric: x.a.m, type: x.a.t, as: x.a.n }; }), { no: 2 });

// ---------- EIGRP ----------
const eig = f => x => { const e = f(x.d.eigrp[x.s.as], x); touch(x.net); return e; };
G.add(C, 'router eigrp <n:num1-65535>', x => { if (x.no) delete x.d.eigrp[x.a.n]; else { x.d.eigrp[x.a.n] ??= { rid: null, nets: [], passive: {}, redis: {} }; x.s.mode = 'eigrp'; x.s.as = x.a.n; } touch(x.net); }, { no: true, nofw: 1 });
G.add('eigrp', 'network <n:ip> [<w:wild>]', eig((o, x) => { const f = x.a.n >>> 24, w = x.a.w ?? ~mask(f < 128 ? 8 : f < 192 ? 16 : 24) >>> 0, n = (x.a.n & ~w) >>> 0; o.nets = o.nets.filter(e => !(e.ip === n && e.wc === w)); if (!x.no) o.nets.push({ ip: n, wc: w }); }), { no: 2 });
G.add('eigrp', 'eigrp router-id <r:ip>', eig((o, x) => { o.rid = x.no ? null : x.a.r; }), { no: 2 }); G.add('eigrp', 'auto-summary', () => {}, { no: true });
G.add('eigrp', 'passive-interface default', eig((o, x) => { o.passiveDef = !x.no; o.passive = {}; }), { no: true }); G.add('eigrp', 'passive-interface <i:if>', eig((o, x) => { if (!!o.passiveDef === !x.no) delete o.passive[x.a.i]; else o.passive[x.a.i] = !x.no; }), { no: true });
const emt = a => a.b != null ? { bw: a.b, dl: a.l } : null, EM = '<b:num1-4294967295> <l:num0-4294967295> <r:num0-255> <c:num1-255> <u:num1-65535>';
G.add('eigrp', `default-metric ${EM}`, eig((o, x) => { o.defMet = x.no ? null : emt(x.a); }), { no: true });
G.add('eigrp', `redistribute {s:connected|static} [metric ${EM}]`, eig((o, x) => { if (x.no) delete o.redis[x.a.s]; else o.redis[x.a.s] = { metric: emt(x.a) }; }), { no: 2 }); G.add('eigrp', `redistribute {s:ospf|bgp} <n:num1-65535> [metric ${EM}]`, eig((o, x) => { if (x.no) delete o.redis[x.a.s]; else o.redis[x.a.s] = { metric: emt(x.a), id: x.a.n }; }), { no: 2 });

// ---------- Prefix-lists et route-maps ----------
G.add(C, 'ip prefix-list <n:word> [seq <q:num1-4294967294>] {k:permit|deny} <p:word> [ge <g:num1-32>] [le <l:num1-32>]', x => {
  const m = /^(\d+\.\d+\.\d+\.\d+)\/(\d+)$/.exec(x.a.p), ip = m && ip2n(m[1]); if (ip == null || +m[2] > 32) return ERR('Invalid prefix'); const L = x.d.plists[x.a.n] ??= [], same = e => e.net === netOf(ip, +m[2]) && e.len === +m[2] && e.act === x.a.k && e.ge == x.a.g && e.le == x.a.l;
  if (x.no) { x.d.plists[x.a.n] = L.filter(e => !same(e)); if (!x.d.plists[x.a.n].length) delete x.d.plists[x.a.n]; } else { if ((x.a.g && x.a.g <= +m[2]) || (x.a.l && x.a.l <= +m[2])) return ERR('Invalid prefix range, make sure: len < ge-value <= le-value'); const q = x.a.q ?? (L.length ? L.at(-1).seq + 5 : 5); x.d.plists[x.a.n] = [...L.filter(e => e.seq !== q && !same(e)), { seq: q, act: x.a.k, net: netOf(ip, +m[2]), len: +m[2], ge: x.a.g, le: x.a.l }].sort((a, b) => a.seq - b.seq); } touch(x.net);
}, { no: 4, nofw: 1 });
G.add(C, 'route-map <n:word> [{k:permit|deny}] [<q:num0-65535>]', x => { if (x.no) { if (x.a.q == null) delete x.d.rmaps[x.a.n]; else x.d.rmaps[x.a.n] = (x.d.rmaps[x.a.n] || []).filter(e => e.seq !== x.a.q); return void touch(x.net); } const L = x.d.rmaps[x.a.n] ??= [], q = x.a.q ?? 10; let e = L.find(e => e.seq === q); if (!e) { L.push(e = { seq: q }); L.sort((a, b) => a.seq - b.seq); } e.act = x.a.k || 'permit'; x.s.mode = 'rmap'; x.s.rm = [x.a.n, q]; touch(x.net); }, { no: 2, nofw: 1 });
const rm = (k, v) => x => { const e = x.d.rmaps[x.s.rm[0]].find(e => e.seq === x.s.rm[1]); if (x.no) delete e[k]; else e[k] = v(x.a); touch(x.net); };
G.add('rmap', 'match ip address prefix-list <n:word>', rm('pl', a => a.n), { no: 4 }); G.add('rmap', 'match ip address <n:word>', rm('acl', a => a.n), { no: 4 }); G.add('rmap', 'set local-preference <n:num0-4294967295>', rm('lp', a => a.n), { no: 2 }); G.add('rmap', 'set metric <n:num0-4294967295>', rm('med', a => a.n), { no: 2 }); G.add('rmap', 'set weight <n:num0-65535>', rm('w', a => a.n), { no: 2 });
G.add('rmap', 'set as-path prepend <r:rest>', x => { if (!x.no && !/^\d+( \d+)*$/.test(x.a.r)) return ERR('Invalid AS path string'); return rm('prep', a => a.r.split(' ').map(Number))(x); }, { no: 3 });

// ---------- BGP ----------
const bg = f => x => { const e = f(x.d.bgp, x); touch(x.net); return e; };
const nb = f => bg((b, x) => { const n = b.neigh[x.a.n]; if (!n) return ERR('Specify remote-as or peer-group commands first'); f(n, x); });
G.add(C, 'router bgp <n:num1-65535>', x => {
  if (x.no) { x.d.bgp = null; return void touch(x.net); } if (x.d.bgp && x.d.bgp.as !== x.a.n) return `BGP is already running; AS is ${x.d.bgp.as}`;
  x.d.bgp ??= { as: x.a.n, rid: null, neigh: {}, nets: [], redis: {} }; x.s.mode = 'bgp'; touch(x.net);
}, { no: true, nofw: 1 });
G.add('bgp', 'bgp router-id <r:ip>', bg((b, x) => { b.rid = x.no ? null : x.a.r; }), { no: 2 }); G.add('bgp', 'bgp log-neighbor-changes', () => {}, { no: true });
G.add('bgp', 'neighbor <n:ip> remote-as <a:num1-65535>', bg((b, x) => { if (x.no) delete b.neigh[x.a.n]; else (b.neigh[x.a.n] ??= {}).as = x.a.a; }), { no: 2 });
G.add('bgp', 'neighbor <n:ip> next-hop-self', nb((n, x) => { n.nhs = !x.no; }), { no: true });
G.add('bgp', 'neighbor <n:ip> update-source <i:if>', nb((n, x) => { n.usrc = x.no ? null : x.a.i; }), { no: 3 });
G.add('bgp', 'neighbor <n:ip> ebgp-multihop [<h:num1-255>]', nb((n, x) => { n.multihop = x.no ? null : x.a.h || 255; }), { no: true });
G.add('bgp', 'neighbor <n:ip> route-reflector-client', nb((n, x) => { n.rrc = !x.no; }), { no: true });
G.add('bgp', 'neighbor <n:ip> weight <w:num0-65535>', nb((n, x) => { n.w = x.no ? undefined : x.a.w; }), { no: 3 });
G.add('bgp', 'neighbor <n:ip> shutdown', nb((n, x) => { n.shut = !x.no; }), { no: true });
G.add('bgp', 'neighbor <n:ip> description <r:rest>', nb((n, x) => { n.desc = x.no ? null : x.a.r; }), { no: 3 });
G.add('bgp', 'neighbor <n:ip> route-map <m:word> {k:in|out}', nb((n, x) => { n[x.a.k === 'in' ? 'rmi' : 'rmo'] = x.no ? null : x.a.m; }), { no: true }); G.add('bgp', 'neighbor <n:ip> prefix-list <m:word> {k:in|out}', nb((n, x) => { n[x.a.k === 'in' ? 'pli' : 'plo'] = x.no ? null : x.a.m; }), { no: true });
G.add('bgp', 'neighbor <n:ip> activate', () => {}, { no: true });
G.add('bgp', 'network <n:ip> [mask <m:mask>]', bg((b, x) => { const f = x.a.n >>> 24, l = x.a.m ?? (f < 128 ? 8 : f < 192 ? 16 : 24); b.nets = b.nets.filter(e => !(e.net === x.a.n && e.len === l)); if (!x.no) b.nets.push({ net: x.a.n, len: l }); }), { no: true });
G.add('bgp', 'redistribute {s:connected|static} [metric <m:num>]', bg((b, x) => { if (x.no) delete b.redis[x.a.s]; else b.redis[x.a.s] = 1; }), { no: true });
G.add('bgp', 'redistribute eigrp <p:num1-65535> [metric <m:num>]', bg((b, x) => { if (x.no) delete b.redis.eigrp; else b.redis.eigrp = x.a.p; }), { no: true });
G.add('bgp', 'redistribute ospf <p:num1-65535> [metric <m:num>]', bg((b, x) => { if (x.no) delete b.redis.ospf; else b.redis.ospf = x.a.p; }), { no: true });

// ---------- ACL ----------
const PROTO = ['ip', 'tcp', 'udp', 'icmp', 'ospf', 'eigrp', 'esp', 'gre'], ICMPT = ['echo', 'echo-reply', 'unreachable', 'time-exceeded'];
// Lit « permit tcp any host 10.0.0.1 eq 80 ». net=true : masque classique (pare-feu) au lieu du masque inverse.
export function parseRule(toks, type, net, objs = {}) {
  const t = toks.slice(), r = {}; const bad = () => null;
  const act = t.shift()?.toLowerCase(); if (act === 'remark') return { remark: t.join(' ') };
  if (!act || !['permit', 'deny'].some(a => a.startsWith(act))) return bad(); r.act = act[0] === 'p' ? 'permit' : 'deny';
  const adr = () => {
    const w = t.shift(); if (!w) return null; if ('any'.startsWith(w) || w === 'any4') return [0, ANYW];
    if (w === 'host') { const a = ip2n(t.shift()); return a == null ? null : [a, HOSTW]; }
    if (w === 'object') { const o = objs[t.shift()]; return !o ? null : o.host != null ? [o.host, HOSTW] : o.net != null ? [o.net, ~mask(o.len) >>> 0] : null; }
    const a = ip2n(w); if (a == null) return null; const m = ip2n(t[0]); if (m == null) return type === 'std' ? [a, HOSTW] : null; t.shift();
    if (net) { if (maskLen(n2ip(m)) == null) return null; return [a, ~m >>> 0]; } return [(a & ~m) >>> 0, m];
  };
  const prt = () => {
    if (!['eq', 'gt', 'lt', 'neq', 'range'].includes(t[0])) return null; const op = t.shift(), v = () => { const w = t.shift(); return PN[w] ?? (/^\d+$/.test(w) && +w < 65536 ? +w : NaN); };
    const a = v(); return op === 'range' ? { op, a, b: v() } : { op, a };
  };
  if (type === 'std') { const s = adr(); if (!s) return bad(); [r.src, r.swc] = s; }
  else {
    const p = t.shift(); r.proto = PROTO.find(q => q === p); if (!r.proto) return bad(); const tu = r.proto === 'tcp' || r.proto === 'udp';
    const s = adr(); if (!s) return bad(); [r.src, r.swc] = s; if (tu) r.sport = prt();
    const d = adr(); if (!d) return bad(); [r.dst, r.dwc] = d; if (tu) r.dport = prt();
    if (r.proto === 'icmp' && ICMPT.includes(t[0])) r.icmp = t.shift(); if (r.proto === 'tcp' && t[0] === 'established') { r.est = 1; t.shift(); }
    if ([r.sport, r.dport].some(o => o && (isNaN(o.a) || (o.op === 'range' && isNaN(o.b))))) return bad();
  }
  if (t[0] === 'log') t.shift(); return t.length ? bad() : r;
}
export const ruleStr = (r, type, net) => {
  if (r.remark) return 'remark ' + r.remark; const p = o => o ? ` ${o.op} ${PO[o.a] ?? o.a}${o.op === 'range' ? ' ' + o.b : ''}` : '';
  const a = (i, w) => w === ANYW ? 'any' : w === HOSTW ? (type === 'std' ? n2ip(i) : 'host ' + n2ip(i)) : `${n2ip(i)} ${n2ip(net ? ~w >>> 0 : w)}`;
  return type === 'std' ? `${r.act} ${a(r.src, r.swc)}` : `${r.act} ${r.proto} ${a(r.src, r.swc)}${p(r.sport)} ${a(r.dst, r.dwc)}${p(r.dport)}${r.icmp ? ' ' + r.icmp : ''}${r.est ? ' established' : ''}`;
};
export function addRule(d, name, type, toks, seq, net) {
  const r = parseRule(toks, type, net, d.objs); if (!r) return "% Invalid input detected at '^' marker.  (règle non reconnue)"; const a = d.acls[name] ??= { type, rules: [] };
  if (a.type !== type) return ERR('Access-list type conflicts with prior definition'); 
  const k = x => ruleStr(x, type, net); if (a.rules.some(x => k(x) === k(r) && (!r.remark || x.seq === seq))) return; if (seq != null && a.rules.some(x => x.seq === seq)) return ERR('Duplicate sequence number');
  r.seq = seq ?? (a.rules.length ? Math.floor(a.rules.at(-1).seq / 10) * 10 + 10 : 10); a.rules.push(r); a.rules.sort((x, y) => x.seq - y.seq);
}
const kind = n => /^\d+$/.test(n) ? (+n < 100 || (+n >= 1300 && +n < 2000) ? 'std' : +n < 200 || (+n >= 2000 && +n < 2700) ? 'ext' : null) : null;
G.add(C, 'access-list <n:num1-2699> <r:rest>', x => { const k = kind(x.a.n); if (!k) return ERR('Invalid access list number'); if (x.no) { delete x.d.acls[x.a.n]; return void touch(x.net); } const e = addRule(x.d, String(x.a.n), k, x.a.r.split(' ')); touch(x.net); return e; }, { no: 2, nofw: 1 });
G.add(C, 'ip access-list {k:standard|extended} <n:word>', x => {
  const k = x.a.k === 'standard' ? 'std' : 'ext'; if (x.no) { delete x.d.acls[x.a.n]; return void touch(x.net); } if (x.d.acls[x.a.n] && x.d.acls[x.a.n].type !== k) return ERR('Access-list type conflicts with prior definition');
  if (kind(x.a.n) && kind(x.a.n) !== k) return ERR('Invalid access list name.'); x.d.acls[x.a.n] ??= { type: k, rules: [] }; x.s.mode = 'acl-' + k; x.s.acl = x.a.n; touch(x.net);
}, { no: true, nofw: 1 });
const rl = x => {
  const a = x.d.acls[x.s.acl], w = x.raw.replace(/^no\s+/, '').split(/\s+/); touch(x.net);
  if (x.no) { const q = x.a.q, l = a.rules.length; if (q != null) a.rules = a.rules.filter(r => r.seq !== q); else { const r = parseRule(w, a.type); if (!r) return ERR('Invalid rule'); a.rules = a.rules.filter(e => ruleStr(e, a.type) !== ruleStr(r, a.type)); } return l === a.rules.length ? ERR('No such rule') : undefined; }
  return addRule(x.d, x.s.acl, a.type, x.a.q != null ? w.slice(1) : w, x.a.q);
};
G.add(ACLM, '{k:permit|deny|remark} <r:rest>', rl, { no: true }); G.add(ACLM, '<q:num1-2147483647> {k:permit|deny|remark} <r:rest>', rl, { no: 1 });

// ---------- NAT, DHCP, accès distant, IPsec ----------
const clearNat = x => { x.d.rt.nat = []; };
const nat = f => x => { const r = f(x.a, x), k = JSON.stringify; if (r.err) return ERR(r.err); x.d.nat.rules = x.d.nat.rules.filter(e => k({ ...e, hits: 0 }) !== k({ ...r, hits: 0 })); if (x.no) clearNat(x); else x.d.nat.rules.push({ ...r, hits: 0 }); };
G.add(C, 'ip nat inside source list <l:word> interface <i:if> [overload]', nat((a, x) => ({ t: 'dyn', acl: a.l, ifn: a.i, over: true })), { no: true, nofw: 1 });
G.add(C, 'ip nat inside source list <l:word> pool <p:word> [overload]', nat((a, x) => ({ t: 'dyn', acl: a.l, pool: a.p, over: /overl/.test(x.raw) })), { no: true, nofw: 1 });
G.add(C, 'ip nat inside source static <il:ip> <ig:ip>', nat(a => ({ t: 'static', il: a.il, ig: a.ig })), { no: true, nofw: 1 });
G.add(C, 'ip nat inside source static {p:tcp|udp} <il:ip> <lp:num1-65535> <ig:ip> <gp:num1-65535>', nat(a => ({ t: 'static', proto: a.p, il: a.il, ilp: a.lp, ig: a.ig, igp: a.gp })), { no: true, nofw: 1 });
G.add(C, 'ip nat inside source static {p:tcp|udp} <il:ip> <lp:num1-65535> interface <i:if> <gp:num1-65535>', nat(a => ({ t: 'static', proto: a.p, il: a.il, ilp: a.lp, igIf: a.i, igp: a.gp })), { no: true, nofw: 1 });
G.add(C, 'ip nat pool <n:word> <a:ip> <b:ip> netmask <m:mask>', x => { if (x.no) delete x.d.nat.pools[x.a.n]; else x.d.nat.pools[x.a.n] = { a: x.a.a, b: x.a.b, len: x.a.m }; }, { no: 4, nofw: 1 });
G.add('priv', 'clear ip nat translation *', clearNat); G.add('priv', 'clear xlate', x => { x.d.rt.conns = []; }, { fw: 1 }); G.add('priv', 'clear conn', x => { x.d.rt.conns = []; }, { fw: 1 });
G.add('priv', 'clear {k:arp-cache|arp}', x => { x.d.rt.arp = {}; }); G.add('priv', 'clear mac address-table [dynamic]', x => { x.d.rt.mac = []; }, { sw: 1 });
G.add('priv', 'clear access-list counters', x => { for (const a of Object.values(x.d.acls)) for (const r of a.rules) r.hits = 0; }); G.add('priv', 'clear counters', x => { for (const i of Object.values(x.d.ifs)) i.rx = i.tx = i.drop = 0; });
G.add('priv', 'clear ip bgp *', () => {}); G.add('priv', 'clear ip ospf process', () => {}); G.add('priv', 'clear logging', x => { x.d.rt.logs = []; });
G.add(C, 'ip dhcp excluded-address <a:ip> [<b:ip>]', x => { const b = x.a.b ?? x.a.a; x.d.dhcp.excl = x.d.dhcp.excl.filter(e => !(e.a === x.a.a && e.b === b)); if (!x.no) x.d.dhcp.excl.push({ a: x.a.a, b }); }, { no: true, nofw: 1 });
G.add(C, 'ip dhcp pool <n:word>', x => { if (x.no) delete x.d.dhcp.pools[x.a.n]; else { x.d.dhcp.pools[x.a.n] ??= {}; x.s.mode = 'dhcp'; x.s.pool = x.a.n; } }, { no: true, nofw: 1 });
const dh = f => x => { f(x.d.dhcp.pools[x.s.pool], x); };
G.add('dhcp', 'network <n:ip> [<m:mask>]', dh((p, x) => { p.net = x.no ? null : x.a.n; p.len = x.a.m ?? 24; }), { no: true }); G.add('dhcp', 'default-router <g:ip>', dh((p, x) => { p.gw = x.no ? null : x.a.g; }), { no: true });
G.add('dhcp', 'dns-server <a:ip> [<b:ip>]', dh((p, x) => { p.dns = x.no ? [] : [x.a.a, x.a.b].filter(v => v != null); }), { no: true }); G.add('dhcp', 'domain-name <w:word>', () => {}, { no: true }); G.add('dhcp', 'lease <r:rest>', () => {}, { no: true });
G.add(C, 'line {k:vty|console} <a:num0-15> [<b:num0-15>]', x => { x.s.mode = 'line'; x.s.line = x.a.k; });
G.add('line', 'transport input {k:ssh|telnet|all|none}', x => { if (x.s.line === 'vty') x.d.vty.transport = x.a.k; }); G.add('line', 'transport input {k:telnet|ssh} {z:ssh|telnet}', x => { x.d.vty.transport = 'all'; });
G.add('line', 'access-class <n:word> in', x => { x.d.vty.acl = x.no ? null : x.a.n; }, { no: true });
G.add('line', 'login [local]', x => { if (x.s.line === 'vty') x.d.vty.login = x.no ? 'none' : /local/.test(x.raw) ? 'local' : 'login'; }, { no: true }); G.add('line', 'password [{t:0|7}] <p:word>', x => { if (x.s.line === 'vty') x.d.vty.pass = x.no ? null : x.a.p; }, { no: true });
for (const p of ['exec-timeout <r:rest>', 'logging synchronous', 'privilege level <n:num>']) G.add('line', p, () => {}, { no: true });
G.add(C, 'crypto isakmp policy <n:num1-10000>', x => { if (x.no) delete x.d.crypto.pol[x.a.n]; else { x.d.crypto.pol[x.a.n] ??= {}; x.s.mode = 'isakmp'; x.s.pol = x.a.n; } touch(x.net); }, { no: true, nofw: 1 });
const pol = k => x => { x.d.crypto.pol[x.s.pol][k] = x.no ? undefined : x.a.v; touch(x.net); };
G.add('isakmp', 'encryption {v:aes|3des|des} [<b:num>]', x => { x.d.crypto.pol[x.s.pol].enc = x.a.v + (x.a.b && x.a.b !== 128 ? ' ' + x.a.b : ''); touch(x.net); }); G.add('isakmp', 'hash {v:sha|sha256|sha384|sha512|md5}', pol('hash'), { no: true });
G.add('isakmp', 'authentication {v:pre-share|rsa-sig}', pol('auth'), { no: true }); G.add('isakmp', 'group <v:num1-24>', pol('grp'), { no: true }); G.add('isakmp', 'lifetime <n:num>', () => {}, { no: true });
G.add(C, 'crypto isakmp key <k:word> address <a:ip>', x => { if (x.no) delete x.d.crypto.keys[x.a.a]; else x.d.crypto.keys[x.a.a] = x.a.k; touch(x.net); }, { no: true, nofw: 1 });
G.add(C, 'crypto ipsec transform-set <n:word> <r:rest>', x => { if (x.no) { delete x.d.crypto.ts[x.a.n]; return void touch(x.net); } const t = x.a.r.toLowerCase().split(' '); if (!t.every(w => /^(esp-(aes|3des|des|sha-hmac|sha256-hmac|sha512-hmac|md5-hmac|gcm)|ah-\S+|\d+)$/.test(w))) return ERR('Invalid transform'); x.d.crypto.ts[x.a.n] = { t: [t.join(' ')], mode: x.d.crypto.ts[x.a.n]?.mode }; x.s.mode = 'ts'; x.s.ts = x.a.n; touch(x.net); }, { no: 4, nofw: 1 });
G.add('ts', 'mode {m:tunnel|transport}', x => { x.d.crypto.ts[x.s.ts].mode = x.a.m; touch(x.net); });
G.add(C, 'crypto ipsec profile <n:word>', x => { if (x.no) delete x.d.crypto.prof[x.a.n]; else { x.d.crypto.prof[x.a.n] ??= {}; x.s.mode = 'prof'; x.s.prof = x.a.n; } touch(x.net); }, { no: true, nofw: 1 });
G.add('prof', 'set transform-set <t:word>', x => { x.d.crypto.prof[x.s.prof].ts = x.no ? null : x.a.t; touch(x.net); }, { no: 2 });

// ---------- Pare-feu ----------
G.add(I, 'nameif <n:word>', x => each(x, i => { if (x.no) { i.nameif = null; return; } i.nameif = x.a.n; if (i.sec == null) i.sec = x.a.n === 'inside' ? 100 : 0; if (x.a.n === 'inside' || i.sec === 0) return void (x.msg = `INFO: Security level for "${x.a.n}" set to ${i.sec} by default.`); }) || x.msg, { no: true, fw: 1 });
G.add(I, 'security-level <n:num0-100>', set('sec', a => a.n, 0), { no: true, fw: 1 });
G.add(C, 'same-security-traffic permit inter-interface', x => { x.d.sameSec = !x.no; }, { no: true, fw: 1 });
G.add(C, 'route <z:word> <n:ip> <m:mask> <g:ip> [<ad:num1-255>]', x => { const i = Object.values(x.d.ifs).find(j => j.nameif === x.a.z); if (!i) return `ERROR: % Invalid interface name ${x.a.z}`; x.a.i = i.n; return route(x); }, { no: 4, fw: 1 });
G.add(C, 'access-list <n:word> [line <q:num1-9999>] extended <r:rest>', x => {
  const a = x.d.acls[x.a.n]; if (x.no) { const r = parseRule(x.a.r.split(' '), 'ext', true, x.d.objs); if (r && a) a.rules = a.rules.filter(e => ruleStr(e, 'ext', true) !== ruleStr(r, 'ext', true)); if (a && !a.rules.length) delete x.d.acls[x.a.n]; return; }
  let q; if (x.a.q && a && x.a.q <= a.rules.length) { a.rules.forEach((r, k) => r.seq = (k + 1) * 10); q = x.a.q * 10 - 5; }
  const e = addRule(x.d, x.a.n, 'ext', x.a.r.split(' '), q, true); x.d.acls[x.a.n]?.rules.forEach((r, k) => r.seq = (k + 1) * 10); return e && 'ERROR: ' + e;
}, { no: true, fw: 1 });
G.add(C, 'clear configure access-list <n:word>', x => { delete x.d.acls[x.a.n]; }, { fw: 1 });
G.add(C, 'access-group <n:word> in interface <z:word>', x => { if (x.no) delete x.d.agroups[x.a.z]; else if (!x.d.acls[x.a.n]) return `ERROR: access-list <${x.a.n}> does not exist`; else x.d.agroups[x.a.z] = x.a.n; }, { no: true, fw: 1 });
G.add(C, 'object network <n:word>', x => { if (x.no) { delete x.d.objs[x.a.n]; x.d.nat.rules = x.d.nat.rules.filter(r => r.obj !== x.a.n); } else { x.d.objs[x.a.n] ??= {}; x.s.mode = 'obj'; x.s.obj = x.a.n; } }, { no: true, fw: 1 });
G.add('obj', 'host <a:ip>', x => { x.d.objs[x.s.obj] = { host: x.a.a }; }); G.add('obj', 'subnet <a:ip> <m:mask>', x => { x.d.objs[x.s.obj] = { net: x.a.a, len: x.a.m }; });
// nat (inside,outside) … est découpé en « nat ( inside , outside ) » avant l'analyse.
const natO = f => x => { const r = { obj: x.s.obj, from: x.a.f, to: x.a.t, ...f(x.a) }; x.d.nat.rules = x.d.nat.rules.filter(e => e.obj !== x.s.obj); if (!x.no) x.d.nat.rules.push(r); };
G.add('obj', 'nat ( <f:word> , <t:word> ) dynamic interface', natO(() => ({ t: 'dyn' })), { no: true }); G.add('obj', 'nat ( <f:word> , <t:word> ) static <g:ip>', natO(a => ({ t: 'ostatic', ig: a.g })), { no: true }); G.add('obj', 'nat ( <f:word> , <t:word> ) static interface', natO(() => ({ t: 'ostatic', igIf: 1 })), { no: true });
G.add('obj', 'nat ( <f:word> , <t:word> ) static <g:ip> service {p:tcp|udp} <r:word> <m:word>', x => natO(a => ({ t: 'ostatic', ig: a.g, proto: a.p, ilp: PN[a.r] ?? +a.r, igp: PN[a.m] ?? +a.m }))(x), { no: true }); G.add('obj', 'nat ( <f:word> , <t:word> ) static interface service {p:tcp|udp} <r:word> <m:word>', x => natO(a => ({ t: 'ostatic', igIf: 1, proto: a.p, ilp: PN[a.r] ?? +a.r, igp: PN[a.m] ?? +a.m }))(x), { no: true });
G.add(C, 'nat ( <f:word> , <t:word> ) source dynamic any interface', x => { x.d.nat.rules = x.d.nat.rules.filter(r => !(r.t === 'dyn' && !r.obj && r.from === x.a.f && r.to === x.a.t)); if (!x.no) x.d.nat.rules.push({ t: 'dyn', from: x.a.f, to: x.a.t }); }, { no: true, fw: 1 });

// ---------- Tests ----------
const pingOut = (x, dst, o = {}) => {
  const n = o.count || 5, sz = o.size || 100; let s = `Type escape sequence to abort.\nSending ${n}, ${sz}-byte ICMP Echos to ${n2ip(dst)}, timeout is 2 seconds:\n`; if (o.src != null) s += `Packet sent with a source address of ${n2ip(o.src)}\n`;
  const r = Array.from({ length: n }, () => ping(x.net, x.d, dst, { size: sz, src: o.src })), ok = r.filter(e => e.k === 'reply');
  s += r.map(e => e.k === 'reply' ? '!' : e.k === 'unreach' && e.from && e.code !== 'noroute' ? 'U' : '.').join('') + `\nSuccess rate is ${Math.round(ok.length * 100 / n)} percent (${ok.length}/${n})`;
  if (ok.length) { const t = ok.map(e => Math.max(1, Math.round(e.t))); s += `, round-trip min/avg/max = ${Math.min(...t)}/${Math.round(t.reduce((a, b) => a + b) / t.length)}/${Math.max(...t)} ms`; } return s;
};
const tgt = (x, w) => { const a = ip2n(w); if (a != null) return a; const r = resolve(x.net, x.d, w); return r.ip ?? null; };
G.add(R, 'ping <h:word> [repeat <c:num1-100>] [size <z:num36-1500>] [source <s:word>] [repeat <c:num1-100>]', x => {
  const a = tgt(x, x.a.h); if (a == null) return `% Unrecognized host or address, or protocol not running.`; let src; if (x.a.s) { src = ip2n(x.a.s) ?? x.d.ifs[ifName(x.a.s)]?.ip; if (src == null || !Object.values(x.d.ifs).some(i => i.ip === src)) return ERR('Invalid source address- IP address not on any of our up interfaces'); } return pingOut(x, a, { count: x.a.c, size: x.a.z, src });
});
G.add(R, 'traceroute <h:word>', x => {
  const a = tgt(x, x.a.h); if (a == null) return '% Unrecognized host or address.'; const c = { host: '!H', net: '!N', admin: '!A' };
  return `Type escape sequence to abort.\nTracing the route to ${n2ip(a)}\nVRF info: (vrf in name/id, vrf out name/id)\n` + trace(x.net, x.d, a).map(h => lp(h.ttl, 3) + ' ' + (h.r.k === 'timeout' ? '*  *  * ' : `${h.r.from ? n2ip(h.r.from) : '*'} ` + h.ts.map(t => t == null ? '*' : Math.max(1, Math.round(t)) + ' msec').join(' ') + (c[h.r.code] && h.r.k === 'unreach' ? ' ' + c[h.r.code] : ''))).join('\n');
});
const tcpTry = (x, a, p, user) => { if (p === 23 || user) { const c = connecter(x.net, x.d, x.s, { dst: a, port: p, user, ssh: !!user }); if (!c.ko) return c.out; } const r = probe(x.net, x.d, { proto: 'tcp', dst: a, dport: p, req: 'x' }); const h = `Trying ${n2ip(a)}${p === 23 ? '' : ', ' + p} ... `; return r[0]?.k === 'open' ? h + `Open\n[Connection to ${n2ip(a)} closed by foreign host]` : r[0]?.k === 'refused' ? h + '\n% Connection refused by remote host' : r[0]?.k === 'unreach' ? h + '\n% Destination unreachable; gateway or host down' : h + '\n% Connection timed out; remote host not responding'; };
G.add(R, 'telnet <h:word> [<p:num1-65535>]', x => { const a = tgt(x, x.a.h); return a == null ? '% Unknown host' : tcpTry(x, a, x.a.p || 23); }); G.add(R, 'ssh [-l <u:word>] <h:word>', x => { const a = tgt(x, x.a.h); return a == null ? '% Unknown host' : tcpTry(x, a, 22, x.a.u || 'admin'); });
G.add('priv', 'packet-tracer input <z:word> {p:tcp|udp|icmp} <s:ip> <sp:num0-65535> <g:ip> <dp:num0-65535>', x => {
  const i = Object.values(x.d.ifs).find(j => j.nameif === x.a.z); if (!i) return 'ERROR: % Invalid interface name'; cp(x.net); const p = { proto: x.a.p, src: x.a.s, sport: x.a.sp, dst: x.a.g, dport: x.a.p === 'icmp' ? undefined : x.a.dp, type: 'echo', fl: 'S' }, r = fwDecide(x.net, x.d, i, p); let n = 1; const ph = (t, res, c) => `Phase: ${n++}\nType: ${t}\nResult: ${res}\nConfig:\n${c}\n`;
  let o = ph('ROUTE-LOOKUP', r.o ? 'ALLOW' : 'DROP', r.o ? `found next-hop using egress ifc ${r.o.nameif}` : r.why); if (r.un) o += '\n' + ph('UN-NAT', 'ALLOW', `Untranslate ${n2ip(p.dst)}/${p.dport ?? 0} to ${n2ip(r.dst)}/${r.dport ?? 0}`);
  if (r.o) o += '\n' + ph('ACCESS-LIST', r.ok ? 'ALLOW' : 'DROP', r.rule ? `access-list ${r.acl} extended ${ruleStr(r.rule, 'ext', true)}` : r.ok ? 'Implicit Rule (niveau de sécurité supérieur vers inférieur)' : 'Implicit Rule: ' + r.why); if (r.sn) o += '\n' + ph('NAT', 'ALLOW', `Translate ${n2ip(p.src)}/${p.sport} to ${n2ip(r.src)}/${r.sport}`);
  return o + `\nResult:\ninput-interface: ${x.a.z}\ninput-status: ${up(x, i) ? 'up' : 'down'}\noutput-interface: ${r.o?.nameif || 'NP Identity Ifc'}\nAction: ${r.ok ? 'allow' : 'drop\nDrop-reason: ' + (r.acl || r.implicit ? '(acl-drop) Flow is denied by configured rule' : r.why)}`;
}, { fw: 1 });

// ---------- show ----------
const S = (p, f, o) => G.add('priv user', 'show ' + p, x => { cp(x.net); return f(x); }, o);
const stat = (x, i) => i.shut ? ['administratively down', 'down'] : i.k === 'tun' ? ['up', up(x, i) ? 'up' : 'down'] : up(x, i) ? ['up', 'up'] : [i.err ? 'down' : 'down', 'down'];
S('version', x => `Cisco IOS compatible CLI, NetLab Academy simulator (${x.d.kind})\n${x.d.hostname} uptime is ${Math.floor(performance.now() / 60000)} minutes\nSimulateur pédagogique indépendant. Ce n'est pas un produit Cisco.\n${Object.values(x.d.ifs).filter(i => i.k === 'phys').length} Gigabit Ethernet interfaces`);
S('clock', () => new Date().toString().replace(/ \(.*/, '')); S('history', x => x.s.hist.slice(-20).join('\n')); S('users', () => '    Line       User       Host(s)              Idle\n*  0 con 0                idle                 00:00:00');
S('running-config', x => 'Building configuration...\n\nCurrent configuration :\n!\n' + runCfg(x.net, x.d) + '\nend'); S('running-config interface <i:if>', x => { const b = runCfg(x.net, x.d).split('\n!\n').find(b => b.startsWith('interface ' + x.a.i + '\n') || b === 'interface ' + x.a.i); return b ? 'Building configuration...\n\nCurrent configuration :\n!\n' + b + '\nend' : ERR('Invalid interface'); });
S('startup-config', x => x.d.startup ? '!\n' + x.d.startup + '\nend' : 'startup-config is not present');
S('logging', x => 'Syslog logging: enabled\nLog Buffer (4096 bytes):\n\n' + (x.d.rt.logs.map(l => '*' + new Date(l.t).toLocaleTimeString('fr-FR') + ': ' + l.m).join('\n') || '(aucun message)'));
S('vlan [brief]', x => { const L = ['VLAN Name                             Status    Ports', '---- -------------------------------- --------- -------------------------------']; for (const [v, n] of Object.entries(x.d.vlans)) { const p = Object.values(x.d.ifs).filter(i => i.sw && i.k === 'phys' && !opTrunk(x.net, x.d, i) && !x.net.cp.lag[x.d.id + '|' + i.n] && i.av === +v).map(i => short(i.n)); const rows = []; for (let k = 0; k < p.length || !k; k += 4) rows.push(p.slice(k, k + 4).join(', ')); rows.forEach((r, k) => L.push((k ? pad('', 48) : pad(v, 5) + pad(n, 33) + pad('active', 10)) + r)); } return L.join('\n'); }, { sw: 1 });
S('interfaces status', x => 'Port      Name               Status       Vlan       Duplex  Speed Type\n' + Object.values(x.d.ifs).filter(i => i.k === 'phys' || i.k === 'po').map(i => pad(short(i.n), 10) + pad((i.desc || '').slice(0, 18), 19) + pad(i.err ? 'err-disabled' : i.shut ? 'disabled' : up(x, i) ? 'connected' : 'notconnect', 13) + pad(!i.sw ? 'routed' : opTrunk(x.net, x.d, i) ? 'trunk' : i.av, 11) + (up(x, i) ? 'a-full  a-1000' : '  auto    auto') + ' 10/100/1000BaseTX').join('\n'), { sw: 1 });
S('interfaces status err-disabled', x => 'Port      Name               Status       Reason\n' + Object.values(x.d.ifs).filter(i => i.err).map(i => pad(short(i.n), 10) + pad(i.desc || '', 19) + pad('err-disabled', 13) + i.err).join('\n'), { sw: 1 });
S('interfaces trunk', x => {
  const t = Object.values(x.d.ifs).filter(i => i.sw && up(x, i) && !x.net.cp.lag[x.d.id + '|' + i.n] && opTrunk(x.net, x.d, i)); if (!t.length) return ''; const sec = (h, f) => h + '\n' + t.map(i => pad(short(i.n), 12) + f(i)).join('\n'), pv = i => [...portVlans(x.net, x.d, i)];
  return [sec('Port        Mode             Encapsulation  Status        Native vlan', i => pad(i.mode === 'trunk' ? 'on' : i.mode, 17) + pad('802.1q', 15) + pad('trunking', 14) + i.nv), sec('Port        Vlans allowed on trunk', i => i.allow ? vlanStr(i.allow) || 'none' : '1-4094'), sec('Port        Vlans allowed and active in management domain', i => vlanStr(pv(i)) || 'none'), sec('Port        Vlans in spanning tree forwarding state and not pruned', i => vlanStr(pv(i).filter(v => x.net.cp.fwd(x.d, i.n, v))) || 'none')].join('\n\n');
}, { sw: 1 });
S('interfaces <i:if> switchport', x => { const i = x.d.ifs[x.a.i]; if (!i) return ERR('Invalid interface'); return `Name: ${short(i.n)}\nSwitchport: ${i.sw ? 'Enabled' : 'Disabled'}\nAdministrative Mode: ${{ auto: 'dynamic auto', desirable: 'dynamic desirable', access: 'static access' }[i.mode] || i.mode}\nOperational Mode: ${!up(x, i) ? 'down' : opTrunk(x.net, x.d, i) ? 'trunk' : 'static access'}\nAccess Mode VLAN: ${i.av} (${x.d.vlans[i.av] || 'Inactive'})\nTrunking Native Mode VLAN: ${i.nv} (${x.d.vlans[i.nv] || 'Inactive'})\nTrunking VLANs Enabled: ${i.allow ? vlanStr(i.allow) || 'NONE' : 'ALL'}`; }, { sw: 1 });
const ifShow = (x, i) => { const [a, b] = stat(x, i), t = x.net.cp.tun[x.d.id + '|' + i.n]; return `${i.n} is ${a}, line protocol is ${b}${i.err ? ' (err-disabled)' : up(x, i) && i.k === 'phys' ? ' (connected)' : ''}\n  Hardware is ${i.k === 'tun' ? 'Tunnel' : i.k === 'loop' ? 'Loopback' : i.k === 'svi' ? 'Ethernet SVI' : 'Gigabit Ethernet'}, address is ${macDot(i.mac)}${i.desc ? '\n  Description: ' + i.desc : ''}${i.nameif ? `\n  Interface name "${i.nameif}", security level ${i.sec}` : ''}${i.ip != null ? `\n  Internet address is ${n2ip(i.ip)}/${i.len}` : ''}\n  MTU ${i.mtu || (i.k === 'tun' ? 1476 : 1500)} bytes${i.k === 'sub' ? `\n  Encapsulation 802.1Q Virtual LAN, Vlan ID ${i.vlan}` : ''}${t ? `\n  Tunnel source ${t.src != null ? n2ip(t.src) : 'UNKNOWN'}, destination ${t.dst != null ? n2ip(t.dst) : 'UNKNOWN'}\n  Tunnel protocol/transport ${i.tmode === 'ipsec' ? 'IPSEC/IP' : 'GRE/IP'}${i.prot ? `\n  Tunnel protection via IPSec (profile "${i.prot}")` : ''}` : ''}\n     ${i.rx} packets input\n     ${i.tx} packets output, ${i.drop} drops`; };
S('interfaces', x => Object.values(x.d.ifs).map(i => ifShow(x, i)).join('\n')); S('interfaces <i:if>', x => x.d.ifs[x.a.i] ? ifShow(x, x.d.ifs[x.a.i]) : ERR('Invalid interface'));
const brief = x => 'Interface              IP-Address      OK? Method Status                Protocol\n' + Object.values(x.d.ifs).filter(i => !i.sw || i.k === 'phys').map(i => { const [a, b] = stat(x, i); return pad(i.n, 23) + pad(i.ip != null ? n2ip(i.ip) : 'unassigned', 16) + 'YES ' + pad(i.ip != null ? 'manual' : 'unset', 7) + pad(a, 22) + b; }).join('\n'); S('ip interface brief', brief); S('interface ip brief', brief, { fw: 1 });
S('ip interface <i:if>', x => { const i = x.d.ifs[x.a.i]; if (!i) return ERR('Invalid interface'); const [a, b] = stat(x, i); return `${i.n} is ${a}, line protocol is ${b}\n${i.ip != null ? `  Internet address is ${n2ip(i.ip)}/${i.len}` : '  Internet protocol processing disabled'}\n  Helper address is ${i.helper ? n2ip(i.helper) : 'not set'}\n  Outgoing access list is ${i.aout || 'not set'}\n  Inbound  access list is ${i.ain || 'not set'}`; });
S('spanning-tree [vlan <v:num1-4094>]', x => {
  const s = x.net.cp.stp[x.d.id] || {}, o = []; for (const [v, t] of Object.entries(s)) { if (x.a.v && +v !== x.a.v) continue; const ir = t.rootDev === x.d.id;
    o.push(`VLAN${String(v).padStart(4, '0')}\n  Spanning tree enabled protocol ${x.d.stp.mode === 'rapid-pvst' ? 'rstp' : 'ieee'}\n  Root ID    Priority    ${t.root[0]}\n             Address     ${macDot(t.root[1])}\n             ${ir ? 'This bridge is the root' : `Cost        ${t.cost}\n             Port        ${portId(x.d.ifs[t.rootPort]) & 255} (${t.rootPort})`}\n             Hello Time   2 sec  Max Age 20 sec  Forward Delay 15 sec\n\n  Bridge ID  Priority    ${t.bid[0]}  (priority ${t.bid[0] - v} sys-id-ext ${v})\n             Address     ${macDot(t.bid[1])}\n\nInterface           Role Sts Cost      Prio.Nbr Type\n------------------- ---- --- --------- -------- --------------------------------\n` + Object.entries(t.ports).map(([n, p]) => pad(short(n), 20) + pad(p.role, 5) + pad(p.st, 4) + pad(p.cost, 10) + pad((x.d.ifs[n].pprio ?? 128) + '.' + (portId(x.d.ifs[n]) & 255), 9) + 'P2p' + (p.edge && x.d.ifs[n].pf ? ' Edge' : '')).join('\n')); }
  return o.join('\n\n') || 'No spanning tree instance exists.';
}, { sw: 1 });
S('spanning-tree summary', x => { const s = x.net.cp.stp[x.d.id] || {}; return `Switch is in ${x.d.stp.mode || 'pvst'} mode\nRoot bridge for: ${Object.entries(s).filter(([, t]) => t.rootDev === x.d.id).map(([v]) => 'VLAN' + v.padStart(4, '0')).join(', ') || 'none'}\n\nName                   Blocking Forwarding\n---------------------- -------- ----------\n` + Object.entries(s).map(([v, t]) => { const p = Object.values(t.ports), b = p.filter(q => q.st === 'BLK').length; return pad('VLAN' + v.padStart(4, '0'), 23) + lp(b, 8) + lp(p.length - b, 11); }).join('\n'); }, { sw: 1 });
const macT = x => '          Mac Address Table\n-------------------------------------------\n\nVlan    Mac Address       Type        Ports\n----    -----------       --------    -----\n' + x.d.rt.mac.filter(m => !x.a.v || m.v === x.a.v).sort((a, b) => a.v - b.v).map(m => lp(m.v, 4) + '    ' + macDot(m.m) + '    DYNAMIC     ' + short(m.i)).join('\n') + `\nTotal Mac Addresses for this criterion: ${x.d.rt.mac.length}`; S('mac address-table [dynamic] [vlan <v:num1-4094>]', macT, { sw: 1 }); S('mac-address-table', macT, { sw: 1 });
S('etherchannel summary', x => { const g = {}; for (const i of Object.values(x.d.ifs)) if (i.ch) (g[i.ch.g] ??= []).push(i); return 'Flags:  D - down        P - bundled in port-channel\n        I - stand-alone s - suspended\n        S - Layer2      U - in use\n\nGroup  Port-channel  Protocol    Ports\n------+-------------+-----------+-----------------------------------------------\n' + Object.entries(g).map(([n, l]) => pad(n, 7) + pad(`Po${n}(S${l.some(i => x.net.cp.lag[x.d.id + '|' + i.n]) ? 'U' : 'D'})`, 14) + pad({ active: 'LACP', passive: 'LACP', desirable: 'PAgP', auto: 'PAgP' }[l[0].ch.m] || '-', 12) + l.map(i => `${short(i.n)}(${x.net.cp.lag[x.d.id + '|' + i.n] ? 'P' : up(x, i) ? 'I' : 'D'})`).join(' ')).join('\n'); }, { sw: 1 });
S('port-security', x => 'Secure Port  MaxSecureAddr  CurrentAddr  SecurityViolation  Security Action\n                (Count)       (Count)          (Count)\n---------------------------------------------------------------------------\n' + Object.values(x.d.ifs).filter(i => i.ps?.on).map(i => lp(short(i.n), 11) + lp(i.ps.max, 15) + lp(i.ps.macs.length, 13) + lp(i.ps.count || 0, 18) + lp(i.ps.viol[0].toUpperCase() + i.ps.viol.slice(1), 17)).join('\n'), { sw: 1 });
S('port-security interface <i:if>', x => { const i = x.d.ifs[x.a.i], p = i?.ps; if (!i) return ERR('Invalid interface'); return `Port Security              : ${p?.on ? 'Enabled' : 'Disabled'}\nPort Status                : ${i.err ? 'Secure-shutdown' : p?.on && up(x, i) ? 'Secure-up' : 'Secure-down'}\nViolation Mode             : ${p?.viol || 'shutdown'}\nMaximum MAC Addresses      : ${p?.max || 1}\nTotal MAC Addresses        : ${p?.macs.length || 0}\nSticky MAC Addresses       : ${p?.macs.filter(m => m.k === 'SecureSticky').length || 0}\nLast Source Address        : ${p?.last ? macDot(p.last) : '0000.0000.0000'}\nSecurity Violation Count   : ${p?.count || 0}`; }, { sw: 1 });
S('port-security address', x => '               Secure Mac Address Table\nVlan    Mac Address       Type                Ports\n----    -----------       ----                -----\n' + Object.values(x.d.ifs).flatMap(i => (i.ps?.macs || []).map(m => lp(m.v, 4) + '    ' + macDot(m.m) + '    ' + pad(m.k, 20) + short(i.n))).join('\n'), { sw: 1 });
const RC = { D: 'D   ', 'D EX': 'D EX', C: 'C   ', L: 'L   ', S: 'S   ', O: 'O   ', 'O IA': 'O IA', 'O E1': 'O E1', 'O E2': 'O E2', B: 'B   ' };
const rt = (x, f = () => true) => {
  const rib = x.net.cp.rib[x.d.id] || [], df = rib.find(r => !r.len), g = df && (df.nh[0].via ?? df.nh[0].gw); const o = ['Codes: L - local, C - connected, S - static, O - OSPF, IA - OSPF inter area', '       D - EIGRP, EX - EIGRP external', '       E1 - OSPF external type 1, E2 - OSPF external type 2, B - BGP', '       * - candidate default', '', df ? `Gateway of last resort is ${g != null ? n2ip(g) : '0.0.0.0'} to network 0.0.0.0` : 'Gateway of last resort is not set', ''];
  for (const r of rib.filter(f)) { const h = `${(!r.len ? RC[r.src].trimEnd() + '*' : RC[r.src]).padEnd(5)}    ${n2ip(r.net)}/${r.len}`; if (r.src === 'C' || r.src === 'L') o.push(`${h} is directly connected, ${r.nh[0].ifn}`); else r.nh.forEach((n, k) => o.push((k ? ' '.repeat(h.length) : h) + (n.via == null && n.gw == null ? ` is directly connected, ${n.ifn}` : ` [${r.ad}/${r.metric}] via ${n2ip(n.via ?? n.gw)}${r.src === 'S' || r.src === 'B' ? '' : ', ' + n.ifn}`))); }
  return o.join('\n');
};
S('ip route', x => rt(x)); S('route', x => rt(x), { fw: 1 }); S('ip route {k:connected|static|ospf|eigrp|bgp}', x => rt(x, r => ({ connected: 'CL', static: 'S', ospf: 'O', eigrp: 'D', bgp: 'B' })[x.a.k].includes(r.src[0])));
S('ip route <a:ip>', x => { const r = lookup(x.net, x.d, x.a.a); return !r ? '% Network not in table' : `Routing entry for ${n2ip(r.net)}/${r.len}\n  Known via "${{ C: 'connected', L: 'connected', S: 'static', O: 'ospf', D: 'eigrp', B: 'bgp' }[r.src[0]]}", distance ${r.ad}, metric ${r.metric}\n  Routing Descriptor Blocks:\n` + r.nh.map(n => `  * ${n.gw != null ? n2ip(n.via ?? n.gw) + ', via ' : 'directly connected, via '}${n.ifn}`).join('\n'); });
S('ip protocols', x => { const o = [], A = a => a.map(e => '    ' + e).join('\n'); for (const [p, q] of Object.entries(x.d.ospf)) { const f = ospfIfs(x.net, x.d); o.push(`Routing Protocol is "ospf ${p}"\n  Router ID ${n2ip(x.net.cp.orid[x.d.id] || 0)}\n  Number of areas in this router is ${new Set(f.map(i => i.area)).size}\n  Redistributing: ${Object.keys(q.redis).join(', ') || 'none'}\n  Routing for Networks:\n${A(q.nets.map(n => `${n2ip(n.ip)} ${n2ip(n.wc)} area ${n.area}`))}\n  Passive Interface(s):\n${A(f.filter(i => i.pas).map(i => i.i.n))}\n  Routing Information Sources:\n${A([...new Set(x.net.cp.oadj.filter(a => a.a.d === x.d).map(a => n2ip(x.net.cp.orid[a.b.d.id]) + '    110'))])}\n  Distance: (default is ${q.ad ?? 110})`); }
  for (const [n, q] of Object.entries(x.d.eigrp)) o.push(`Routing Protocol is "eigrp ${n}"\n  EIGRP-IPv4 Protocol for AS(${n})\n    Metric weight K1=1, K2=0, K3=1, K4=0, K5=0\n  Redistributing: ${Object.keys(q.redis).join(', ') || 'none'}\n  Routing for Networks:\n${A(q.nets.map(e => `${n2ip(e.ip)} ${n2ip(e.wc)}`))}\n  Passive Interface(s):\n${A(eigrpIfs(x.net, x.d).filter(i => i.pas).map(i => i.i.n))}\n  Distance: internal 90 external 170`);
  if (x.d.bgp) o.push(`Routing Protocol is "bgp ${x.d.bgp.as}"\n  Redistributing: ${Object.keys(x.d.bgp.redis).join(', ') || 'none'}\n  Neighbor(s):\n${A(Object.keys(x.d.bgp.neigh).map(k => n2ip(+k)))}\n  Distance: external 20 internal 200 local 200`); return o.join('\n\n') || '*** IP Routing is NSF aware ***\n(aucun protocole de routage dynamique)'; });
S('ip ospf neighbor', x => { const l = x.net.cp.oadj.filter(a => a.a.d === x.d); if (!l.length) return ''; return 'Neighbor ID     Pri   State           Dead Time   Address         Interface\n' + l.map(({ a, b }) => { const r = a.p2p ? '-' : a.dr === b ? 'DR' : a.bdr === b ? 'BDR' : 'DROTHER', st = a.p2p || r !== 'DROTHER' || a.dr === a || a.bdr === a ? 'FULL' : '2WAY'; return pad(n2ip(x.net.cp.orid[b.d.id]), 16) + lp(a.p2p ? 0 : b.i.oprio ?? 1, 3) + '   ' + pad(st + '/' + (r === '-' ? '  -' : r), 16) + pad('00:00:3' + (b.d.id.length % 10), 12) + pad(n2ip(b.i.ip), 16) + a.i.n; }).join('\n'); });
S('ip ospf interface brief', x => 'Interface    PID   Area            IP Address/Mask    Cost  State Nbrs F/C\n' + x.net.cp.oifs.filter(f => f.d === x.d).map(f => { const n = x.net.cp.oadj.filter(a => a.a === f).length; return pad(short(f.i.n), 13) + pad(f.pid, 6) + pad(f.area, 16) + pad(n2ip(f.i.ip) + '/' + f.i.len, 19) + pad(f.cost, 6) + pad(f.i.k === 'loop' ? 'LOOP' : f.p2p ? 'P2P' : f.dr === f ? 'DR' : f.bdr === f ? 'BDR' : 'DROTH', 6) + n + '/' + n; }).join('\n'));
S('ip ospf interface <i:if>', x => { const f = x.net.cp.oifs.find(f => f.d === x.d && f.i.n === x.a.i); if (!f) return '%OSPF: OSPF not enabled on ' + x.a.i; const h = f.i.ohello ?? 10; return `${f.i.n} is up, line protocol is up\n  Internet Address ${n2ip(f.i.ip)}/${f.i.len}, Area ${f.area}\n  Process ID ${f.pid}, Router ID ${n2ip(x.net.cp.orid[x.d.id])}, Network Type ${f.p2p ? 'POINT_TO_POINT' : f.i.k === 'loop' ? 'LOOPBACK' : 'BROADCAST'}, Cost: ${f.cost}\n  Timer intervals configured, Hello ${h}, Dead ${f.i.odead ?? 4 * h}, Wait ${f.i.odead ?? 4 * h}, Retransmit 5${f.pas ? '\n    No Hellos (Passive interface)' : ''}\n  Neighbor Count is ${x.net.cp.oadj.filter(a => a.a === f).length}`; });
S('ip ospf', x => Object.keys(x.d.ospf).length ? ` Routing Process "ospf ${Object.keys(x.d.ospf)[0]}" with ID ${n2ip(x.net.cp.orid[x.d.id] || 0)}\n${new Set(x.net.cp.oifs.filter(f => f.d === x.d).map(f => f.area)).size > 1 ? ' It is an area border router\n' : ''}${x.net.cp.oext.some(e => e.r === x.d.id) ? ' It is an autonomous system boundary router\n' : ''}` + [...new Set(x.net.cp.oifs.filter(f => f.d === x.d).map(f => f.area))].map(a => `    Area ${a ? a : 'BACKBONE(0)'}\n        Number of interfaces in this area is ${x.net.cp.oifs.filter(f => f.d === x.d && f.area === a).length}`).join('\n') : '');
const eiT = x => Object.entries(x.net.cp.etop).filter(([k]) => k.split('|')[0] === x.d.id);
S('ip eigrp neighbors', x => Object.keys(x.d.eigrp).map(as => `EIGRP-IPv4 Neighbors for AS(${as})\nH   Address                 Interface              Hold  Uptime    SRTT   RTO  Q  Seq\n                                                   (sec)           (ms)       Cnt Num\n` + x.net.cp.eadj.filter(a => a.a.d === x.d && a.a.as === +as).map((a, k) => pad(k, 4) + pad(n2ip(a.b.i.ip), 24) + pad(short(a.a.i.n), 23) + '  12  00:05:00     4   100  0  ' + (3 + k)).join('\n')).join('\n'));
S('ip eigrp interfaces', x => Object.keys(x.d.eigrp).map(as => `EIGRP-IPv4 Interfaces for AS(${as})\nInterface              Peers\n` + eigrpIfs(x.net, x.d).filter(i => i.as === +as && !i.pas).map(i => pad(short(i.i.n), 23) + x.net.cp.eadj.filter(a => a.a.d === x.d && a.a.i === i.i).length).join('\n')).join('\n'));
S('ip eigrp topology [all-links]', x => eiT(x).map(([k, t]) => `EIGRP-IPv4 Topology Table for AS(${k.split('|')[1]})/ID(${n2ip(Object.values(x.d.eigrp)[0].rid ?? Math.max(...Object.values(x.d.ifs).map(i => i.ip || 0)))})\nCodes: P - Passive, A - Active, U - Update, Q - Query, R - Reply\n\n` + Object.values(t).map(l => { const s = [...l].sort((a, b) => a.m - b.m), fd = s[0].m, v = s.filter(e => /all/.test(x.raw) || e.rd == null || e.m === fd || e.rd < fd); return `P ${n2ip(s[0].net)}/${s[0].len}, ${s.filter(e => e.m === fd).length} successors, FD is ${fd}\n` + v.map(e => e.gw != null ? `        via ${n2ip(e.gw)} (${e.m}/${e.rd}), ${e.ifn}` : e.redis ? `        via Redistributed (${e.m}/0)` : `        via Connected, ${e.conn}`).join('\n'); }).join('\n')).join('\n'));
const vh = (x, k) => Object.values(x.d.ifs).flatMap(i => (x.net.cp.hs[x.d.id + '|' + i.n] || []).map(h => k(i, h))), who = (a, me) => a == null ? 'unknown' : me ? 'local' : n2ip(a);
S('standby brief', x => '                     P indicates configured to preempt.\n                     |\nInterface   Grp  Pri P State   Active          Standby         Virtual IP\n' + vh(x, (i, h) => pad(short(i.n), 12) + pad(h.g, 5) + pad(h.prio, 4) + (h.pre ? 'P ' : '  ') + pad(h.st, 8) + pad(who(h.actIp, h.actMe), 16) + pad(who(h.sbyIp, h.sbyMe), 16) + n2ip(h.ip)).join('\n'), { nofw: 1 });
S('standby', x => vh(x, (i, h) => `${i.n} - Group ${h.g}\n  State is ${h.st}\n  Virtual IP address is ${n2ip(h.ip)}\n  Active virtual MAC address is ${macDot(h.mac)}\n  Hello time 3 sec, hold time 10 sec\n  Preemption ${h.pre ? 'enabled' : 'disabled'}\n  Active router is ${who(h.actIp, h.actMe)}\n  Standby router is ${who(h.sbyIp, h.sbyMe)}\n  Priority ${h.prio} (${h.prio === h.cfg ? 'default or configured' : 'configured ' + h.cfg})${Object.entries(i.hsrp[h.g].track || {}).map(([n, v]) => `\n    Track interface ${n} state ${up(x, x.d.ifs[n] || {}) ? 'Up' : 'Down'} decrement ${v}`).join('')}`).join('\n'), { nofw: 1 });
const plS = e => `${e.act} ${n2ip(e.net)}/${e.len}${e.ge ? ' ge ' + e.ge : ''}${e.le ? ' le ' + e.le : ''}`, rmS = e => [[e.pl && 'match ip address prefix-list ' + e.pl, e.acl && 'match ip address ' + e.acl], [e.lp != null && 'set local-preference ' + e.lp, e.med != null && 'set metric ' + e.med, e.w != null && 'set weight ' + e.w, e.prep && 'set as-path prepend ' + e.prep.join(' ')]].map(l => l.filter(Boolean));
S('ip prefix-list', x => Object.entries(x.d.plists).map(([n, l]) => `ip prefix-list ${n}: ${l.length} entries\n` + l.map(e => `   seq ${e.seq} ${plS(e)}`).join('\n')).join('\n'), { nofw: 1 });
S('route-map [<n:word>]', x => Object.entries(x.d.rmaps).filter(([n]) => !x.a.n || n === x.a.n).map(([n, l]) => l.map(e => { const [m, s] = rmS(e); return `route-map ${n}, ${e.act}, sequence ${e.seq}\n  Match clauses:\n${m.map(z => '    ' + z.replace('match ', '')).join('\n')}\n  Set clauses:\n${s.map(z => '    ' + z.replace('set ', '')).join('\n')}`; }).join('\n')).join('\n'), { nofw: 1 });
S('ip ssh', x => x.d.rsa ? 'SSH Enabled - version 2.0\nAuthentication timeout: 120 secs; Authentication retries: 3' : 'SSH Disabled - version 2.0\n%Please create RSA keys to enable SSH (and of atleast 768 bits for SSH v2).');
const nob = '% BGP not active';
S('ip bgp', x => { const t = x.net.cp.btab[x.d.id]; if (!t) return nob; const o = [`BGP table version is 1, local router ID is ${n2ip(x.net.cp.brid[x.d.id])}`, 'Status codes: * valid, > best, i - internal', 'Origin codes: i - IGP, ? - incomplete', '', '     Network          Next Hop            Metric LocPrf Weight Path']; for (const l of Object.values(t)) l.forEach((p, k) => o.push(` ${p.ok ? '*' : ' '}${p.best ? '>' : ' '}${p.ib ? 'i' : ' '} ` + pad(k ? '' : n2ip(p.net) + '/' + p.len, 17) + pad(n2ip(p.nh), 20) + lp(p.med ?? '', 6) + lp(p.ib ? p.lp : '', 7) + lp(p.w, 7) + ' ' + [...p.as, p.org].join(' '))); return o.join('\n'); });
S('ip bgp summary', x => { const P = x.net.cp.bgp[x.d.id]; if (!P) return nob; const t = x.net.cp.btab[x.d.id] || {}; return `BGP router identifier ${n2ip(x.net.cp.brid[x.d.id])}, local AS number ${x.d.bgp.as}\n\nNeighbor        V           AS MsgRcvd MsgSent   TblVer  InQ OutQ Up/Down  State/PfxRcd\n` + Object.values(P).map(s => { const e = s.st === 'Established', c = Object.values(t).flat().filter(p => p.from === s.ip).length; return pad(n2ip(s.ip), 16) + '4' + lp(s.as || 0, 13) + lp(e ? 12 : 0, 8) + lp(e ? 12 : 0, 8) + lp(1, 9) + lp(0, 5) + lp(0, 5) + ' ' + pad(e ? '00:05:00' : 'never', 9) + (e ? c : s.st); }).join('\n'); });
S('ip bgp neighbors [<n:ip>]', x => { const P = x.net.cp.bgp[x.d.id]; if (!P) return nob; return Object.values(P).filter(s => x.a.n == null || s.ip === x.a.n).map(s => `BGP neighbor is ${n2ip(s.ip)},  remote AS ${s.as}, ${s.ib ? 'internal' : 'external'} link\n  BGP state = ${s.st}${s.why ? `\n  Last reset due to: ${s.why}` : ''}\n  Local host: ${s.src != null ? n2ip(s.src) : 'unknown'}, Foreign host: ${n2ip(s.ip)}, port 179`).join('\n\n'); });
S('access-lists [<n:word>]', x => Object.entries(x.d.acls).filter(([n]) => !x.a.n || n === x.a.n).map(([n, a]) => `${a.type === 'std' ? 'Standard' : 'Extended'} IP access list ${n}\n` + a.rules.map(r => `    ${r.remark ? '' : r.seq + ' '}${ruleStr(r, a.type)}${r.hits ? ` (${r.hits} match${r.hits > 1 ? 'es' : ''})` : ''}`).join('\n')).join('\n'), { nofw: 1 }); S('ip access-lists [<n:word>]', x => exec(x.net, x.d, { ...x.s, mode: 'priv' }, 'show access-lists ' + (x.a.n || '')).out, { nofw: 1 });
S('access-list [<n:word>]', x => Object.entries(x.d.acls).filter(([n]) => !x.a.n || n === x.a.n).map(([n, a]) => `access-list ${n}; ${a.rules.length} elements\n` + a.rules.map((r, k) => `access-list ${n} line ${k + 1} extended ${ruleStr(r, 'ext', true)} (hitcnt=${r.hits || 0})`).join('\n')).join('\n'), { fw: 1 });
const ap = (a, p) => n2ip(a) + (p != null ? ':' + p : '');
S('ip nat translations', x => 'Pro Inside global         Inside local          Outside local         Outside global\n' + [...x.d.nat.rules.filter(r => r.t === 'static').map(r => pad(r.proto || '---', 4) + pad(ap(r.ig ?? x.d.ifs[r.igIf]?.ip ?? 0, r.igp), 22) + pad(ap(r.il, r.ilp), 22) + pad('---', 22) + '---'), ...x.d.rt.nat.map(e => pad(e.proto, 4) + pad(ap(e.ig, e.igp), 22) + pad(ap(e.il, e.ilp), 22) + pad(ap(e.og, e.ogp), 22) + ap(e.og, e.ogp))].join('\n'), { nofw: 1 });
S('ip nat statistics', x => `Total active translations: ${x.d.rt.nat.length}\nOutside interfaces:\n  ${Object.values(x.d.ifs).filter(i => i.nat === 'outside').map(i => i.n).join(', ')}\nInside interfaces:\n  ${Object.values(x.d.ifs).filter(i => i.nat === 'inside').map(i => i.n).join(', ')}\nHits: ${x.d.nat.rules.reduce((a, r) => a + (r.hits || 0), 0)}`, { nofw: 1 });
const arp = x => 'Protocol  Address          Age (min)  Hardware Addr   Type   Interface\n' + [...Object.values(x.d.ifs).filter(i => i.ip != null && up(x, i) && i.k !== 'loop' && i.k !== 'tun').map(i => [i.ip, '-', i.mac, i.n]), ...Object.entries(x.d.rt.arp).map(([a, e]) => [+a, 0, e.m, e.i])].map(([a, g, m, i]) => pad('Internet', 10) + pad(n2ip(a), 17) + lp(g, 9) + '  ' + macDot(m) + '  ARPA   ' + i).join('\n'); S('ip arp', arp); S('arp', arp);
S('ip dhcp binding', x => 'IP address       Hardware address    Type\n' + (x.d.dhcp.leases || []).map(l => pad(n2ip(l.ip), 17) + pad(macDot(l.m), 20) + 'Automatic').join('\n'), { nofw: 1 });
const CAP = { switch: 'S I', router: 'R S I', firewall: 'S' }, IFA = (e, n) => n.replace('GigabitEthernet', 'Gig ');
S('cdp neighbors', x => 'Device ID        Local Intrfce     Holdtme    Capability  Platform  Port ID\n' + Object.values(x.d.ifs).filter(i => i.k === 'phys' && up(x, i)).map(i => ({ i, q: peerOf(x.net, x.d.id, i.n) })).filter(e => CAP[x.net.devs[e.q.d].kind]).map(({ i, q }) => pad(x.net.devs[q.d].hostname, 17) + pad(IFA(0, i.n), 18) + pad('150', 11) + pad(CAP[x.net.devs[q.d].kind], 12) + pad('NetLab', 10) + IFA(0, q.i)).join('\n'));
const tn = x => Object.values(x.d.ifs).filter(i => i.k === 'tun' && i.prot).map(i => ({ i, t: x.net.cp.tun[x.d.id + '|' + i.n] }));
S('crypto isakmp sa', x => 'IPv4 Crypto ISAKMP SA\ndst             src             state          conn-id status\n' + tn(x).filter(e => e.t.src != null && e.t.dst != null).map(({ t }) => pad(n2ip(t.dst), 16) + pad(n2ip(t.src), 16) + pad(t.up || /phase 2|transform/.test(t.why) ? 'QM_IDLE' : 'MM_NO_STATE', 15) + '1001    ' + (t.up || /phase 2|transform/.test(t.why) ? 'ACTIVE' : 'ACTIVE (deleted)')).join('\n'), { nofw: 1 });
S('crypto ipsec sa', x => tn(x).map(({ i, t }) => `interface: ${i.n}\n   current_peer ${t.dst != null ? n2ip(t.dst) : 'unknown'} port 500\n    #pkts encaps: ${i.enc || 0}, #pkts encrypt: ${i.enc || 0}\n    #pkts decaps: ${i.dec || 0}, #pkts decrypt: ${i.dec || 0}\n     Status: ${t.up ? 'ACTIVE(ACTIVE)' : 'DOWN'}`).join('\n') || 'No SAs found', { nofw: 1 }); S('crypto isakmp policy', x => Object.entries(x.d.crypto.pol).map(([n, p]) => `Protection suite of priority ${n}\n        encryption algorithm:   ${p.enc || 'des'}\n        hash algorithm:         ${p.hash || 'sha'}\n        authentication method:  ${p.auth || 'rsa-sig'}\n        Diffie-Hellman group:   #${p.grp || 1}`).join('\n'), { nofw: 1 });
S('conn', x => `${x.d.rt.conns.length} in use\n` + x.d.rt.conns.slice(-40).map(c => `${c.proto.toUpperCase()} ${c.fo} ${ap(c.d, c.dp)} ${c.fi} ${ap(c.s, c.sp)}, idle 0:00:01, packets ${c.pk}${c.proto === 'tcp' ? ', flags ' + c.fl : ''}`).join('\n'), { fw: 1 });
S('xlate', x => { const l = x.d.rt.conns.filter(c => c.nat); return `${l.length} in use\n` + l.map(c => c.gs !== c.s ? `${c.proto.toUpperCase()} PAT from ${c.fi}:${ap(c.s, c.sp)} to ${c.fo}:${ap(c.gs, c.gsp)} flags ri` : `${c.proto.toUpperCase()} NAT from ${c.fo}:${ap(c.d, c.dp)} to ${c.fi}:${ap(c.gd, c.gdp)} flags s`).join('\n'); }, { fw: 1 });
S('nat', x => x.d.nat.rules.map((r, k) => `${k + 1} (${r.from}) to (${r.to}) source ${r.t === 'dyn' ? `dynamic ${r.obj || 'any'} interface` : `static ${r.obj} ${r.igIf ? 'interface' : n2ip(r.ig)}${r.proto ? ` service ${r.proto} ${r.ilp} ${r.igp}` : ''}`}\n    translate_hits = ${r.hits || 0}`).join('\n'), { fw: 1 }); S('nameif', x => 'Interface                Name                     Security\n' + Object.values(x.d.ifs).filter(i => i.nameif).map(i => pad(i.n, 25) + pad(i.nameif, 25) + i.sec).join('\n'), { fw: 1 });

// ---------- Configuration courante, réutilisable telle quelle ----------
export function runCfg(net, d) {
  const o = [], b = l => o.push(l.filter(Boolean).join('\n')), m = (i, l) => `${n2ip(i)} ${maskStr(l)}`, F = fw(d);
  b([`hostname ${d.hostname}`]); if (d.secret) b([`enable secret 9 ${d.secret}`]); const us = Object.entries(d.users); if (us.length) b(us.map(([u, v]) => `username ${u} ${v.priv !== 1 ? `privilege ${v.priv} ` : ''}secret 9 ${v.h}`)); if (d.misc?.length) b(d.misc); if (sw(d)) { if (d.ipRouting) b(['ip routing']); if (d.stp.mode) b(['spanning-tree mode ' + d.stp.mode]); for (const [v, n] of Object.entries(d.vlans)) if (+v !== 1) b([`vlan ${v}`, ` name ${n}`]); const p = Object.entries(d.stp.prio); if (p.length) b(p.map(([v, q]) => `spanning-tree vlan ${v} priority ${q}`)); const f = Object.keys(d.stp.off); if (f.length) b(f.map(v => `no spanning-tree vlan ${v}`)); }
  if (d.dhcp.excl.length) b(d.dhcp.excl.map(e => `ip dhcp excluded-address ${n2ip(e.a)}${e.b !== e.a ? ' ' + n2ip(e.b) : ''}`)); for (const [n, p] of Object.entries(d.dhcp.pools)) b([`ip dhcp pool ${n}`, p.net != null && ` network ${m(p.net, p.len)}`, p.gw != null && ` default-router ${n2ip(p.gw)}`, p.dns?.length && ` dns-server ${p.dns.map(n2ip).join(' ')}`]);
  for (const [n, p] of Object.entries(d.crypto.pol)) b([`crypto isakmp policy ${n}`, p.enc && ` encryption ${p.enc}`, p.hash && ` hash ${p.hash}`, p.auth && ` authentication ${p.auth}`, p.grp && ` group ${p.grp}`]); for (const [a, k] of Object.entries(d.crypto.keys)) b([`crypto isakmp key ${k} address ${n2ip(+a)}`]);
  for (const [n, t] of Object.entries(d.crypto.ts)) b([`crypto ipsec transform-set ${n} ${t.t.join(' ')}`, t.mode && ` mode ${t.mode}`]); for (const [n, p] of Object.entries(d.crypto.prof)) b([`crypto ipsec profile ${n}`, p.ts && ` set transform-set ${p.ts}`]);
  for (const i of Object.values(d.ifs).sort((a, b) => (b.k === 'po') - (a.k === 'po'))) b([`interface ${i.n}`, i.desc && ` description ${i.desc}`, i.k === 'phys' && sw(d) && !i.sw && ' no switchport', i.k === 'sub' && i.vlan && (F ? ` vlan ${i.vlan}` : ` encapsulation dot1Q ${i.vlan}${i.native ? ' native' : ''}`), i.nameif && ` nameif ${i.nameif}`, i.nameif && ` security-level ${i.sec}`,
    i.sw && i.av !== 1 && ` switchport access vlan ${i.av}`, i.sw && i.nv !== 1 && ` switchport trunk native vlan ${i.nv}`, i.sw && i.allow && ` switchport trunk allowed vlan ${vlanStr(i.allow) || 'none'}`, i.sw && i.mode !== 'auto' && ` switchport mode ${i.mode === 'desirable' ? 'dynamic desirable' : i.mode}`,
    ...(i.ps ? [i.ps.max !== 1 && ` switchport port-security maximum ${i.ps.max}`, i.ps.viol !== 'shutdown' && ` switchport port-security violation ${i.ps.viol}`, i.ps.sticky && ' switchport port-security mac-address sticky', ...i.ps.macs.filter(e => e.k !== 'SecureDynamic').map(e => ` switchport port-security mac-address ${e.k === 'SecureSticky' ? 'sticky ' : ''}${macDot(e.m)}`), i.ps.on && ' switchport port-security'] : []),
    i.ip != null ? ` ip address ${m(i.ip, i.len)}` : !i.sw && i.k !== 'po' && ' no ip address', i.mtu && ` ip mtu ${i.mtu}`, i.helper && ` ip helper-address ${n2ip(i.helper)}`, i.ain && ` ip access-group ${i.ain} in`, i.aout && ` ip access-group ${i.aout} out`, i.nat && ` ip nat ${i.nat}`, i.bw && ` bandwidth ${i.bw}`, i.dl && ` delay ${i.dl}`, ...Object.entries(i.hsrp || {}).flatMap(([g, h]) => [h.ip != null && ` standby ${g} ip ${n2ip(h.ip)}`, h.prio != null && ` standby ${g} priority ${h.prio}`, h.pre && ` standby ${g} preempt`, ...Object.entries(h.track || {}).map(([n, v]) => ` standby ${g} track ${n} ${v}`)]), i.ocost != null && ` ip ospf cost ${i.ocost}`, i.oprio != null && ` ip ospf priority ${i.oprio}`, i.ohello != null && ` ip ospf hello-interval ${i.ohello}`, i.odead != null && ` ip ospf dead-interval ${i.odead}`, i.onet && ` ip ospf network ${i.onet}`, i.oarea != null && ` ip ospf ${Object.keys(d.ospf)[0]} area ${i.oarea}`,
    i.tsrc && ` tunnel source ${i.tsrc.ifn || n2ip(i.tsrc.ip)}`, i.tdst != null && ` tunnel destination ${n2ip(i.tdst)}`, i.tmode && ` tunnel mode ${i.tmode === 'ipsec' ? 'ipsec ipv4' : 'gre ip'}`, i.prot && ` tunnel protection ipsec profile ${i.prot}`, i.cost && ` spanning-tree cost ${i.cost}`, i.pprio != null && ` spanning-tree port-priority ${i.pprio}`, i.pf && ' spanning-tree portfast', i.bg && ' spanning-tree bpduguard enable', i.ch && ` channel-group ${i.ch.g} mode ${i.ch.m}`, i.shut ? ' shutdown' : ((d.kind === 'router' || F) && i.k === 'phys') || i.n === 'Vlan1' ? ' no shutdown' : '']);
  for (const [n, q] of Object.entries(d.ospf)) b([`router ospf ${n}`, q.rid != null && ` router-id ${n2ip(q.rid)}`, q.passiveDef && ' passive-interface default', ...Object.entries(q.passive).map(([i, v]) => ` ${v ? '' : 'no '}passive-interface ${i}`), ...Object.entries(q.redis).map(([s, r]) => ` redistribute ${s}${s === 'bgp' ? ' ' + (d.bgp?.as || 0) : s === 'eigrp' ? ' ' + r.as : ''} subnets${r.metric != null ? ' metric ' + r.metric : ''}${r.type ? ' metric-type ' + r.type : ''}`), ...q.nets.map(e => ` network ${n2ip(e.ip)} ${n2ip(e.wc)} area ${e.area}`), q.defOrig && ` default-information originate${q.defOrig.always ? ' always' : ''}${q.defOrig.metric != null ? ' metric ' + q.defOrig.metric : ''}`, q.ad && ` distance ${q.ad}`]);
  const EMS = m => m ? ` metric ${m.bw} ${m.dl} 255 1 1500` : '';
  for (const [n, q] of Object.entries(d.eigrp)) b([`router eigrp ${n}`, q.rid != null && ` eigrp router-id ${n2ip(q.rid)}`, q.defMet && ` default-metric ${EMS(q.defMet).slice(8)}`, q.passiveDef && ' passive-interface default', ...Object.entries(q.passive).map(([i, v]) => ` ${v ? '' : 'no '}passive-interface ${i}`), ...q.nets.map(e => ` network ${n2ip(e.ip)} ${n2ip(e.wc)}`), ...Object.entries(q.redis).map(([s, r]) => ` redistribute ${s}${r.id ? ' ' + r.id : ''}${EMS(r.metric)}`)]);
  if (d.bgp) b([`router bgp ${d.bgp.as}`, d.bgp.rid != null && ` bgp router-id ${n2ip(d.bgp.rid)}`, ...d.bgp.nets.map(e => ` network ${n2ip(e.net)} mask ${maskStr(e.len)}`), ...Object.entries(d.bgp.redis).map(([s, v]) => ` redistribute ${s}${s === 'ospf' || s === 'eigrp' ? ' ' + v : ''}`), ...Object.entries(d.bgp.neigh).flatMap(([k, n]) => { const p = ` neighbor ${n2ip(+k)} `; return [p + 'remote-as ' + n.as, n.desc && p + 'description ' + n.desc, n.multihop && p + 'ebgp-multihop ' + n.multihop, n.usrc && p + 'update-source ' + n.usrc, n.nhs && p + 'next-hop-self', n.rrc && p + 'route-reflector-client', n.w != null && p + 'weight ' + n.w, n.rmi && p + `route-map ${n.rmi} in`, n.rmo && p + `route-map ${n.rmo} out`, n.pli && p + `prefix-list ${n.pli} in`, n.plo && p + `prefix-list ${n.plo} out`, n.shut && p + 'shutdown']; })]);
  if (F) { for (const [n, e] of Object.entries(d.objs)) { const r = d.nat.rules.find(r => r.obj === n); b([`object network ${n}`, e.host != null ? ` host ${n2ip(e.host)}` : e.net != null && ` subnet ${m(e.net, e.len)}`, r && ` nat (${r.from},${r.to}) ${r.t === 'dyn' ? 'dynamic interface' : `static ${r.igIf ? 'interface' : n2ip(r.ig)}${r.proto ? ` service ${r.proto} ${r.ilp} ${r.igp}` : ''}`}`]); }
    for (const [n, a] of Object.entries(d.acls)) b(a.rules.map(r => `access-list ${n} extended ${ruleStr(r, 'ext', true)}`)); const g = Object.entries(d.agroups); if (g.length) b(g.map(([z, n]) => `access-group ${n} in interface ${z}`)); const n = d.nat.rules.filter(r => !r.obj); if (n.length) b(n.map(r => `nat (${r.from},${r.to}) source dynamic any interface`)); if (d.sameSec) b(['same-security-traffic permit inter-interface']); if (d.statics.length) b(d.statics.map(s => `route ${d.ifs[s.ifn]?.nameif || 'outside'} ${m(s.net, s.len)} ${n2ip(s.via)}${s.ad !== 1 ? ' ' + s.ad : ''}`)); }
  else { for (const [n, p] of Object.entries(d.nat.pools)) b([`ip nat pool ${n} ${n2ip(p.a)} ${n2ip(p.b)} netmask ${maskStr(p.len)}`]); if (d.nat.rules.length) b(d.nat.rules.map(r => r.t === 'dyn' ? `ip nat inside source list ${r.acl} ${r.pool ? 'pool ' + r.pool + (r.over ? ' overload' : '') : `interface ${r.ifn} overload`}` : `ip nat inside source static ${r.proto ? `${r.proto} ${n2ip(r.il)} ${r.ilp} ${r.igIf ? 'interface ' + r.igIf : n2ip(r.ig)} ${r.igp}` : `${n2ip(r.il)} ${n2ip(r.ig)}`}`));
    if (d.statics.length) b(d.statics.map(s => s.dg ? `ip default-gateway ${n2ip(s.via)}` : `ip route ${m(s.net, s.len)}${s.ifn ? ' ' + s.ifn : ''}${s.via != null ? ' ' + n2ip(s.via) : ''}${s.ad !== 1 ? ' ' + s.ad : ''}`)); for (const [n, a] of Object.entries(d.acls)) b([`ip access-list ${a.type === 'std' ? 'standard' : 'extended'} ${n}`, ...a.rules.map(r => ` ${r.remark ? '' : r.seq + ' '}${ruleStr(r, a.type)}`)]); }
  if (Object.keys(d.plists).length) b(Object.entries(d.plists).flatMap(([n, l]) => l.map(e => `ip prefix-list ${n} seq ${e.seq} ${plS(e)}`))); for (const [n, l] of Object.entries(d.rmaps)) for (const e of l) b([`route-map ${n} ${e.act} ${e.seq}`, ...rmS(e).flat().map(z => ' ' + z)]);
  if (d.http) b(['ip http server']); if (d.vty.transport !== 'none' || d.vty.acl || d.vty.pass || d.vty.login !== 'login') b(['line vty 0 4', d.vty.acl && ` access-class ${d.vty.acl} in`, d.vty.pass && ` password ${d.vty.pass}`, ` ${d.vty.login === 'none' ? 'no login' : d.vty.login === 'local' ? 'login local' : 'login'}`, ` transport input ${d.vty.transport}`]); return o.join('\n!\n') + '\n!';
}

// ---------- Exécution d'une ligne ----------
export const newSess = () => ({ mode: 'user', ifs: [], hist: [] });
const PR = { user: '>', priv: '#', config: '(config)#', if: '(config-if)#', vlan: '(config-vlan)#', ospf: '(config-router)#', bgp: '(config-router)#', 'acl-std': '(config-std-nacl)#', 'acl-ext': '(config-ext-nacl)#', dhcp: '(dhcp-config)#', line: '(config-line)#', isakmp: '(config-isakmp)#', ts: '(cfg-crypto-trans)#', prof: '(ipsec-profile)#', obj: '(config-network-object)#', eigrp: '(config-router)#', rmap: '(config-route-map)#' };
export const prompt = (d, s) => d.hostname + (s.mode === 'if' && s.ifs.length > 1 ? '(config-if-range)#' : s.mode === 'if' && /\./.test(s.ifs[0]) ? '(config-subif)#' : PR[s.mode]);
const fits = (r, d) => !(r.sw && !sw(d)) && !(r.fw && !fw(d)) && !(r.nofw && fw(d));
const views = {}; const view = d => views[d.kind] ??= Object.assign(new Grammar(), { r: G.r.filter(r => fits(r, d)) });
const toks = l => l.replace(/[(),]/g, c => ` ${c} `).trim().split(/\s+/);
const split = l => /^\s*(no\s+)?nat\s*\(/.test(l) ? toks(l) : l.trim().split(/\s+/);
const MODES = m => m === 'user' || m === 'priv' || m === 'config' ? [m] : [m, 'config'];
export function exec(net, d, s, line) {
  const raw = line.trim(); if (!raw || raw[0] === '!') return { out: '' }; let l = raw, pipe = null; const pm = /^(\S.*?)\s*\|\s*(i\w*|e\w*|b\w*|s\w*)\s+(.+)$/.exec(raw); if (pm && /^(do\s+)?sh/.test(raw)) { l = pm[1]; pipe = [pm[2][0], pm[3]]; }
  const g = view(d); let modes = MODES(s.mode), t = split(l), keep = null;
  if (modes.includes('config') && (t[0] === 'do' || (fw(d) && /^(show?|sh|ping?|pack[\w-]*)$/.test(t[0])))) { if (t[0] === 'do') t.shift(); keep = s.mode; modes = ['priv']; if (!t.length) return { out: '% Incomplete command.' }; }
  const no = t[0] === 'no' && modes[0] !== 'priv' && modes[0] !== 'user'; if (no) t.shift(); if (no && !t.length) return { out: '% Incomplete command.' };
  let r, best = -1, res; for (const m of modes) { r = g.match(m, t, no); if (r.hit) { res = r; break; } if (r.inc || r.amb != null) { res ??= r; } else best = Math.max(best, r.bad); if (r.inc && m === modes[0]) { const r2 = modes[1] && g.match(modes[1], t, no); if (r2?.hit) res = r2; break; } }
  if (!res?.hit) { if (res?.amb != null) return { out: `% Ambiguous command:  "${l}"`, err: 1 }; if (res?.inc) return { out: '% Incomplete command.', err: 1 }; let p = prompt(d, s).length + (no ? 3 : 0), k = l.replace(/^(no|do)\s+/, ''); let c = 0; for (let j = 0; j < best; j++) c = k.indexOf(' ', c) + 1; return { out: ' '.repeat(p + Math.max(0, c)) + "^\n% Invalid input detected at '^' marker.", err: 1 }; }
  const x = { net, d, s, a: { ...res.hit.a }, no, raw: l.replace(/^do\s+/, '') }; if (keep) s.mode = 'priv';
  let out = res.hit.r.f(x) || ''; if (keep) s.mode = keep;
  if (pipe) { const L = out.split('\n'), re = pipe[1].toLowerCase(), h = q => q.toLowerCase().includes(re); if (pipe[0] === 'i') out = L.filter(q => pipe[1].split('|').some(z => q.toLowerCase().includes(z.toLowerCase()))).join('\n'); else if (pipe[0] === 'e') out = L.filter(q => !h(q)).join('\n'); else if (pipe[0] === 'b') { const k = L.findIndex(h); out = k < 0 ? '' : L.slice(k).join('\n'); } else { let on = false; out = L.filter(q => { if (!/^[ !]/.test(q)) on = h(q); return on && q !== '!'; }).join('\n'); } }
  return { out, err: /^(%|ERROR|Command rejected)/.test(out) && !/Creating vlan/.test(out) ? 1 : 0 };
}
export function help(net, d, s, line) {
  const g = view(d), end = /\s$/.test(line) || !line; let t = line.trim() ? split(line) : [], modes = MODES(s.mode); if (t[0] === 'do' && t.length > (end ? 0 : 1)) { t.shift(); modes = ['priv']; }
  const no = t[0] === 'no' && t.length > (end ? 0 : 1); if (no) t.shift(); const part = end ? '' : t.pop() || '', o = new Map(); let cr = false, bad = true; for (const m of modes) { const r = g.next(m, t, part, no); if (r.o) { bad = bad && !r.o.size && !r.cr; r.o.forEach((v, k) => o.set(k, v)); cr ||= r.cr; } }
  return { words: [...o].filter(e => e[1]).map(e => e[0]).sort(), args: [...o].filter(e => !e[1]).map(e => e[0]), cr: cr && !part, bad, part };
}
// Applique une configuration complète ; renvoie les lignes refusées.
export function apply(net, d, txt) {
  const s = { ...newSess(), mode: 'config' }, bad = []; for (const l of txt.split('\n')) { if (!l.trim() || l.trim() === 'end') continue; if (s.mode === 'priv' || s.mode === 'user') s.mode = 'config'; const r = exec(net, d, s, l); if (r.err) bad.push(`${d.id}: ${l.trim()} -> ${r.out.trim().split('\n').at(-1)}`); } touch(net); return bad;
}
