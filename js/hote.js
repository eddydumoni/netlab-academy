// NetLab Academy. © 2026 Eddy Dumoni. Tous droits réservés. Voir LICENSE.
// Consoles des postes : shell Linux et invite Windows.
import { ip2n, n2ip, parseCidr, maskLen, maskStr, macColon, macDash, netOf, bcast, inNet, cidr } from './ip.js';
import { connecter } from './distant.js';
import { ping, trace, probe, begin, cp, touch, resolve, dhcp, listening, lookup, owns } from './moteur.js';

const pad = (s, n) => String(s).padEnd(n), lp = (s, n) => String(s).padStart(n);
const nic = d => Object.values(d.ifs)[0], up = (net, d, i) => !!cp(net).up[d.id + '|' + i.n];
const def = d => d.statics.find(s => !s.len);
export const setHost = (net, d, ip, len, gw, dns) => { const i = nic(d); i.ip = ip; i.len = len; i.dhcp = false; d.statics = d.statics.filter(s => s.len); if (gw != null) d.statics.push({ net: 0, len: 0, via: gw, ad: 1 }); if (dns) d.dns = dns; touch(net); };
const doDhcp = (net, d) => { const i = nic(d), r = dhcp(net, d, i.n); if (!r.err) { setHost(net, d, r.ip, r.len, r.gw, r.dns); i.dhcp = r.srv; } return r; };
const ERRN = { host: 'Destination Host Unreachable', net: 'Destination Net Unreachable', admin: 'Packet filtered', port: 'Destination Port Unreachable' };
const HTTP = b => b == null ? '' : b;

// ---------- Capture réseau ----------
const FL = { S: 'S', SA: 'S.', A: '.', PA: 'P.', FA: 'F.', RA: 'R.' };
export function capLine(fr, clock) {
  const s = (clock / 1000) % 86400, t = [s / 3600, (s / 60) % 60].map(v => String(Math.floor(v)).padStart(2, '0')).join(':') + ':' + (s % 60).toFixed(6).padStart(9, '0'), p = fr.p, v = fr.tag != null ? `vlan ${fr.tag}, ` : '';
  if (fr.et === 'arp') return `${t} ${v}ARP, ${p.op === 1 ? `Request who-has ${n2ip(p.tip)} tell ${n2ip(p.sip)}, length 28` : `Reply ${n2ip(p.sip)} is-at ${macColon(p.smac)}, length 28`}`;
  const a = (i, q) => n2ip(i) + (q != null ? '.' + q : ''), h = `${t} ${v}IP `;
  if (p.proto === 'icmp') return h + `${n2ip(p.src)} > ${n2ip(p.dst)}: ICMP ` + (p.orig ? p.type === 'ttl' ? 'time exceeded in-transit, length 36' : `${n2ip(p.orig.dst)} ${p.code === 'port' ? 'udp port ' + p.orig.dport : p.code === 'admin' ? 'admin prohibited' : p.code} unreachable, length 36` : `echo ${p.type === 'echo' ? 'request' : 'reply'}, id ${p.sport ?? p.dport}, seq 1, length 64`);
  if (p.proto === 'tcp') return h + `${a(p.src, p.sport)} > ${a(p.dst, p.dport)}: Flags [${FL[p.fl]}], length ${p.req || p.body ? 120 : 0}`;
  if (p.proto === 'udp') return h + `${a(p.src, p.sport)} > ${a(p.dst, p.dport)}: ${p.qname ? (p.ans !== undefined ? `1 A ${p.ans == null ? 'NXDomain' : n2ip(p.ans)}` : `1+ A? ${p.qname}.`) + ' (' + (28 + p.qname.length) + ')' : 'UDP, length 32'}`;
  return h + `${n2ip(p.src)} > ${n2ip(p.dst)}: ${p.proto.toUpperCase()}, length 132`;
}
export function capFilter(args) { // sous-ensemble utile de la syntaxe de tcpdump
  const w = args.slice(), T = []; let m;
  while (w.length) { const x = w.shift(); if (x === 'and') continue; if (['icmp', 'tcp', 'udp', 'arp'].includes(x)) T.push(f => f.et === 'arp' ? x === 'arp' : f.p.proto === x); else if (x === 'port') { const p = +w.shift(); T.push(f => f.et !== 'arp' && (f.p.sport === p || f.p.dport === p) && f.p.proto !== 'icmp'); } else if (x === 'host' || x === 'src' || x === 'dst') { if (w[0] === 'host') w.shift(); const a = ip2n(w.shift()); if (a == null) return null; T.push(f => { const s = f.et === 'arp' ? f.p.sip : f.p.src, d = f.et === 'arp' ? f.p.tip : f.p.dst; return x === 'src' ? s === a : x === 'dst' ? d === a : s === a || d === a; }); } else return null; }
  return f => T.every(t => t(f));
}

// ---------- Linux ----------
const LH = `Commandes disponibles :
  ip addr | ip addr add 192.168.1.10/24 dev eth0 | ip addr del …
  ip route | ip route add default via 192.168.1.1 | ip route del …
  ip link set eth0 up|down        ip neigh
  ping [-c 4] hôte                traceroute hôte
  ss -tulnp                       arp -n
  nslookup nom [serveur]          dig nom
  tcpdump -i eth0 [icmp|tcp|port 80]
  curl http://hôte                nc -zv hôte port
  dhclient eth0                   echo "nameserver 10.0.0.53" > /etc/resolv.conf
  ssh admin@hôte                  telnet hôte
  systemctl status|start|stop nginx
  cat /etc/resolv.conf  hostname  history  clear
Le mot de passe SSH des serveurs simulés est : lab`;
function linux(net, d, s, l) {
  const t = (l.match(/"[^"]*"|'[^']*'|\S+/g) || []).map(w => w.replace(/^["']|["']$/g, '')); if (t[0] === 'sudo') t.shift(); const c = t.shift(), i = nic(d);
  const flag = (f, v = true) => { const k = t.indexOf(f); if (k < 0) return null; return t.splice(k, v ? 2 : 1)[v ? 1 : 0]; };
  const host = (h, w) => { const r = resolve(net, d, h); return r.ip != null ? r.ip : { e: `${w}: ${h}: ${r.err === 'nx' ? 'Name or service not known' : 'Temporary failure in name resolution'}` }; };
  const pre = (w, L, n = 1) => w && L.filter(x => x.startsWith(w)).length === 1 ? L.find(x => x.startsWith(w)) : w;
  switch (c) {
    case 'help': return LH;
    case 'hostname': return d.hostname; case 'whoami': return 'root'; case 'uname': return 'Linux ' + d.hostname + ' 6.12 x86_64 GNU/Linux'; case 'date': return new Date().toString().replace(/ \(.*/, '');
    case 'ip': {
      while (/^-/.test(t[0] || '')) t.shift(); const o = pre(t.shift(), ['addr', 'address', 'route', 'link', 'neighbour'].filter(x => x !== 'address')), a = pre(t.shift() || 'show', ['show', 'add', 'del', 'delete', 'set', 'flush', 'replace', 'get', 'list'].filter(x => x !== 'delete')), st = up(net, d, i);
      const lk = (n, x) => `${n}: ${x.n}: <BROADCAST,MULTICAST${i.shut ? '' : ',UP'}${st ? ',LOWER_UP' : i.shut ? '' : ',NO-CARRIER'}> mtu 1500 qdisc fq_codel state ${st ? 'UP' : 'DOWN'}\n    link/ether ${macColon(x.mac)} brd ff:ff:ff:ff:ff:ff`;
      if (o === 'addr' || o === 'address') {
        if (a === 'show' || a === 'list') return `1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN\n    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n    inet 127.0.0.1/8 scope host lo\n` + lk(2, i) + (i.ip != null ? `\n    inet ${cidr(i.ip, i.len)} brd ${n2ip(bcast(i.ip, i.len))} scope global ${i.dhcp ? 'dynamic ' : ''}${i.n}` : '');
        if (a === 'flush') { i.ip = i.len = null; d.statics = []; touch(net); return ''; }
        const p = parseCidr(t[0]?.includes('/') ? t[0] : t[0] + '/32'), dv = t[t.indexOf('dev') + 1]; if (!p) return `Error: any valid prefix is expected rather than "${t[0] ?? ''}".`; if (!t.includes('dev')) return 'Not enough information: "dev" argument is required.'; if (dv !== i.n) return `Cannot find device "${dv}"`;
        if (a === 'del') { if (i.ip !== p.ip) return 'Error: ipv4: Address not found.'; i.ip = i.len = null; d.statics = d.statics.filter(r => !r.via); touch(net); return ''; }
        if (a === 'add' || a === 'replace') { if (a === 'add' && i.ip === p.ip) return 'Error: ipv4: Address already assigned.'; if (a === 'add' && i.ip != null) return `Le simulateur gère une adresse par carte. Supprimez d'abord l'actuelle : ip addr del ${cidr(i.ip, i.len)} dev ${i.n}`; i.ip = p.ip; i.len = p.len; i.dhcp = false; touch(net); return ''; }
      }
      if (o === 'link') { if (a === 'show' || a === 'list') return '1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 state UNKNOWN\n' + lk(2, i); if (a === 'set') { const n = t[0] === 'dev' ? t[1] : t[0], v = t.at(-1); if (n !== i.n) return `Cannot find device "${n}"`; if (v !== 'up' && v !== 'down') return 'Error: argument must be "up" or "down".'; i.shut = v === 'down'; if (i.shut) d.statics = []; touch(net); return ''; } }
      if (o === 'neighbour') return Object.entries(d.rt.arp).map(([k, e]) => `${n2ip(+k)} dev ${e.i} lladdr ${macColon(e.m)} REACHABLE`).join('\n');
      if (o === 'route') {
        if (a === 'show' || a === 'list') { cp(net); return (net.cp.rib[d.id] || []).map(r => r.src === 'C' ? `${cidr(r.net, r.len)} dev ${i.n} proto kernel scope link src ${n2ip(i.ip)}` : `${r.len ? cidr(r.net, r.len) : 'default'} via ${n2ip(r.nh[0].gw)} dev ${i.n}`).join('\n'); }
        if (a === 'get') { cp(net); const g = ip2n(t[0]), r = g != null && lookup(net, d, g); return r ? `${n2ip(g)}${r.gw ? ' via ' + n2ip(r.gw) : ''} dev ${r.ifn} src ${n2ip(i.ip)}` : 'RTNETLINK answers: Network is unreachable'; }
        const p = t[0] === 'default' ? { ip: 0, len: 0 } : parseCidr(t[0]?.includes('/') ? t[0] : t[0] + '/32'), v = t.includes('via') ? ip2n(t[t.indexOf('via') + 1]) : null; if (!p) return `Error: any valid prefix is expected rather than "${t[0] ?? ''}".`;
        if (netOf(p.ip, p.len) !== p.ip) return 'Error: Invalid prefix for given prefix length.'; const ex = d.statics.find(r => r.net === p.ip && r.len === p.len);
        if (a === 'del') { if (!ex) return 'RTNETLINK answers: No such process'; d.statics = d.statics.filter(r => r !== ex); touch(net); return ''; }
        if (a === 'add' || a === 'replace') { if (v == null) return 'Error: Nexthop has invalid gateway.'; if (i.ip == null || i.shut || !inNet(v, i.ip, i.len)) return 'Error: Nexthop has invalid gateway.'; if (ex && a === 'add') return 'RTNETLINK answers: File exists'; d.statics = d.statics.filter(r => r !== ex); d.statics.push({ net: p.ip, len: p.len, via: v, ad: 1 }); touch(net); return ''; }
      }
      return 'Usage: ip { addr | route | link | neigh } { show | add | del }';
    }
    case 'ping': { const n = Math.min(20, +(flag('-c') || 4)); flag('-n', 0); flag('-4', 0); const h = t[0]; if (!h) return 'ping: usage error: Destination address required'; const a = host(h, 'ping'); if (a.e) return a.e; if (!lookup(net, d, (cp(net), a)) && !owns(d, a)) return 'ping: connect: Network is unreachable'; const r = Array.from({ length: n }, () => ping(net, d, a)), ok = r.filter(e => e.k === 'reply'); let o = `PING ${h} (${n2ip(a)}) 56(84) bytes of data.\n`; r.forEach((e, k) => { if (e.k === 'reply') o += `64 bytes from ${n2ip(e.from)}: icmp_seq=${k + 1} ttl=${e.ttl} time=${e.t.toFixed(2)} ms\n`; else if (e.k !== 'timeout') o += `From ${n2ip(e.from ?? i.ip)} icmp_seq=${k + 1} ${e.k === 'ttl' ? 'Time to live exceeded' : ERRN[e.code]}\n`; }); const ts = ok.map(e => e.t), er = r.filter(e => e.k !== 'reply' && e.k !== 'timeout').length; return o + `\n--- ${h} ping statistics ---\n${n} packets transmitted, ${ok.length} received, ${er ? `+${er} errors, ` : ''}${Math.round(100 - ok.length * 100 / n)}% packet loss, time ${(n - 1) * 1000}ms` + (ts.length ? `\nrtt min/avg/max/mdev = ${Math.min(...ts).toFixed(3)}/${(ts.reduce((x, y) => x + y) / ts.length).toFixed(3)}/${Math.max(...ts).toFixed(3)}/0.010 ms` : ''); }
    case 'traceroute': case 'tracepath': { const ic = flag('-I', 0); flag('-n', 0); const h = t[0]; if (!h) return 'Usage: traceroute host'; const a = host(h, 'traceroute'); if (a.e) return a.e; if (!lookup(net, d, (cp(net), a))) return 'connect: Network is unreachable'; return `traceroute to ${h} (${n2ip(a)}), 30 hops max, 60 byte packets\n` + trace(net, d, a, { proto: ic ? 'icmp' : 'udp' }).map(h => lp(h.ttl, 2) + '  ' + (h.r.k === 'timeout' ? '* * *' : n2ip(h.r.from) + '  ' + h.ts.map(x => x == null ? '*' : x.toFixed(3) + ' ms').join('  ') + ({ host: ' !H', net: ' !N', admin: ' !X' }[h.r.k === 'unreach' && h.r.code] || ''))).join('\n'); }
    case 'ss': case 'netstat': return 'Netid State   Recv-Q  Send-Q   Local Address:Port    Peer Address:Port  Process\n' + listening(d).map((s, k) => pad(s.proto, 6) + pad(s.proto === 'tcp' ? 'LISTEN' : 'UNCONN', 8) + lp(0, 6) + lp(s.proto === 'tcp' ? 128 : 0, 8) + '   ' + pad('0.0.0.0:' + s.port, 21) + ' ' + pad('0.0.0.0:*', 18) + ` users:(("${{ ssh: 'sshd', http: 'nginx', https: 'nginx', dns: 'named', syslog: 'rsyslogd', mysql: 'mysqld' }[s.name] || s.name}",pid=${612 + k * 37},fd=3))`).join('\n');
    case 'arp': return 'Address                  HWtype  HWaddress           Flags Mask            Iface\n' + Object.entries(d.rt.arp).map(([k, e]) => pad(n2ip(+k), 25) + 'ether   ' + pad(macColon(e.m), 20) + 'C                     ' + e.i).join('\n');
    case 'nslookup': case 'dig': case 'host': { const n = t.find(w => !/^[@+-]/.test(w)), sv = t[0]?.[0] === '@' ? ip2n(t[0].slice(1)) : c === 'nslookup' && t[1] ? ip2n(t[1]) : undefined; if (!n) return `Usage: ${c} nom [serveur]`; const r = resolve(net, d, n, sv ?? undefined); if (r.err === 'noserver') return ';; communications error: no servers could be reached (aucun serveur dans /etc/resolv.conf)'; if (r.err === 'timeout') return `;; communications error to ${n2ip(r.server)}#53: timed out\n;; no servers could be reached`; if (c === 'dig') return `;; ->>HEADER<<- opcode: QUERY, status: ${r.err ? 'NXDOMAIN' : 'NOERROR'}\n;; QUESTION SECTION:\n;${n}.\t\tIN\tA\n${r.err ? '' : `\n;; ANSWER SECTION:\n${n}.\t3600\tIN\tA\t${n2ip(r.ip)}\n`}\n;; SERVER: ${n2ip(r.server ?? 0)}#53`; return `Server:\t\t${n2ip(r.server ?? 0)}\nAddress:\t${n2ip(r.server ?? 0)}#53\n\n` + (r.err ? `** server can't find ${n}: NXDOMAIN` : `Name:\t${n}\nAddress: ${n2ip(r.ip)}`); }
    case 'tcpdump': { const f = flag('-i') || i.n, n = +(flag('-c') || 0); while (/^-/.test(t[0] || '')) t.shift(); if (s.vty) return 'tcpdump : ouvrez la console de cette machine depuis la topologie pour lancer une capture.'; if (f !== i.n && f !== 'any') return `tcpdump: ${f}: No such device exists`; const k = capFilter(t); if (!k) return "tcpdump: can't parse filter expression: syntax error"; return { out: `tcpdump: verbose output suppressed, use -v[v]... for full protocol decode\nlistening on ${i.n}, link-type EN10MB (Ethernet), snapshot length 262144 bytes`, cap: { filter: k, max: n } }; }
    case 'curl': case 'wget': { while (/^-/.test(t[0] || '')) t.shift(); const m = /^(?:(https?):\/\/)?([^/:]+)(?::(\d+))?/.exec(t[0] || ''); if (!m) return 'curl: try \'curl --help\' for more information'; const a = resolve(net, d, m[2]); if (a.ip == null) return `curl: (6) Could not resolve host: ${m[2]}`; const p = +(m[3] || (m[1] === 'https' ? 443 : 80)), r = probe(net, d, { proto: 'tcp', dst: a.ip, dport: p, req: 'GET /' }); return r[0]?.k === 'open' ? HTTP(r.find(e => e.k === 'body')?.body) || 'curl: (52) Empty reply from server' : r[0]?.k === 'refused' ? `curl: (7) Failed to connect to ${m[2]} port ${p}: Connection refused` : r[0]?.k === 'unreach' ? `curl: (7) Failed to connect to ${m[2]} port ${p}: ${r[0].code === 'admin' ? 'No route to host (filtré)' : 'No route to host'}` : `curl: (28) Failed to connect to ${m[2]} port ${p}: Connection timed out`; }
    case 'ssh': case 'telnet': {
      let u = flag('-l'); const w = t.filter(z => !/^-/.test(z)), m = /^(?:(.*)@)?(.+)$/.exec(w[0] || ''), q = +(flag('-p') || w[1] || (c === 'ssh' ? 22 : 23)); if (!m) return c === 'ssh' ? 'usage: ssh [-l utilisateur] [utilisateur@]hôte' : 'usage: telnet hôte [port]';
      const a = host(m[2], c); if (a.e) return a.e; const r = connecter(net, d, s, { dst: a, port: q, user: u || m[1] || 'root', ssh: c === 'ssh' }); if (!r.ko) return r.out;
      return `${c}: connect to host ${m[2]} port ${q}: ${r.ko.k === 'refused' ? 'Connection refused' : r.ko.k === 'unreach' ? 'No route to host' : 'Connection timed out'}`;
    }
    case 'systemctl': {
      const [a, n0] = t, n = (n0 || '').replace(/\.service$/, ''), U = { nginx: ['http', 'https'], apache2: ['http', 'https'], named: ['dns'], bind9: ['dns'], sshd: ['ssh'], ssh: ['ssh'], mysql: ['mysql'], rsyslog: ['syslog'], postfix: ['smtp'] }, L = d.services.filter(z => (U[n] || [n]).includes(z.name));
      if (!['status', 'start', 'stop', 'restart'].includes(a) || !n) return 'Utilisation : systemctl status|start|stop|restart SERVICE\nServices : ' + (d.services.map(z => ({ http: 'nginx', https: 'nginx', dns: 'named', ssh: 'sshd', smtp: 'postfix' }[z.name] || z.name)).filter((z, k, l) => l.indexOf(z) === k).join(', ') || 'aucun'); if (!L.length) return `Unit ${n}.service could not be found.`;
      if (a === 'status') return `${L[0].off ? '○' : '●'} ${n}.service\n     Loaded: loaded (/lib/systemd/system/${n}.service; enabled)\n     Active: ${L[0].off ? 'inactive (dead)' : 'active (running)'}`; for (const z of L) z.off = a === 'stop'; return '';
    }
    case 'nc': { const a0 = t.filter(w => !/^-/.test(w)).map(w => w.replace(/^.*@/, '')), p = +(a0[1] || { ssh: 22, telnet: 23 }[c]); if (!a0[0] || !p) return 'usage: nc -zv hôte port'; const a = host(a0[0], c); if (a.e) return a.e; const r = probe(net, d, { proto: 'tcp', dst: a, dport: p })[0]; return !r || r.k === 'timeout' ? `${c}: connect to ${a0[0]} port ${p} (tcp) failed: Connection timed out` : r.k === 'open' ? `Connection to ${a0[0]} ${p} port [tcp/${{ 22: 'ssh', 80: 'http', 443: 'https', 23: 'telnet' }[p] || '*'}] succeeded!` : `${c}: connect to ${a0[0]} port ${p} (tcp) failed: ${r.k === 'refused' ? 'Connection refused' : 'No route to host'}`; }
    case 'dhclient': { const r = doDhcp(net, d); return r.err ? `No DHCPOFFERS received. (${r.err})` : `DHCPDISCOVER on ${i.n} to 255.255.255.255 port 67\nDHCPOFFER of ${n2ip(r.ip)} from ${n2ip(r.srv)}\nDHCPREQUEST for ${n2ip(r.ip)} on ${i.n}\nDHCPACK of ${n2ip(r.ip)} from ${n2ip(r.srv)}\nbound to ${n2ip(r.ip)}`; }
    case 'cat': if (t[0] === '/etc/resolv.conf') return d.dns.map(a => 'nameserver ' + n2ip(a)).join('\n'); return `cat: ${t[0] ?? ''}: No such file or directory`;
    case 'echo': { const m = /nameserver\s+(\S+?)["']?\s*(>>?)\s*\/etc\/resolv\.conf/.exec(l); if (m) { const a = ip2n(m[1]); if (a == null) return 'Adresse invalide'; d.dns = m[2] === '>' ? [a] : [...d.dns, a]; return ''; } return t.join(' '); }
    default: return `-bash: ${c}: command not found (tapez « help »)`;
  }
}

// ---------- Windows ----------
const WH = `Commandes disponibles :
  ipconfig [/all | /renew | /release | /flushdns]
  ping hôte            tracert hôte        nslookup nom [serveur]
  arp -a               route print         netstat -ano
  route add 10.0.0.0 mask 255.0.0.0 192.168.1.1
  netsh interface ip set address "Ethernet0" static IP MASQUE PASSERELLE
  netsh interface ip set address "Ethernet0" dhcp
  netsh interface ip set dns "Ethernet0" static IP
  Test-NetConnection hôte -Port 80
  ssh admin@hôte
  hostname   cls`;
function windows(net, d, s, l) {
  const t = (l.match(/"[^"]*"|\S+/g) || []).map(w => w.replace(/"/g, '')), c = t.shift().toLowerCase(), i = nic(d), gw = def(d)?.via, st = up(net, d, i);
  const bad = h => `Ping request could not find host ${h}. Please check the name and try again.`;
  switch (c) {
    case 'help': case '?': return WH; case 'hostname': return d.hostname;
    case 'ipconfig': {
      const f = (t[0] || '').toLowerCase(); if (f === '/flushdns') return '\nWindows IP Configuration\n\nSuccessfully flushed the DNS Resolver Cache.'; if (f === '/release') { i.ip = i.len = null; d.statics = d.statics.filter(r => r.len); touch(net); } let e = ''; if (f === '/renew') { const r = doDhcp(net, d); if (r.err) return `\nWindows IP Configuration\n\nAn error occurred while renewing interface ${i.n} : unable to contact your DHCP server. Request has timed out.`; }
      const g = def(d)?.via, L = (k, v) => `   ${(k + ' ').padEnd(36, '. ').slice(0, 36)}: ${v}\n`; let o = '\nWindows IP Configuration\n\n'; if (f === '/all') o += L('Host Name', d.hostname) + L('Node Type', 'Hybrid') + L('IP Routing Enabled', 'No') + '\n'; o += `\nEthernet adapter ${i.n}:\n\n`; if (!up(net, d, i)) return o + L('Media State', 'Media disconnected');
      o += L('Connection-specific DNS Suffix', ''); if (f === '/all') o += L('Description', 'Intel(R) 82574L Gigabit Network Connection') + L('Physical Address', macDash(i.mac)) + L('DHCP Enabled', i.dhcp ? 'Yes' : 'No'); if (i.ip != null) o += L('IPv4 Address', n2ip(i.ip)) + L('Subnet Mask', maskStr(i.len)); o += L('Default Gateway', g != null ? n2ip(g) : ''); if (f === '/all') { if (i.dhcp) o += L('DHCP Server', n2ip(i.dhcp)); if (d.dns.length) o += L('DNS Servers', d.dns.map(n2ip).join('\n' + ' '.repeat(39))); } return o;
    }
    case 'ping': { let n = 4; const k = t.findIndex(w => /^-n$/i.test(w)); if (k >= 0) n = Math.min(20, +t.splice(k, 2)[1] || 4); const h = t[0]; if (!h) return 'Usage: ping [-n count] target_name'; const x = resolve(net, d, h); if (x.ip == null) return bad(h); const a = x.ip, r = Array.from({ length: n }, () => ping(net, d, a)); let o = `\nPinging ${h}${h === n2ip(a) ? '' : ` [${n2ip(a)}]`} with 32 bytes of data:\n`; for (const e of r) o += e.k === 'reply' ? `Reply from ${n2ip(e.from)}: bytes=32 time${e.t < 1 ? '<1' : '=' + Math.round(e.t)}ms TTL=${e.ttl}\n` : e.k === 'timeout' ? 'Request timed out.\n' : e.code === 'noroute' ? 'PING: transmit failed. General failure.\n' : `Reply from ${n2ip(e.from ?? i.ip)}: ${e.k === 'ttl' ? 'TTL expired in transit.' : e.code === 'net' ? 'Destination net unreachable.' : 'Destination host unreachable.'}\n`; const ok = r.filter(e => e.k === 'reply'), rc = r.filter(e => e.k !== 'timeout' && e.code !== 'noroute').length; o += `\nPing statistics for ${n2ip(a)}:\n    Packets: Sent = ${n}, Received = ${rc}, Lost = ${n - rc} (${Math.round((n - rc) * 100 / n)}% loss)`; if (ok.length) { const ts = ok.map(e => Math.round(e.t)); o += `,\nApproximate round trip times in milli-seconds:\n    Minimum = ${Math.min(...ts)}ms, Maximum = ${Math.max(...ts)}ms, Average = ${Math.round(ts.reduce((p, q) => p + q) / ts.length)}ms`; } return o; }
    case 'tracert': { const h = t.filter(w => !/^-/.test(w))[0]; if (!h) return 'Usage: tracert target_name'; const x = resolve(net, d, h); if (x.ip == null) return `Unable to resolve target system name ${h}.`; const r = trace(net, d, x.ip, { proto: 'icmp' }); return `\nTracing route to ${n2ip(x.ip)} over a maximum of 30 hops\n\n` + r.map(e => lp(e.ttl, 3) + ' ' + (e.r.k === 'timeout' ? '    *        *        *     Request timed out.' : e.ts.map(v => v == null ? '    *   ' : lp(v < 1 ? '<1' : Math.round(v), 5) + ' ms').join(' ') + '  ' + (e.r.k === 'unreach' ? `${n2ip(e.r.from ?? i.ip ?? 0)}  reports: Destination ${e.r.code === 'net' ? 'net' : 'host'} unreachable.` : n2ip(e.r.from)))).join('\n') + '\n\nTrace complete.'; }
    case 'nslookup': { const n = t[0]; if (!n) return 'Usage: nslookup nom [serveur]'; const r = resolve(net, d, n, t[1] ? ip2n(t[1]) : undefined); if (r.err === 'noserver') return '*** Default servers are not available'; if (r.err === 'timeout') return `DNS request timed out.\n    timeout was 2 seconds.\nServer:  UnKnown\nAddress:  ${n2ip(r.server)}\n\n*** Request to UnKnown timed-out`; return `Server:  UnKnown\nAddress:  ${n2ip(r.server ?? 0)}\n\n` + (r.err ? `*** UnKnown can't find ${n}: Non-existent domain` : `Name:    ${n}\nAddress:  ${n2ip(r.ip)}`); }
    case 'arp': return `\nInterface: ${n2ip(i.ip ?? 0)} --- 0x4\n  Internet Address      Physical Address      Type\n` + Object.entries(d.rt.arp).map(([k, e]) => '  ' + pad(n2ip(+k), 22) + pad(macDash(e.m).toLowerCase(), 22) + 'dynamic').join('\n') + (i.ip != null ? `\n  ${pad(n2ip(bcast(i.ip, i.len)), 22)}${pad('ff-ff-ff-ff-ff-ff', 22)}static` : '');
    case 'route': {
      const o = (t[0] || '').toLowerCase(); if (o === 'print') { cp(net); return `===========================================================================\nInterface List\n  4...${macDash(i.mac).toLowerCase().replace(/-/g, ' ')} ......Intel(R) 82574L Gigabit Network Connection\n===========================================================================\n\nIPv4 Route Table\n===========================================================================\nActive Routes:\nNetwork Destination        Netmask          Gateway       Interface  Metric\n` + (net.cp.rib[d.id] || []).map(r => lp(n2ip(r.net), 17) + lp(maskStr(r.len), 17) + lp(r.nh[0].gw != null ? n2ip(r.nh[0].gw) : 'On-link', 17) + lp(n2ip(i.ip), 17) + lp(281, 7)).join('\n') + '\n==========================================================================='; }
      if (o === '-p') t.shift(); const a = (t[0] || '').toLowerCase(), n = ip2n(t[1]), k = t.findIndex(w => /^mask$/i.test(w)), m = k > 0 ? maskLen(t[k + 1]) : 32, g = ip2n(t[k > 0 ? k + 2 : 2]); if (a === 'delete' && n != null) { const z = d.statics.length; d.statics = d.statics.filter(r => r.net !== n); touch(net); return z === d.statics.length ? 'The route deletion failed: Element not found.' : ' OK!'; } if (a !== 'add' || n == null || m == null || g == null) return 'Usage: route [-p] add RÉSEAU mask MASQUE PASSERELLE'; if (i.ip == null || !inNet(g, i.ip, i.len)) return 'The route addition failed: Either the interface index is wrong or the gateway does not lie on the same network as the interface.'; d.statics.push({ net: netOf(n, m), len: m, via: g, ad: 1 }); touch(net); return ' OK!';
    }
    case 'netstat': return '\nActive Connections\n\n  Proto  Local Address          Foreign Address        State           PID\n' + [{ proto: 'tcp', port: 135 }, { proto: 'tcp', port: 445 }, ...listening(d)].map((s, k) => `  ${pad(s.proto.toUpperCase(), 7)}${pad('0.0.0.0:' + s.port, 23)}${pad(s.proto === 'tcp' ? '0.0.0.0:0' : '*:*', 23)}${pad(s.proto === 'tcp' ? 'LISTENING' : '', 16)}${k === 1 ? 4 : 900 + k * 128}`).join('\n');
    case 'netsh': { const j = t.map(w => w.toLowerCase()), si = j.findIndex(w => w === 'static' || w === 'dhcp'); if (!/^int/.test(j[0] || '') || si < 0) return 'Syntaxe : netsh interface ip set address "Ethernet0" static IP MASQUE PASSERELLE'; if (!t.slice(0, si).some(w => w.replace(/^name=/i, '') === i.n)) return 'The filename, directory name, or volume label syntax is incorrect.  (carte inconnue)'; const dn = j.includes('dns') || j.includes('dnsservers'); if (j[si] === 'dhcp') { const r = doDhcp(net, d); return r.err ? 'Aucun serveur DHCP n\'a répondu.' : ''; } const a = ip2n(t[si + 1]); if (a == null) return 'Invalid address.'; if (dn) { d.dns = [a]; return ''; } const m = maskLen(t[si + 2]), g = t[si + 3] ? ip2n(t[si + 3]) : null; if (m == null || (t[si + 3] && g == null)) return 'Invalid mask or gateway parameter.'; setHost(net, d, a, m, g); return ''; }
    case 'ssh': { const m = /^(?:(.*)@)?(.+)$/.exec(t.filter(z => !/^-/.test(z)).at(-1) || ''); if (!m) return 'usage: ssh utilisateur@hôte'; const x = resolve(net, d, m[2]); if (x.ip == null) return `ssh: Could not resolve hostname ${m[2]}`; const r = connecter(net, d, s, { dst: x.ip, port: 22, user: m[1] || 'admin', ssh: true }); return r.ko ? `ssh: connect to host ${m[2]} port 22: ${r.ko.k === 'refused' ? 'Connection refused' : 'Connection timed out'}` : r.out; }
    case 'test-netconnection': case 'tnc': { const k = t.findIndex(w => /^-port$/i.test(w)), p = k >= 0 ? +t.splice(k, 2)[1] : null, h = t.filter(w => !/^-/.test(w))[0]; if (!h) return 'Usage: Test-NetConnection hôte -Port 80'; const x = resolve(net, d, h); if (x.ip == null) return `WARNING: Name resolution of ${h} failed`; const L = (a, b) => pad(a, 25) + ': ' + b + '\n'; let o = '\n' + L('ComputerName', h) + L('RemoteAddress', n2ip(x.ip)); if (p) { const r = probe(net, d, { proto: 'tcp', dst: x.ip, dport: p })[0]; o += L('RemotePort', p) + L('SourceAddress', n2ip(i.ip ?? 0)) + L('TcpTestSucceeded', r?.k === 'open' ? 'True' : 'False'); } else o += L('PingSucceeded', ping(net, d, x.ip).k === 'reply' ? 'True' : 'False'); return o; }
    default: return `'${c}' is not recognized as an internal or external command,\noperable program or batch file.  (tapez « help »)`;
  }
}
export const hostPrompt = d => d.kind === 'windows' ? 'C:\\Users\\admin>' : `root@${d.hostname}:~# `;
export function hostExec(net, d, s, line) { const l = line.trim(); if (!l || l[0] === '#') return { out: '' }; if (l === 'history') return { out: s.hist.join('\n') }; const r = (d.kind === 'windows' ? windows : linux)(net, d, s, l); return typeof r === 'string' ? { out: r } : r; }
export const HOSTW = { linux: ['ip addr', 'ip route', 'ip link', 'ip neigh', 'ping', 'traceroute', 'ss -tulnp', 'arp -n', 'nslookup', 'dig', 'tcpdump -i eth0', 'curl http://', 'nc -zv', 'ssh', 'telnet', 'systemctl status', 'dhclient eth0', 'cat /etc/resolv.conf', 'help', 'hostname', 'history', 'clear'], windows: ['ipconfig', 'ipconfig /all', 'ipconfig /renew', 'ping', 'tracert', 'nslookup', 'arp -a', 'ssh', 'route print', 'route add', 'netstat -ano', 'netsh interface ip set address "Ethernet0" static', 'Test-NetConnection', 'help', 'hostname', 'cls'] };
