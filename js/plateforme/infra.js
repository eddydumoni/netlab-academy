// NetLab Academy. © 2026 Eddy Dumoni. Tous droits réservés. Voir LICENSE.
// Réseau d'entreprise commun au NOC, au SOC et à l'automatisation : un siège, une DMZ et une agence.
// Il tourne dans le même moteur que les laboratoires.
import { build } from '../scenarios.js'; import { load, save, cp, touch } from '../moteur.js'; import { journal } from '../journal.js';

const M24 = '255.255.255.0', M30 = '255.255.255.252';
const port = (i, ip, m = M24) => `interface g${i}\nip address ${ip} ${m}\nno shutdown`;
const acces = (i, v) => `interface g${i}\nswitchport mode access\nswitchport access vlan ${v}\nspanning-tree portfast`;
const linux = (ip, gw) => `ip addr add ${ip} dev eth0\nip route add default via ${gw}`;

export const MODELE = {
  t: 'Siège, DMZ et agence',
  devs: [['INET', 'router', 210, 60], ['FW1', 'firewall', 400, 150], ['CORE1', 'switch', 580, 260], ['AG1', 'router', 820, 180], ['ACC1', 'switch', 400, 400], ['ACC2', 'switch', 720, 400],
    ['WEB1', 'server', 170, 230], ['PC1', 'windows', 210, 540], ['DC1', 'server', 440, 540], ['PC2', 'linux', 670, 540], ['MON1', 'server', 900, 540], ['PCAG', 'windows', 960, 310]],
  links: [['INET', 'g0/0', 'FW1', 'g0/0', 1], ['FW1', 'g0/1', 'CORE1', 's0/1'], ['WEB1', 'e', 'FW1', 'g0/2'], ['CORE1', 's0/2', 'AG1', 'g0/1', 1], ['CORE1', 's0/3', 'ACC1', 's0/8'], ['CORE1', 's0/4', 'ACC2', 's0/8'], ['ACC1', 's0/7', 'ACC2', 's0/7'],
    ['PC1', 'w', 'ACC1', 's0/1'], ['DC1', 'e', 'ACC1', 's0/2'], ['PC2', 'e', 'ACC2', 's0/1'], ['MON1', 'e', 'ACC2', 's0/2'], ['PCAG', 'w', 'AG1', 'g0/0']],
  cfg: {
    INET: `${port('0/0', '203.0.113.1', M30)}\ninterface loopback0\nip address 8.8.8.8 255.255.255.255`,
    FW1: `interface g0/0\nnameif outside\nsecurity-level 0\nip address 203.0.113.2 ${M30}\nno shutdown\ninterface g0/1\nnameif inside\nsecurity-level 100\nip address 10.0.0.1 ${M30}\nno shutdown\ninterface g0/2\nnameif dmz\nsecurity-level 50\nip address 172.16.0.1 ${M24}\nno shutdown\nexit\nobject network LAN\nsubnet 10.0.0.0 255.0.0.0\nnat (inside,outside) dynamic interface\nexit\nroute outside 0.0.0.0 0.0.0.0 203.0.113.1\nroute inside 10.0.0.0 255.0.0.0 10.0.0.2\naccess-list DEPUIS_INTERNET extended permit tcp any host 172.16.0.10 eq 80\naccess-group DEPUIS_INTERNET in interface outside`,
    CORE1: `ip routing\nvlan 10\nname UTILISATEURS\nvlan 20\nname SERVEURS\ninterface g0/1\nno switchport\nip address 10.0.0.2 ${M30}\ninterface g0/2\nno switchport\nip address 10.0.1.1 ${M30}\ninterface range g0/3-4\nswitchport mode trunk\ninterface vlan 10\nip address 10.10.10.1 ${M24}\nno shutdown\ninterface vlan 20\nip address 10.10.20.1 ${M24}\nno shutdown\nspanning-tree vlan 10,20 root primary\nip route 0.0.0.0 0.0.0.0 10.0.0.1\nrouter ospf 1\nnetwork 10.0.0.0 0.255.255.255 area 0\ndefault-information originate`,
    AG1: `${port('0/0', '10.20.0.1')}\n${port('0/1', '10.0.1.2', M30)}\nrouter ospf 1\nnetwork 10.0.0.0 0.255.255.255 area 0`,
    ACC1: `vlan 10\nname UTILISATEURS\nvlan 20\nname SERVEURS\n${acces('0/1', 10)}\n${acces('0/2', 20)}\ninterface range g0/7-8\nswitchport mode trunk`,
    ACC2: `vlan 10\nname UTILISATEURS\nvlan 20\nname SERVEURS\n${acces('0/1', 10)}\n${acces('0/2', 20)}\ninterface range g0/7-8\nswitchport mode trunk`,
    WEB1: linux('172.16.0.10/24', '172.16.0.1'), DC1: linux('10.10.20.10/24', '10.10.20.1'), MON1: linux('10.10.20.20/24', '10.10.20.1'), PC2: linux('10.10.10.12/24', '10.10.10.1'),
    PC1: `netsh interface ip set address "Ethernet0" static 10.10.10.11 ${M24} 10.10.10.1`, PCAG: `netsh interface ip set address "Ethernet0" static 10.20.0.11 ${M24} 10.20.0.1`,
  },
  srv: { WEB1: [['tcp', 80, 'http', '<h1>Portail</h1>']], DC1: [['udp', 53, 'dns']] }, dns: { DC1: { 'portail.netlab.lan': '172.16.0.10' } },
};
export const ROLES = { router: 'Routeur', switch: 'Switch', firewall: 'Firewall', server: 'Serveur', linux: 'Poste', windows: 'Poste' };
export const neuve = () => { const n = build(MODELE); journal(n); return n; };
export const copie = net => { const n = load(save(net)); n.cp = null; cp(n); return n; };
export const lire = txt => { try { const n = load(txt); n.cp = null; cp(n); if (!n.devs.CORE1) return neuve(); journal(n); return n; } catch { return neuve(); } };
export const ecrire = net => save(net);
export const change = net => { touch(net); net.events = []; journal(net); const e = net.events; net.events = []; return e; };
