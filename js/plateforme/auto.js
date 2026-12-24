// NetLab Academy. © 2026 Eddy Dumoni. Tous droits réservés. Voir LICENSE.
// Exécution de playbooks Ansible sur le réseau simulé. Les commandes passent par les vraies consoles du moteur.
import { yaml } from './yaml.js'; import { runLine, newSess } from '../console.js'; import { runCfg, reboot } from '../ios.js'; import { isHost } from '../moteur.js'; import { copie, change } from './infra.js';

export const inventaire = net => { const D = Object.values(net.devs).filter(d => !isHost(d)), g = f => D.filter(f).map(d => d.id); return { routeurs: g(d => d.kind === 'router' && d.id !== 'INET'), switches: g(d => d.kind === 'switch'), acces: g(d => /^ACC/.test(d.id)), coeur: g(d => /^CORE/.test(d.id)) }; };
const MODS = { ios_vlans: ['config', 'state'], ios_config: ['lines', 'parents', 'backup'], ios_command: ['commands'], debug: ['msg'] }, court = k => k.split('.').at(-1), CTRL = ['name', 'loop', 'register', 'ignore_errors', 'when', 'tags', 'vars'];
const rendre = (v, vars) => { if (typeof v === 'string') { const seul = /^\{\{\s*([\w.]+)\s*\}\}$/.exec(v), q = p => { const r = p.split('.').reduce((o, k) => o != null && typeof o === 'object' && Object.hasOwn(o, k) ? o[k] : undefined, vars); if (r === undefined) throw new Error(`variable non définie : ${p}`); return r; }; if (seul) return q(seul[1]); return v.replace(/\{\{\s*([^}]*?)\s*\}\}/g, (_, p) => { if (!/^[\w.]+$/.test(p)) throw new Error(`expression non prise en charge : ${p}`); return q(p); }); } if (Array.isArray(v)) return v.map(x => rendre(x, vars)); if (v && typeof v === 'object') return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, rendre(x, vars)])); return v; };
const liste = v => v == null ? [] : Array.isArray(v) ? v.map(String) : [String(v)];
// Contrôle du playbook avant exécution : modules, clés et groupes.
export function analyser(txt, inv) {
  const P = yaml(txt); if (!Array.isArray(P) || !P.length) throw new Error('Un playbook est une liste de plays (« - name: … »).'); const tous = [...new Set(Object.values(inv).flat())];
  return P.map((p, n) => {
    if (!p || typeof p !== 'object' || !p.hosts) throw new Error(`Play ${n + 1} : la clé hosts est obligatoire.`); const hosts = [...new Set(String(p.hosts).split(/[,:]/).map(h => h.trim()).flatMap(h => h === 'all' ? tous : Object.hasOwn(inv, h) ? inv[h] : tous.includes(h) ? [h] : (() => { throw new Error(`Play ${n + 1} : groupe ou hôte inconnu « ${h} ».`); })()))];
    if (!Array.isArray(p.tasks) || !p.tasks.length) throw new Error(`Play ${n + 1} : aucune tâche.`);
    return { nom: p.name || p.hosts, hosts, vars: p.vars || {}, tasks: p.tasks.map((t, k) => { if (!t || typeof t !== 'object') throw new Error(`Tâche ${k + 1} illisible.`); const m = Object.keys(t).filter(x => !CTRL.includes(x)); if (m.length !== 1) throw new Error(`Tâche « ${t.name || k + 1} » : un seul module attendu, trouvé ${m.length ? m.join(', ') : 'aucun'}.`); const mod = court(m[0]); if (!MODS[mod]) throw new Error(`Module non pris en charge : ${m[0]}. Modules disponibles : ${Object.keys(MODS).join(', ')}.`); const a = t[m[0]] || {}, inc = Object.keys(a).filter(x => !MODS[mod].includes(x)); if (inc.length) throw new Error(`Module ${mod} : option inconnue « ${inc[0]} ».`); for (const x of ['when', 'register', 'vars']) if (t[x] !== undefined) throw new Error(`« ${x} » n'est pas pris en charge par ce simulateur.`); return { nom: t.name || mod, mod, a, loop: t.loop, ignore: !!t.ignore_errors }; }) };
  });
}
export function diff(a, b) { // plus longue sous-séquence commune, sur les lignes
  const A = a.split('\n'), B = b.split('\n'); let s = 0, e = 0; while (s < A.length && s < B.length && A[s] === B[s]) s++; while (e < A.length - s && e < B.length - s && A[A.length - 1 - e] === B[B.length - 1 - e]) e++; const X = A.slice(s, A.length - e), Y = B.slice(s, B.length - e), T = Array.from({ length: X.length + 1 }, () => new Uint16Array(Y.length + 1));
  for (let i = X.length - 1; i >= 0; i--) for (let j = Y.length - 1; j >= 0; j--) T[i][j] = X[i] === Y[j] ? T[i + 1][j + 1] + 1 : Math.max(T[i + 1][j], T[i][j + 1]); const o = []; let i = 0, j = 0; while (i < X.length || j < Y.length) if (i < X.length && j < Y.length && X[i] === Y[j]) { o.push([' ', X[i]]); i++; j++; } else if (j < Y.length && (i === X.length || T[i][j + 1] > T[i + 1][j])) o.push(['+', Y[j++]]); else o.push(['-', X[i++]]);
  return [...A.slice(Math.max(0, s - 3), s).map(l => [' ', l]), ...o, ...(e ? A.slice(A.length - e, A.length - e + 3).map(l => [' ', l]) : [])];
}
// Remplace toute la configuration, comme « configure replace » : ce qui n'est pas dans le texte disparaît.
export function remplacer(net, d, cfg) { const st = d.startup, logs = d.rt.logs; d.startup = cfg; reboot(net, d); d.startup = st; d.rt.logs = logs; return runCfg(net, d) === cfg ? [] : [`${d.id} : la configuration n'a pas été entièrement remise en place.`]; }
function tache(net, id, t, a) {
  const d = net.devs[id]; if (!d.power) return { etat: 'unreachable', msg: `Failed to connect to the host via ssh: ${id} ne répond pas` }; if (t.mod === 'debug') return { etat: 'ok', msg: String(a.msg ?? '') };
  const s = { ...newSess(), mode: 'priv' }, run = l => { const r = runLine(net, id, s, l); return r.err ? `${l}\n${r.out}` : ''; };
  if (t.mod === 'ios_command') { const C = liste(a.commands), out = []; if (!C.length) return { etat: 'failed', msg: 'commands est obligatoire' }; for (const c of C) { if (!/^(show|sh|ping|dir)\b/i.test(c)) return { etat: 'failed', msg: `ios_command ne sert qu'à lire. Utilisez ios_config pour « ${c} ».` }; const r = runLine(net, id, s, c); if (r.err) return { etat: 'failed', msg: r.out.trim() }; out.push(`${id}# ${c}\n${r.out}`); } return { etat: 'ok', msg: out.join('\n') }; }
  const av = runCfg(net, d); let L = [];
  if (t.mod === 'ios_vlans') { if (d.kind !== 'switch') return { etat: 'failed', msg: 'ios_vlans ne s\'applique qu\'à un switch' }; const st = a.state ?? 'merged'; if (!['merged', 'deleted'].includes(st)) return { etat: 'failed', msg: `state « ${st} » non pris en charge (merged ou deleted)` }; if (!Array.isArray(a.config) || !a.config.length) return { etat: 'failed', msg: 'config doit être une liste de VLAN' }; for (const v of a.config) { const n = +v?.vlan_id; if (!Number.isInteger(n) || n < 2 || n > 4094 || (n >= 1002 && n <= 1005)) return { etat: 'failed', msg: `vlan_id invalide : ${v?.vlan_id}` }; if (v.name && !/^[\w-]{1,32}$/.test(v.name)) return { etat: 'failed', msg: `nom de VLAN invalide : ${v.name}` }; if (st === 'deleted') { if (d.vlans[n]) L.push(`no vlan ${n}`); } else if (!d.vlans[n] || (v.name && d.vlans[n] !== v.name)) L.push(`vlan ${n}`, ...(v.name ? [`name ${v.name}`] : [])); } }
  else { const l = liste(a.lines); if (!l.length && !a.backup) return { etat: 'failed', msg: 'lines est obligatoire' }; L = l.length ? [...liste(a.parents), ...l] : []; }
  if (L.length) { let e = run('configure terminal'); for (const l of L) { e ||= run(l); if (e) break; } run('end'); if (e) { remplacer(net, d, av); return { etat: 'failed', msg: e.trim() }; } }
  const ap = runCfg(net, d); return { etat: ap === av ? 'ok' : 'changed', diff: ap === av ? null : diff(av, ap), sauvegarde: a.backup ? av : null };
}
// Joue le playbook. Avec check, tout se passe sur une copie et le réseau n'est pas modifié.
export function jouer(net, txt, { check = false } = {}) {
  const P = analyser(txt, inventaire(net)), n = check ? copie(net) : net, avant = Object.fromEntries(Object.values(inventaire(net)).flat().map(h => [h, runCfg(net, net.devs[h])])), out = [], bilan = {}, sauvegardes = {}; if (!check) n.events = [];
  for (const p of P) { const vifs = new Set(p.hosts); const plays = { nom: p.nom, tasks: [] }; out.push(plays); for (const h of p.hosts) bilan[h] ??= { ok: 0, changed: 0, unreachable: 0, failed: 0, ignored: 0 };
    for (const t of p.tasks) { const R = []; plays.tasks.push({ nom: t.nom, mod: t.mod, res: R }); for (const h of p.hosts) { if (!vifs.has(h)) continue; let items; try { items = t.loop === undefined ? [undefined] : rendre(t.loop, p.vars); if (!Array.isArray(items)) throw new Error('loop attend une liste'); } catch (e) { items = null; R.push({ h, etat: 'failed', msg: e.message }); }
      for (const it of items || []) { let r; try { r = tache(n, h, t, rendre(t.a, { ...p.vars, item: it, inventory_hostname: h })); } catch (e) { r = { etat: 'failed', msg: e.message }; } R.push({ h, item: it, ...r }); if (r.sauvegarde) sauvegardes[h] = r.sauvegarde; if (r.etat === 'failed' || r.etat === 'unreachable') break; }
      const l = R.filter(r => r.h === h), b = bilan[h], pire = ['unreachable', 'failed', 'changed', 'ok'].find(e => l.some(r => r.etat === e)) ?? 'ok'; if (pire === 'failed' && t.ignore) { b.ignored++; b.ok++; } else if (pire === 'changed') { b.changed++; b.ok++; } else b[pire]++; if ((pire === 'failed' && !t.ignore) || pire === 'unreachable') vifs.delete(h); } } }
  if (!check) change(net); const apres = Object.fromEntries(Object.keys(avant).map(h => [h, runCfg(n, n.devs[h])])), modifies = Object.keys(avant).filter(h => avant[h] !== apres[h]);
  return { check, plays: out, bilan, sauvegardes, avant: Object.fromEntries(modifies.map(h => [h, avant[h]])), apres: Object.fromEntries(modifies.map(h => [h, apres[h]])), echec: Object.values(bilan).some(b => b.failed || b.unreachable) };
}
export function restaurer(net, cfgs) { const e = []; for (const [h, c] of Object.entries(cfgs)) if (net.devs[h]) e.push(...remplacer(net, net.devs[h], c)); change(net); return e; }
export const EXEMPLES = [
  { id: 'vlan', t: 'Déployer des VLAN', f: 'deploy_vlans.yml', c: `---
- name: Déployer les VLAN sur tous les switches
  hosts: switches
  gather_facts: false
  vars:
    vlans:
      - { vlan_id: 30, name: VOIX }
      - { vlan_id: 40, name: IMPRIMANTES }
  tasks:
    - name: Créer les VLAN
      cisco.ios.ios_vlans:
        config: "{{ vlans }}"
        state: merged
    - name: Vérifier le résultat
      cisco.ios.ios_command:
        commands:
          - show vlan brief
` },
  { id: 'acces', t: 'Configurer des ports d\'accès', f: 'access_ports.yml', c: `---
- name: Préparer les ports libres des switches d'accès
  hosts: acces
  gather_facts: false
  tasks:
    - name: Créer le VLAN des ports inutilisés
      cisco.ios.ios_vlans:
        config:
          - vlan_id: 999
            name: INUTILISE
    - name: Isoler et couper les ports libres
      cisco.ios.ios_config:
        parents: "interface GigabitEthernet0/{{ item }}"
        lines:
          - description PORT LIBRE
          - switchport mode access
          - switchport access vlan 999
          - shutdown
      loop: [4, 5, 6]
` },
  { id: 'sauvegarde', t: 'Sauvegarder les configurations', f: 'backup.yml', c: `---
- name: Sauvegarder les configurations
  hosts: all
  gather_facts: false
  tasks:
    - name: Lire et archiver la configuration
      cisco.ios.ios_config:
        backup: true
` },
  { id: 'ssh', t: 'Durcir l\'accès distant', f: 'hardening.yml', c: `---
- name: Limiter l'administration à SSH, depuis le réseau des serveurs
  hosts: coeur,routeurs
  gather_facts: false
  tasks:
    - name: Créer la liste des sources autorisées
      cisco.ios.ios_config:
        parents: ip access-list standard ADMINS
        lines:
          - 10 permit 10.10.20.0 0.0.0.255
    - name: Appliquer la liste aux lignes VTY
      cisco.ios.ios_config:
        parents: line vty 0 4
        lines:
          - access-class ADMINS in
          - login local
          - transport input ssh
` },
  { id: 'erreur', t: 'Exemple avec une erreur', f: 'broken.yml', c: `---
- name: Voir comment Ansible gère une erreur
  hosts: acces
  gather_facts: false
  tasks:
    - name: Adresse invalide, l'hôte s'arrête ici
      cisco.ios.ios_config:
        parents: interface Vlan1
        lines:
          - ip address 10.10.99.300 255.255.255.0
    - name: Cette tâche n'est jamais lancée
      ansible.builtin.debug:
        msg: "Terminé sur {{ inventory_hostname }}"
` },
];
export const inventaireYaml = net => { const I = inventaire(net); return `---\nall:\n  vars:\n    ansible_network_os: cisco.ios.ios\n    ansible_connection: ansible.netcommon.network_cli\n    ansible_user: "{{ lookup('env', 'NETLAB_USER') }}"\n    ansible_password: "{{ lookup('env', 'NETLAB_PASSWORD') }}"\n  children:\n${Object.entries(I).map(([g, l]) => `    ${g}:\n      hosts:\n${l.map(h => `        ${h}:`).join('\n')}`).join('\n')}\n`; };
