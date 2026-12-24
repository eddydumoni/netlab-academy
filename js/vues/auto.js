// NetLab Academy. © 2026 Eddy Dumoni. Tous droits réservés. Voir LICENSE.
// Automatisation réseau.
import { h, monter, tete, onglets, table, choix, couleurDiff, dateH, telecharger, brut } from './ui.js'; import { get, put } from '../stock.js'; import { toast } from '../atelier.js'; import { EXEMPLES, jouer, restaurer, diff, inventaire, inventaireYaml } from '../plateforme/auto.js'; import { infra, garderInfra } from './noc.js';
const PY = `"""Sauvegarde la configuration de plusieurs équipements Cisco IOS.

Les identifiants viennent de l'environnement, jamais du code :
    export NETLAB_USER=... NETLAB_PASSWORD=...
    python sauvegarde.py 192.0.2.11 192.0.2.12
"""
import os
import sys
from datetime import datetime
from pathlib import Path

from netmiko import ConnectHandler
from netmiko.exceptions import NetmikoAuthenticationException, NetmikoTimeoutException


def sauvegarder(hote: str, dossier: Path) -> Path:
    with ConnectHandler(
        device_type="cisco_ios",
        host=hote,
        username=os.environ["NETLAB_USER"],
        password=os.environ["NETLAB_PASSWORD"],
        conn_timeout=10,
    ) as cx:
        cfg = cx.send_command("show running-config", read_timeout=60)
    fichier = dossier / f"{hote}_{datetime.now():%Y%m%d-%H%M%S}.cfg"
    fichier.write_text(cfg, encoding="utf-8")
    fichier.chmod(0o600)
    return fichier


def main() -> int:
    dossier = Path("sauvegardes")
    dossier.mkdir(mode=0o700, exist_ok=True)
    echecs = 0
    for hote in sys.argv[1:]:
        try:
            print(f"{hote} : {sauvegarder(hote, dossier)}")
        except (NetmikoTimeoutException, NetmikoAuthenticationException) as err:
            echecs += 1
            print(f"{hote} : échec ({type(err).__name__})", file=sys.stderr)
    return 1 if echecs else 0


if __name__ == "__main__":
    sys.exit(main())
`;
const RECAP = r => Object.entries(r.bilan).map(([k, b]) => `${k.padEnd(12)} : ${Object.entries(b).map(([x, n]) => `${x}=${n}`).join('  ')}`).join('\n');
export function auto(M) {
  const S = { ong: 'play', ex: EXEMPLES[0], txt: get('auto.txt') ?? EXEMPLES[0].c, res: null, err: '' }; const H = () => get('auto.hist', []);
  const sortie = r => h`<section><h2>Résultat${r.check ? ' (essai à blanc, rien n\'a été modifié)' : ''}</h2>${r.plays.map(p => h`<div class="play"><h3>PLAY [${p.nom}]</h3>${p.tasks.map(t => h`<div class="task"><b>TASK [${t.nom}]</b> <span class="mut sm">${t.mod}</span>${t.res.length ? h`<ul>${t.res.map(x => h`<li><span class="et ${x.etat}">${x.etat}</span> ${x.h}${x.item !== undefined && h` <code>(item=${typeof x.item === 'object' ? JSON.stringify(x.item) : x.item})</code>`}${(x.diff || x.msg) && h`<details ${x.etat === 'failed' ? brut('open') : ''}><summary>${x.diff ? 'Différence' : 'Sortie'}</summary>${x.diff ? couleurDiff(x.diff) : h`<pre>${x.msg}</pre>`}</details>`}</li>`)}</ul>` : h`<p class="mut sm">Aucun hôte restant.</p>`}</div>`)}</div>`)}<h3>PLAY RECAP</h3><pre class="code">${RECAP(r)}</pre>${Object.keys(r.sauvegardes).length > 0 && h`<div class="row">${Object.entries(r.sauvegardes).map(([k]) => h`<button data-a="sauve" data-k="${k}">Télécharger ${k}.cfg</button>`)}</div>`}</section>`;
  const play = () => h`<section><div class="filtres"><label class="f">Exemple${choix('aex', EXEMPLES.map(e => [e.id, e.t]), S.ex.id, 'ex')}</label><button data-a="dl">Télécharger le playbook</button></div><form data-a="lancer"><label class="f">Playbook<textarea id="yml" class="codebox" name="txt" rows="20" spellcheck="false">${S.txt}</textarea></label><div class="row" style="margin-top:10px"><button class="pri">Exécuter</button><button type="button" data-a="check">Essai à blanc (--check --diff)</button></div></form>${S.err && h`<p class="ko" role="alert">${S.err}</p>`}</section>${S.res && sortie(S.res)}`;
  const hist = () => h`<section>${H().length ? H().map((e, i) => h`<article class="exec"><div class="row"><b>${dateH(e.t)}</b><span style="margin-right:auto">${e.nom}</span><span class="et ${e.echec ? 'failed' : 'ok'}">${e.echec ? 'échec' : 'réussi'}</span>${Object.keys(e.avant).length > 0 && h`<button data-a="retour" data-k="${i}">Restaurer l'état d'avant</button>`}</div>${Object.keys(e.avant).length ? Object.keys(e.avant).map(k => h`<details><summary>${k} : avant et après</summary>${couleurDiff(diff(e.avant[k], e.apres[k]))}</details>`) : h`<p class="mut sm">Aucune modification.</p>`}</article>`) : h`<p class="mut">Aucune exécution pour l'instant.</p>`}</section>`;
  const inv = () => { const I = inventaire(infra()); return h`<section class="deux"><div><h2>Inventaire</h2>${table(['Groupe', 'Équipements'], Object.entries(I).map(([g, l]) => h`<tr><td><code>${g}</code></td><td>${l.join(', ')}</td></tr>`))}<p class="mut">C'est le réseau du NOC. Une modification faite ici s'y voit aussitôt.</p></div><div><div class="row"><h2 style="margin-right:auto">Pour un vrai Ansible</h2><button data-a="dlinv">Télécharger</button></div><pre class="code">${inventaireYaml(infra())}</pre></div></section>`; };
  const py = () => h`<section><div class="row"><h2 style="margin-right:auto">Sauvegarde avec Python et Netmiko</h2><button data-a="dlpy">Télécharger</button></div><p class="mut">Script pour de vrais équipements. Il ne s'exécute pas dans le navigateur, et n'a pas été testé sur du matériel.</p><pre class="code" tabindex="0">${PY}</pre></section>`;
  const lancer = check => { S.err = ''; S.res = null; put('auto.txt', S.txt); const n = infra(); let r; try { r = jouer(n, S.txt, { check }); } catch (x) { S.err = x.message; return; } S.res = r; if (!check) { garderInfra(n); put('auto.hist', [{ t: Date.now(), nom: r.plays.map(p => p.nom).join(', '), echec: r.echec, avant: r.avant, apres: r.apres }, ...H()].slice(0, 15)); } };
  monter(M, () => h`${tete('Network Automation', 'Écrivez un playbook, essayez-le à blanc, puis exécutez-le sur le réseau simulé. Les commandes passent par les consoles du moteur.')}${onglets([['play', 'Playbooks'], ['hist', 'Historique'], ['inv', 'Inventaire'], ['py', 'Python']], S.ong)}${{ play, hist, inv, py }[S.ong]()}`, {
    onglet: b => { const t = document.getElementById('yml'); if (t) S.txt = t.value; S.ong = b.dataset.k; }, ex: e => { S.ex = EXEMPLES.find(x => x.id === e.value); S.txt = S.ex.c; S.res = null; S.err = ''; }, lancer: (e, d) => { S.txt = d.txt; lancer(false); }, check: () => { S.txt = document.getElementById('yml').value; lancer(true); }, dl: () => telecharger(S.ex.f, document.getElementById('yml').value), dlinv: () => telecharger('inventory.yml', inventaireYaml(infra())), dlpy: () => telecharger('sauvegarde.py', PY), sauve: b => telecharger(b.dataset.k + '.cfg', S.res.sauvegardes[b.dataset.k]),
    retour: b => { const e = H()[b.dataset.k], n = infra(), cur = Object.fromEntries(Object.keys(e.avant).map(k => [k, n.devs[k]])); if (Object.values(cur).some(x => !x)) throw new Error('Le réseau a changé.'); const er = restaurer(n, e.avant); if (er.length) throw new Error(er[0]); garderInfra(n); put('auto.hist', [{ t: Date.now(), nom: `Retour à l'état d'avant « ${e.nom} »`, echec: false, avant: {}, apres: {} }, ...H()].slice(0, 15)); toast('Configuration restaurée'); },
  });
}
