# Architecture

L'application est en JavaScript, sans framework, sans serveur et sans compilation. Les calculs ne dépendent pas de la page : les tests les exécutent directement avec Node.js.

## Les couches

| Couche | Emplacement | Rôle |
| --- | --- | --- |
| Interface | `js/app.js`, `js/atelier.js`, `js/topo.js`, `js/vues/` | Navigation, pages, formulaires |
| Moteur réseau | `js/moteur.js`, `js/controle.js`, `js/ios.js`, `js/hote.js` et leurs voisins | Trames, protocoles, consoles |
| Logique des modules | `js/plateforme/` | Supervision, détection, annuaire, AAA, pare-feu, virtualisation, Cloud, Terraform |
| Connecteur réel | `prometheus()` dans `js/plateforme/noc.js` | Lecture seule de l'API HTTP de Prometheus |
| Outils externes | `integrations/` | Fichiers à lancer sur votre propre machine |
| Données | `js/scenarios.js`, `js/plateforme/questions.js`, `scenarios-incidents.js`, `projets.js` | Laboratoires, questions, incidents, portfolio |

Aucun fichier de `js/plateforme/` ne touche à la page. Aucune vue ne calcule un résultat elle-même.

## Le trajet d'une commande

1. **Console** (`grammaire.js`, `ios.js`, `hote.js`) : la ligne est comparée aux motifs du mode courant. Les abréviations, l'aide `?` et la complétion viennent de ces mêmes motifs.
2. **État** : la commande modifie la configuration de l'équipement. Aucun résultat n'est écrit à l'avance.
3. **Plan de contrôle** (`controle.js`) : les calculs sont refaits à partir de la configuration, dans cet ordre : liens, EtherChannel, spanning tree par VLAN, interfaces de niveau 3, HSRP, routes statiques, tunnels, OSPF, EIGRP, puis BGP. La fin de la chaîne est répétée jusqu'à stabilité, avec dix passes au maximum.
4. **Plan de données** (`moteur.js`) : une file d'événements, triée par temps simulé, fait avancer chaque trame. ARP, apprentissage MAC, étiquettes 802.1Q, TTL, ACL, NAT et pare-feu sont appliqués à chaque saut.
5. **Affichage** (`topo.js`, `atelier.js`) : la topologie rejoue les trames, et le panneau « Trajet » donne la décision de chaque équipement.

## Les modules reliés entre eux

- `infra.js` construit un réseau d'entreprise (siège, DMZ, agence) dans le moteur. Le NOC le surveille, l'automatisation le modifie, le SOC peut lire ses journaux.
- Une alerte du NOC ou du SOC crée un ticket dans l'Incident Manager. Le ticket devient un rapport en Markdown.
- Le module Cloud produit le code Terraform que lit le module Infrastructure as Code.

## Ce que calcule chaque module

| Module | Moteur réseau | Modèle propre au module | Données réelles possibles |
| --- | --- | --- | --- |
| NOC | Oui, sauf CPU et mémoire, générés | | Prometheus |
| SOC | Journaux du réseau simulé | Règles de détection | Fichiers importés |
| Incident Manager | Scénarios | Tickets | |
| Network Automation | Oui | Lecture YAML, exécution des tâches | |
| Active Directory, AAA, Firewall, VMware, Cloud, IaC | Non | Oui | Inventaire vCenter en JSON |

## Messages système, sessions distantes et pannes

`journal.js` prend une photo de l'état du réseau avant et après chaque action. Chaque différence devient un message sur l'équipement concerné. `distant.js` vérifie que le port répond à travers le réseau simulé avant d'ouvrir une console distante.

`pannes.js` injecte une panne, puis ne la garde que si elle coupe quelque chose et si sa réparation remet tout en place.

## Sécurité

- Les gabarits de `js/vues/ui.js` échappent tout ce qui est inséré. Un journal importé ne peut pas injecter de code dans la page.
- Une Content-Security-Policy interdit les scripts externes et les scripts écrits dans la page.
- Aucun secret n'est demandé ni enregistré. Une adresse Prometheus qui contient des identifiants est refusée.
- Les fichiers importés sont lus dans le navigateur, avec une limite de taille.

## Mode réel

`reel.js` transforme la topologie en script Bash. Chaque équipement devient un espace réseau Linux, et les routeurs utilisent FRRouting. Le script indique en tête ce qui n'est pas exporté.
