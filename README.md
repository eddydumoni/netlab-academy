# NetLab Academy

[![Tests et site](https://github.com/eddydumoni/netlab-academy/actions/workflows/site.yml/badge.svg)](https://github.com/eddydumoni/netlab-academy/actions/workflows/site.yml)

Laboratoire réseau interactif, en français, qui fonctionne entièrement dans le navigateur.

Les commandes de type Cisco IOS, ASA, Linux et Windows sont interprétées par un moteur réseau. Elles modifient l'état d'une topologie simulée, et chaque trame circule réellement d'un équipement à l'autre.

**Essayer en ligne : https://eddydumoni.github.io/netlab-academy/**

![Tableau de bord avec une topologie en fonctionnement](docs/captures/accueil.png)

## Contenu

| Module | Contenu |
| --- | --- |
| Switching | VLAN, trunks 802.1Q, spanning tree, EtherChannel, port-security |
| Routage | Routes statiques, OSPF multi-aires, BGP, inter-VLAN, ACL, redistribution |
| Pare-feu et sécurité | Zones, NAT et PAT, VPN IPsec, audit |
| Linux et Windows | Diagnostic, DHCP, DNS, tcpdump |
| Missions | 12 interventions notées, sur trois niveaux |
| Bac à sable | Topologie libre, consoles, réglages graphiques |
| CCNA et CCNP | 45 questions originales, laboratoires, calcul de sous-réseaux |

![Mission validée après configuration du routeur et du poste](docs/captures/mission.png)

![Laboratoire de pare-feu : zones, règles et console](docs/captures/pare-feu.png)

## Deux modes

- **Simulation** : tout se passe dans le navigateur, sans installation.
- **Réel** : la topologie est exportée en script pour Debian. Il utilise les espaces réseau Linux et FRRouting.

## Documentation

1. [Installation](docs/installation.md)
2. [Architecture](docs/architecture.md)
3. [Tests et preuves](docs/tests.md)

## Lancer le projet

Aucune compilation ni dépendance à l'exécution :

```bash
python3 -m http.server 8000
```

Ouvrez ensuite http://localhost:8000.

## Tests

```bash
npm test
```

Les tests rejouent la solution de chaque laboratoire et vérifient que les objectifs ne sont pas atteints au départ. Ils contrôlent aussi le spanning tree, les pannes de lien, IPsec, le pare-feu et le rechargement des configurations.

Le 24 décembre 2026, les tables de routage du simulateur ont été comparées à celles de FRRouting 8.4 sur six laboratoires : 90 routes sur 90 étaient identiques. Les commutateurs du mode réel n'ont pas pu être testés dans cet environnement, dont le noyau n'a pas de pont Linux avec VLAN.

## Code

| Fichier | Rôle |
| --- | --- |
| `js/moteur.js` | Circulation des trames et des paquets, NAT, pare-feu, services |
| `js/controle.js` | Spanning tree, EtherChannel, OSPF, BGP, tunnels, tables de routage |
| `js/grammaire.js`, `js/ios.js`, `js/hote.js` | Consoles |
| `js/scenarios.js`, `js/qcm.js` | Laboratoires, missions et questions |
| `js/reel.js` | Export vers FRRouting |
| `js/atelier.js`, `js/topo.js`, `js/app.js` | Interface |

## Limites

IPv6, EIGRP, RIP, HSRP, VRRP et les route-maps ne sont pas simulés. La convergence est immédiate.

Projet indépendant d'Eddy Dumoni, sans lien avec Cisco. Cisco, CCNA, CCNP, IOS et ASA sont des marques de Cisco Systems.
