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
| Routage | Routes statiques, OSPF multi-aires, EIGRP, BGP et ses politiques, HSRP, inter-VLAN, ACL, redistribution |
| Pare-feu et sécurité | Zones, NAT et PAT, VPN IPsec, administration par SSH, audit |
| Linux et Windows | Diagnostic, DHCP, DNS, tcpdump |
| Missions | 12 interventions notées, sur trois niveaux |
| Centre de support | Tickets avec une, deux ou trois pannes aléatoires, temps et score mesurés |
| Bac à sable | Topologie libre, consoles, réglages graphiques |
| CCNA et CCNP | 45 questions originales, laboratoires, calcul de sous-réseaux |

![Mission validée après configuration du routeur et du poste](docs/captures/mission.png)

![Laboratoire de pare-feu : zones, règles et console](docs/captures/pare-feu.png)

![Capture réseau : liste des trames et détail par couche](docs/captures/capture.png)

## Ce qui rapproche du terrain

- **Messages système en direct** : `%LINK`, `%OSPF-5-ADJCHG`, `%BGP-5-ADJCHANGE` ou `%HSRP-5-STATECHANGE` s'affichent dans la console quand l'état du réseau change.
- **Vraies sessions distantes** : SSH et Telnet ouvrent la console de l'autre équipement, avec mots de passe et comptes locaux. Une ACL mal placée coupe votre propre session.
- **Capture par câble** : chaque trame est détaillée couche par couche, et s'exporte en `.pcap` pour Wireshark.
- **Pannes imprévisibles** : le centre de support casse un réseau qui marchait, sans consigne.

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

Le 24 décembre 2026, les tables de routage du simulateur ont été comparées à celles de FRRouting 8.4 sur huit laboratoires : 121 routes sur 121 étaient identiques. Les commutateurs du mode réel n'ont pas pu être testés dans cet environnement, dont le noyau n'a pas de pont Linux avec VLAN.

## Code

| Fichier | Rôle |
| --- | --- |
| `js/moteur.js` | Circulation des trames et des paquets, NAT, pare-feu, services |
| `js/controle.js` | Spanning tree, EtherChannel, HSRP, OSPF, EIGRP, BGP, tunnels, tables de routage |
| `js/grammaire.js`, `js/ios.js`, `js/hote.js` | Consoles |
| `js/journal.js`, `js/distant.js` | Messages système, sessions SSH et Telnet |
| `js/pcap.js` | Analyse des trames et export pour Wireshark |
| `js/pannes.js` | Pannes aléatoires et tickets |
| `js/scenarios.js`, `js/qcm.js` | Laboratoires, missions et questions |
| `js/reel.js` | Export vers FRRouting |
| `js/atelier.js`, `js/topo.js`, `js/app.js` | Interface |

## Limites

IPv6, RIP et VRRP ne sont pas simulés. Les route-maps ne servent qu'aux politiques BGP. La convergence est immédiate, et les messages des protocoles (hello OSPF, BPDU, HSRP) n'apparaissent pas dans les captures.

Projet indépendant d'Eddy Dumoni, sans lien avec Cisco. Cisco, CCNA, CCNP, IOS et ASA sont des marques de Cisco Systems.
