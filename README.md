<p><img src="assets/logo.svg" alt="" width="72"></p>

# NetLab Academy

Enterprise Infrastructure, Network Engineering & Cybersecurity Lab

[![Tests et site](https://github.com/eddydumoni/netlab-academy/actions/workflows/site.yml/badge.svg)](https://github.com/eddydumoni/netlab-academy/actions/workflows/site.yml)

Laboratoire interactif, en français, qui fonctionne entièrement dans le navigateur. Les commandes de type Cisco IOS, ASA, Linux et Windows sont interprétées par un moteur réseau : elles modifient l'état d'une topologie, et chaque trame circule d'un équipement à l'autre.

**Essayer en ligne : https://eddydumoni.github.io/netlab-academy/**

![Tableau de bord](docs/captures/accueil.png)

## Pour un recruteur

Le [portfolio technique](https://eddydumoni.github.io/netlab-academy/#portfolio) présente huit projets avec leur contexte, leur configuration, leurs difficultés et leurs résultats. Chacun s'ouvre et se teste, sans compte.

## Contenu

| Domaine | Modules |
| --- | --- |
| Exploitation | NOC, SOC, Incident Manager, centre de support |
| Réseau | Switching, routage, 12 missions, bac à sable |
| Sécurité | Laboratoires pare-feu et VPN, Firewall Enterprise, AAA (TACACS+ et RADIUS) |
| Systèmes | Linux et Windows, Active Directory, VMware |
| Automatisation et Cloud | Ansible, AWS et Azure, Terraform |
| Révisions | 135 questions : CCNA, CCNA Automation, ENCOR, ENARSI, SCOR, CCIE Enterprise |

## Simulé ou réel

| Partie | Nature |
| --- | --- |
| Laboratoires, incidents, NOC, automatisation | Moteur réseau du projet. Routage comparé à FRRouting 8.4 : 121 routes sur 121 identiques |
| SOC | Vraies règles, appliquées aux journaux que vous importez. Pas d'écoute du réseau |
| Active Directory, AAA, Firewall, VMware, Cloud, Terraform | Modèles pédagogiques, sans lien avec un vrai serveur |
| NOC, mode réel | Lecture d'un vrai Prometheus |
| Mode réel | Export de la topologie vers Debian et FRRouting |

## Documentation

- [Guide d'utilisation](docs/guide-utilisateur.md)
- [Installation](docs/installation.md)
- [Architecture](docs/architecture.md)
- [Guide de développement](docs/guide-developpeur.md)
- [Déploiement](docs/deploiement.md)
- [Intégrations réelles](integrations/README.md)
- [Tests et preuves](docs/tests.md)
- [Audit de la version 2.0](docs/audit.md)
- [Feuille de route](docs/roadmap.md)

## Lancer le projet

Aucune compilation ni dépendance à l'exécution :

```bash
python3 -m http.server 8000   # puis http://localhost:8000
npm test
```

## Limites

IPv6, RIP et VRRP ne sont pas simulés. Les route-maps ne servent qu'aux politiques BGP. La convergence est immédiate, et les messages des protocoles (hello OSPF, BPDU, HSRP) n'apparaissent pas dans les captures. IPsec vérifie les paramètres sans chiffrer. Dans le NOC, CPU et mémoire sont des valeurs générées.

## Droits d'auteur

© 2026 Eddy Dumoni. Tous droits réservés. Le code est visible pour permettre d'évaluer ce travail. Toute copie, modification ou redistribution demande un accord écrit : voir [LICENSE](LICENSE).

Projet indépendant, sans lien avec Cisco ni avec les autres éditeurs cités. Les marques appartiennent à leurs propriétaires.
