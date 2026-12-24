# Tests et preuves

## Tests automatiques

GitHub Actions lance les 109 tests à chaque modification. Le site n'est mis en ligne que s'ils réussissent.

| Tests | Ce qu'ils vérifient |
| --- | --- |
| 41 scénarios réseau, dont 8 incidents | Aucun objectif n'est atteint au départ, la solution s'exécute sans erreur, tous les objectifs sont atteints à la fin |
| 3 modèles du bac à sable | La configuration de départ est acceptée |
| 7 tests du moteur | Abréviations, spanning tree et boucle, port-security, panne de lien OSPF et BGP, IPsec, pare-feu, sauvegarde |
| 15 réseaux du centre de support | Chaque panne coupe au moins une communication, et sa réparation remet tout dans l'état d'origine |
| 1 test des tickets | 12 tickets tirés au hasard, de une à trois pannes, sont résolus |
| 1 test des QCM | 4 réponses différentes, une explication, aucune question en double |
| 22 scénarios de modules | L'objectif n'est pas atteint au départ, la solution l'atteint |
| 19 tests des modules | Alertes, détection, formats de journaux, tickets, GPO, LDAP, AAA, playbooks, YAML, pare-feu, VPN, vMotion, Cloud, Terraform, révisions, portfolio |

Chaque scénario contrôle aussi que la configuration affichée peut être rechargée à l'identique.

## Comparaison avec de vrais démons de routage

Le 24 décembre 2026, huit laboratoires ont été exécutés deux fois : dans le simulateur, puis avec FRRouting 8.4 dans des espaces réseau Linux. La source, la distance administrative, la métrique et le prochain saut de chaque route ont été comparés.

| Laboratoire | Protocoles |
| --- | --- |
| `rt-static` | Routes statiques |
| `rt-ospf` | OSPF, deux aires |
| `m07` | OSPF, trois routeurs en triangle |
| `rt-bgp` | eBGP, deux opérateurs |
| `m10` | eBGP et iBGP |
| `rt-redis` | Redistribution OSPF, BGP et statique |
| `rt-bgppol` | Route-maps, prefix-lists, préférence locale, AS-path rallongé |
| `rt-eigrp` | EIGRP, trois routeurs |

**Résultat : 121 routes comparées, aucun écart.**

Deux réglages alignent FRRouting sur le comportement simulé : `bgp bestpath compare-routerid`, et l'annonce dans BGP des réseaux connectés couverts par OSPF. Sans eux, le choix entre deux chemins BGP équivalents dépend de l'ordre d'arrivée.

Pour EIGRP, la comparaison a été faite à débit et délai égaux (100 Mbit/s), car FRRouting 8.4 ignore ces réglages. Le choix de chemin par `bandwidth` n'est donc vérifié que dans le simulateur.

## Captures Wireshark

Quatre captures exportées ont été ouvertes avec `tshark`, avec contrôle des sommes IP, TCP, UDP et ICMP. Aucune trame n'était mal formée. Elles contiennent de l'ARP, du 802.1Q, de l'ICMP, du TCP, du HTTP, du DNS et de l'ESP.

Le contenu des paquets ESP est un remplissage illisible : le simulateur ne chiffre pas réellement.

## Contrôles de la version 3.0

Faits à la main le 24 décembre 2026, hors de GitHub Actions :

| Contrôle | Résultat |
| --- | --- |
| Chromium, 22 pages et tous leurs onglets, en 1440, 820 et 390 pixels de large | Aucune erreur JavaScript, aucun débordement |
| 31 parcours complets, de l'alerte au rapport, du playbook au retour arrière | Réussis |
| Journal contenant du HTML hostile, importé dans le SOC | Affiché comme du texte |
| NOC relié à Prometheus 3.0.1 et node_exporter 1.8.2 | Cible active et cible absente lues correctement |
| `promtool check config` | Configuration et 3 règles valides |
| `ansible-playbook --syntax-check`, avec la collection `cisco.ios` | 4 playbooks valides |
| `docker compose config` | Fichier valide. Les conteneurs n'ont pas été lancés |
| `inventaire.py` contre un faux vCenter en HTTPS | Lecture, refus d'identifiants et refus de certificat corrects |

## Ce qui n'est pas prouvé

- Les questions de révision ont été relues, mais pas par un certifié CCNP ou CCIE.
- Active Directory, VMware, AWS, Azure, FortiOS et les VPN n'ont pas été comparés à de vrais produits.
- `terraform validate` n'a pas été lancé sur le code produit : le registre Terraform n'était pas accessible.
- Seul Chromium a été essayé. Firefox et Safari restent à vérifier.

- HSRP n'a pas été comparé à un autre logiciel : FRRouting ne gère que VRRP.

- Les switches du mode réel n'ont pas été testés : le noyau de l'environnement de test n'avait pas de pont Linux avec VLAN.
- La comparaison ne porte ni sur du matériel Cisco, ni sur la syntaxe exacte de chaque version d'IOS.
