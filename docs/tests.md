# Tests et preuves

## Tests automatiques

GitHub Actions lance les 40 tests à chaque modification. Le site n'est mis en ligne que s'ils réussissent.

| Tests | Ce qu'ils vérifient |
| --- | --- |
| 29 scénarios | Aucun objectif n'est atteint au départ, la solution s'exécute sans erreur, tous les objectifs sont atteints à la fin |
| 3 modèles du bac à sable | La configuration de départ est acceptée |
| 7 tests du moteur | Abréviations, spanning tree et boucle, port-security, panne de lien OSPF et BGP, IPsec, pare-feu, sauvegarde |
| 1 test des QCM | 15 questions par certification, 4 réponses différentes, une explication |

Chaque scénario contrôle aussi que la configuration affichée peut être rechargée à l'identique.

## Comparaison avec de vrais démons de routage

Le 24 décembre 2026, six laboratoires ont été exécutés deux fois : dans le simulateur, puis avec FRRouting 8.4 dans des espaces réseau Linux. La source, la distance administrative, la métrique et le prochain saut de chaque route ont été comparés.

| Laboratoire | Protocoles |
| --- | --- |
| `rt-static` | Routes statiques |
| `rt-ospf` | OSPF, deux aires |
| `m07` | OSPF, trois routeurs en triangle |
| `rt-bgp` | eBGP, deux opérateurs |
| `m10` | eBGP et iBGP |
| `rt-redis` | Redistribution OSPF, BGP et statique |

**Résultat : 90 routes comparées, aucun écart.**

Deux réglages alignent FRRouting sur le comportement simulé : `bgp bestpath compare-routerid`, et l'annonce dans BGP des réseaux connectés couverts par OSPF. Sans eux, le choix entre deux chemins BGP équivalents dépend de l'ordre d'arrivée.

## Ce qui n'est pas prouvé

- Les switches du mode réel n'ont pas été testés : le noyau de l'environnement de test n'avait pas de pont Linux avec VLAN.
- La comparaison ne porte ni sur du matériel Cisco, ni sur la syntaxe exacte de chaque version d'IOS.
