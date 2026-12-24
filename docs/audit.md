# Audit de la version 2.0

Réalisé le 24 décembre 2026, avant tout développement, à partir du code et des tests (commit `8feeb71`).

## Constat général

Le projet est sain. Le moteur réseau est réel : les commandes modifient un état, et les trames circulent d'un équipement à l'autre. Les 60 tests passaient. Aucune dépendance, aucun framework, aucune compilation.

## Fonctionnalités vérifiées

| Annoncé | Constat |
| --- | --- |
| VLAN, STP, EtherChannel, OSPF, EIGRP, BGP, HSRP | Présent et testé |
| ACL, NAT, IPsec | Présent et testé. IPsec vérifie les paramètres, sans chiffrer |
| Linux et Windows | Sous-ensemble utile de commandes |
| SSH, Telnet, PCAP, centre de support | Présent et testé |
| CCNA et CCNP | 33 laboratoires, 45 questions |
| Mode réel | Export vers FRRouting. Le routage a été comparé, pas les switches |

## Problèmes relevés

| Gravité | Problème | Traitement |
| --- | --- | --- |
| Élevée | `package.json` déclarait la licence ISC, qui autorise la copie, et le dépôt n'avait pas de fichier `LICENSE` | Corrigé : tous droits réservés |
| Moyenne | Pas de Content-Security-Policy | Ajoutée |
| Moyenne | Pas de description, d'icône ni d'image de partage | Ajoutées |
| Faible | Un titre de page unique pour toutes les vues | Corrigé |
| Faible | `apply()` ajoute à la configuration sans retirer l'existant | Conservé. Le retour arrière utilise une fonction de remplacement complet |

## Limites techniques

- GitHub Pages ne sert que des fichiers. Ni base de données, ni collecte SNMP, ni réception de journaux.
- Tout est gardé dans le navigateur du visiteur : pas de partage entre postes.
- Un navigateur ne peut pas ouvrir de session SSH ni interroger vCenter.

## Décision

L'architecture est conservée. Une migration vers un framework n'apporterait rien et supprimerait un atout : le site fonctionne sans installation.
