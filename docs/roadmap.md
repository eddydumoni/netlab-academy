# Feuille de route

## Terminé dans la version 3.0

NOC, SOC, Incident Manager, Active Directory, AAA, Network Automation, Firewall Enterprise, VMware, Cloud Networking, Infrastructure as Code, Révisions, Portfolio, droits d'auteur.

## Réalisable sans infrastructure

| Priorité | Sujet |
| --- | --- |
| 1 | IPv6 dans le moteur : adressage, OSPFv3, consoles |
| 2 | Laboratoires dédiés SCOR et CCIE |
| 3 | Export et import de toute la progression dans un fichier |
| 4 | VRRP, et route-maps pour la redistribution |
| 5 | Interface en anglais |

## Demande une infrastructure

| Sujet | Besoin |
| --- | --- |
| Valider le NOC avec SNMP | Un équipement et les conteneurs de `integrations/supervision` |
| Valider l'inventaire VMware | Un vCenter 7 ou plus récent, avec un compte en lecture seule |
| Valider le script Active Directory | Un Windows Server de test |
| Déployer le code Terraform | Un compte AWS, avec des coûts possibles (NAT Gateway) |
| Mode réel avec switches | Une VM Debian complète |

## Reprendre le travail

État au 24 décembre 2026 : tous les modules sont livrés sur la branche `v3-enterprise`, tests au vert. La prochaine tâche est la première ligne du tableau « Réalisable sans infrastructure ».
