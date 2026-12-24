# Intégrations réelles

Ces fichiers relient NetLab Academy à de vrais outils. Tout se lance sur votre machine ou votre lab, jamais sur GitHub Pages.

| Dossier | Contenu | État des essais |
| --- | --- | --- |
| `supervision` | Prometheus, Grafana, Blackbox exporter, SNMP exporter | Configuration contrôlée avec `promtool`, lecture par le NOC essayée avec un vrai Prometheus 3.0.1. Les conteneurs et SNMP n'ont pas été lancés |
| `soc` | Suricata, Zeek, Wazuh et Graylog : comment produire les journaux que le SOC sait lire | Lecture vérifiée sur des lignes au format documenté, pas avec les moteurs eux-mêmes |
| `vmware` | Inventaire vCenter en lecture seule, par l'API REST | Essayé contre un faux serveur, pas contre un vrai vCenter |
| `active-directory` | Script PowerShell qui recrée le domaine du module | Non exécuté sur un Windows Server |
| `ansible` | Playbooks et inventaire du module Automation | `ansible-playbook --syntax-check` réussi. Non lancés sur du matériel |

## Règles de sécurité

- Aucun mot de passe dans un fichier suivi par Git. Copiez `.env.example` vers `.env`, qui est ignoré.
- Les services écoutent sur `127.0.0.1`. Pour y accéder à distance, passez par un tunnel SSH.
- Utilisez des comptes en lecture seule pour la supervision et vCenter.
- N'exposez jamais une infrastructure réelle à Internet pour une démonstration.
