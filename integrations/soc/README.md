# Alimenter le SOC avec de vrais journaux

Le module SOC lit des fichiers. Il n'écoute pas le réseau : la capture et la collecte restent le travail des outils ci-dessous. Importez ensuite le fichier dans l'onglet « Importer ». Il est analysé dans le navigateur et n'est envoyé nulle part.

| Outil | Rôle | Fichier à importer |
| --- | --- | --- |
| OpenSSH | Connexions | `journalctl -u ssh -o short-iso > ssh.log` ou `/var/log/auth.log` |
| Suricata | IDS et IPS | `/var/log/suricata/eve.json` |
| Zeek | Métadonnées de flux | `conn.log`, avec `@load policy/tuning/json-logs` |
| Wazuh | Agents et corrélation | `/var/ossec/logs/alerts/alerts.json` |
| Graylog | Centralisation | Export d'une recherche, une ligne brute par message |

## Suricata, en écoute sur une interface de lab

```bash
apt install -y suricata suricata-update
suricata-update
suricata -T -c /etc/suricata/suricata.yaml          # contrôle la configuration
systemctl restart suricata
tail -f /var/log/suricata/eve.json
```

N'écoutez que des réseaux dont vous avez la charge, ou avec l'accord écrit de leur responsable.

## Envoyer les journaux d'un équipement Cisco vers Graylog

```
service timestamps log datetime msec localtime show-timezone
logging host 192.0.2.50 transport udp port 1514
logging trap informational
logging source-interface Loopback0
```

Dans Graylog : System, Inputs, puis « Syslog UDP » sur le port 1514.

## Données personnelles

Un journal contient des adresses IP et des noms de comptes. Limitez la durée de conservation, et ne publiez jamais un vrai journal dans un dépôt ou une capture d'écran.
