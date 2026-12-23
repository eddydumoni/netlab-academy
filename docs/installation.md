# Installation

## Utiliser le site en ligne

Rien à installer : https://eddydumoni.github.io/netlab-academy/

La progression est gardée dans le navigateur.

## Lancer la plateforme sur son poste

Il faut Git et Python 3.

```bash
git clone https://github.com/eddydumoni/netlab-academy.git
cd netlab-academy
python3 -m http.server 8000
```

Ouvrez http://localhost:8000. Ouvrir `index.html` par un double-clic ne suffit pas : les navigateurs refusent de charger les modules JavaScript de cette façon.

## Lancer les tests

Il faut Node.js 22 ou plus récent. Aucune dépendance n'est à installer.

```bash
npm test
```

## Lancer le mode réel

À faire en root, sur une machine Debian ou Ubuntu de test, jamais sur un serveur en production.

1. Construisez une topologie dans le bac à sable.
2. Ouvrez la page « Mode réel » et copiez le script.
3. Sur la machine de test :

```bash
apt install -y frr iproute2 nftables tcpdump traceroute python3
nano lab.sh        # collez le script
bash lab.sh        # crée le laboratoire
```

4. Attendez 30 à 60 secondes que OSPF et BGP convergent, puis ouvrez la console d'un routeur :

```bash
ip netns exec nl-r1 vtysh -N nl-r1 -c "show ip route"
```

5. Supprimez le laboratoire :

```bash
bash lab.sh stop
```

## Dépannage

| Symptôme | Cause probable | Solution |
| --- | --- | --- |
| Page bloquée sur « Chargement du laboratoire » | Fichier ouvert sans serveur web | Utiliser `python3 -m http.server` |
| « FRRouting est absent » | Paquet `frr` manquant | `apt install frr` |
| Aucune route OSPF ou BGP | Convergence en cours | Attendre une minute |
| « Unknown device type » ou « Operation not supported » | Noyau sans pont Linux ou sans VLAN | Utiliser une VM Debian complète |
