# Architecture

L'application est en JavaScript, sans framework, sans serveur et sans compilation. Le moteur ne dépend pas de l'interface : les tests l'exécutent directement avec Node.js.

## Le trajet d'une commande

1. **Console** (`grammaire.js`, `ios.js`, `hote.js`) : la ligne est comparée aux motifs du mode courant. Les abréviations, l'aide `?` et la complétion viennent de ces mêmes motifs.
2. **État** : la commande modifie la configuration de l'équipement. Aucun résultat n'est écrit à l'avance.
3. **Plan de contrôle** (`controle.js`) : les calculs sont refaits à partir de la configuration, dans cet ordre : liens, EtherChannel, spanning tree par VLAN, interfaces de niveau 3, routes statiques, tunnels, OSPF, puis BGP. La fin de la chaîne est répétée jusqu'à stabilité, avec dix passes au maximum.
4. **Plan de données** (`moteur.js`) : une file d'événements, triée par temps simulé, fait avancer chaque trame. ARP, apprentissage MAC, étiquettes 802.1Q, TTL, ACL, NAT et pare-feu sont appliqués à chaque saut.
5. **Affichage** (`topo.js`, `atelier.js`) : la topologie rejoue les trames, et le panneau « Trajet » donne la décision de chaque équipement.

## Validation des missions

Les objectifs sont vérifiés sur une copie du réseau, avec de vrais tests : un ping, une connexion TCP, un voisinage OSPF. Toute configuration qui fonctionne est donc acceptée, même si elle diffère de la solution proposée.

## Mode réel

`reel.js` transforme la topologie en script Bash. Chaque équipement devient un espace réseau Linux, et les câbles sont des paires `veth`. Les routeurs utilisent FRRouting. Les ACL et le PAT deviennent des règles nftables.

Le script indique en tête ce qui n'est pas exporté, comme les règles du pare-feu ou le chiffrement IPsec.
