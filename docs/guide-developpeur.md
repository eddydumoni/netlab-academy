# Guide de développement

## Démarrer

```bash
python3 -m http.server 8000   # puis http://localhost:8000
npm test                      # Node.js 22 ou plus récent, aucune dépendance
```

## Ajouter un module

1. Écrivez la logique dans `js/plateforme/nom.js`, sans accès à la page.
2. Écrivez la vue dans `js/vues/nom.js` avec `monter(M, rendu, actions)`. Un élément `data-a="action"` appelle la fonction du même nom, puis la page est redessinée. Une action qui renvoie `false` ne redessine rien.
3. Déclarez la vue dans `PAGES` et le lien dans `LIENS`, dans `js/app.js`.
4. Ajoutez les tests dans `test/plateforme.test.js`.

Utilisez toujours le gabarit `` h`…` `` : il échappe les valeurs. Réservez `brut()` à des textes écrits dans le code.

## Ajouter un scénario de module

Un scénario contient `casse` (met l'état en panne), `ok` (vérifie le résultat) et `fix` ou `sol` (la solution). Les tests vérifient que `ok` est faux après `casse`, et vrai après la solution.

## Ajouter un laboratoire réseau ou un incident

Même format que les objets de `js/scenarios.js`. Les points des objectifs totalisent 100, et la solution est rejouée par les tests.

## Ajouter une question

Dans `js/plateforme/questions.js`. La première réponse est la bonne. Rédigez des questions originales : reprendre celles d'un examen Cisco est interdit par son accord de confidentialité.
