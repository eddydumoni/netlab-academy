# Déploiement

## GitHub Pages

Le workflow `.github/workflows/site.yml` lance les tests à chaque pull request et à chaque envoi sur `main`. Sur `main`, il publie ensuite `index.html`, `LICENSE`, `css`, `js` et `assets`. Si un test échoue, le site en ligne ne change pas.

Réglage du dépôt : Settings, Pages, Source « GitHub Actions ».

## Mettre à jour le site

1. Travaillez sur une branche, puis ouvrez une pull request.
2. Attendez la réussite des tests.
3. Fusionnez. La publication prend environ une minute.

## Revenir en arrière

```bash
git revert -m 1 IDENTIFIANT_DE_LA_FUSION
git push
```

## Image de partage

LinkedIn garde l'aperçu en mémoire. Après une mise à jour, forcez la relecture avec le Post Inspector : https://www.linkedin.com/post-inspector/

## Intégrations réelles

Elles ne se déploient pas sur GitHub Pages. Voir `integrations/README.md`.
