# SafeStream

> Un coffre-fort numérique **local** pour ranger tes identifiants. Un fichier chiffré, un mot de passe maître, aucun compte en ligne.

![La salle des coffres : chaque identifiant occupe un casier numéroté](docs/salle.png)

## Démarrer

Il faut [uv](https://docs.astral.sh/uv/), qui installe Python si besoin.

```bash
git clone https://github.com/M7-kode/SafeStream.git
cd SafeStream
uv run safestream
```

Le navigateur s'ouvre sur `http://127.0.0.1:8421`. La première fois, choisis un mot de passe maître d'au moins 12 caractères.

> **Il n'existe aucun moyen de le récupérer.** Si tu l'oublies, le contenu du coffre est perdu.

| Option | Effet |
|---|---|
| `--fichier CHEMIN` | utiliser un autre fichier de coffre |
| `--port 8422` | changer de port |
| `--delai 10` | fermer après 10 minutes sans activité (5 par défaut) |
| `--sans-navigateur` | ne pas ouvrir le navigateur |

## Ce qu'il fait

- Range nom, identifiant, mot de passe, adresse et note dans des casiers numérotés.
- Fabrique des mots de passe de 12 à 64 caractères, sans caractères qui se confondent (`l`, `1`, `O`, `0`).
- Signale les mots de passe réutilisés ou trop faciles à deviner.
- Copie sans afficher, puis efface le presse-papiers après 30 secondes.
- Se referme seul après 5 minutes sans activité.
- Importe les exports CSV de Firefox, Chrome, Edge et Bitwarden.

## Sauvegarder

Tout tient dans un fichier : `~/.local/share/safestream/coffre.json`. Copie-le sur une clé USB : il est chiffré. Pour l'ouvrir ailleurs : `uv run safestream --fichier /chemin/coffre.json`.

Après un changement de mot de passe maître, les anciennes copies s'ouvrent toujours avec l'ancien.

## Comment c'est protégé

```
mot de passe maître ──scrypt──▶ clé de 256 bits ──AES-256-GCM──▶ coffre.json
                    (lent exprès)                (chiffre et signe)
```

- **scrypt** demande environ 128 Mo de mémoire par essai : deviner le mot de passe en masse coûte cher.
- **AES-256-GCM** chiffre tout, noms des sites compris, et refuse un fichier modifié.
- **Écriture en deux temps** : le nouveau fichier est écrit à côté, puis échangé. Une coupure de courant ne laisse pas un coffre à moitié écrit.
- **Serveur local** : il n'écoute que sur cet ordinateur et vérifie `Host`, `Origin` et un cookie de session, pour qu'un site ouvert dans un autre onglet ne puisse pas lui parler.

### Ce qu'il ne protège pas

- Un ordinateur déjà infecté : un logiciel espion peut lire le clavier et la mémoire.
- Une session laissée ouverte, coffre ouvert.
- Le presse-papiers si tu ne reviens pas sur la page : le navigateur n'autorise l'effacement que lorsqu'elle est active. Un gestionnaire d'historique du presse-papiers garde aussi sa propre copie.

Ce projet n'a pas été audité par un spécialiste. Pour des comptes critiques, préfère un gestionnaire reconnu.

## Le code

```
safestream/
  coffre.py          chiffrement, fichier, casiers
  secrets_utiles.py  générateur, détection de faiblesse, import CSV
  serveur.py         serveur local et ses contrôles
  web/               interface (HTML, CSS, JavaScript, sans framework)
tests/               uv run pytest
```

Une seule dépendance : [`cryptography`](https://cryptography.io). Développé et testé sous Linux.

## Direction artistique

Une salle des coffres : porte ronde et volant de laiton, mur d'acier brossé, plaques numérotées, tiroir garni de feutre vert. Rokkitt pour la gravure ; Atkinson Hyperlegible pour le reste, car elle distingue bien les caractères proches, ce qui compte quand on recopie un mot de passe. Polices sous licence OFL.

## Licence

[MIT](LICENSE). Malick Aminou, [@M7-kode](https://github.com/M7-kode).
