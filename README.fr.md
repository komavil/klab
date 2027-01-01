# klab

**Des labs VMware Cloud Director à la demande** : choisir un lab, utiliser son bureau dans le navigateur. Version alpha. *[English](README.md)*

| Catalogue de labs | Lab en cours |
|---|---|
| ![Catalogue de labs](docs/images/catalog-fr-dark.png) | ![Lab en cours](docs/images/lab-fr-dark.png) |

## Télécharger

[Dernière version](https://github.com/komavil/klab/releases)

| Système | Fichier |
|---|---|
| VMware vSphere | `klab-<version>.ova` |
| Proxmox VE, Hyper-V, XCP-ng, KVM, serveur physique | `klab-<version>-amd64.iso` |
| Serveur physique, depuis une clé USB | `klab-<version>-usb-amd64.img.xz` |
| Docker | voir plus bas |

Après l'installation, ouvrir `https://<adresse>:5480/`. Le portail est sur `https://<adresse>/`.

Avec Docker, derrière un reverse proxy TLS :

```sh
git clone https://github.com/komavil/klab && cd klab/backend
cp .env.example .env      # adresses, comptes et mots de passe
docker compose up -d --build
```

## Prérequis

VMware Cloud Director avec un catalogue de modèles de vApp, un fournisseur de connexion OIDC, des labs avec une machine Windows ouverte au
Bureau à distance.

## Fonctions

- **Catalogue** par groupe d'utilisateurs
- **Démarrage** avec suivi en direct et file d'attente
- **Bureau Windows** dans le navigateur
- **Certificat du rebond** vérifié avant l'envoi du mot de passe
- **Temps restant** et accès aux machines du lab
- **Limites** et sessions de tous les utilisateurs
- **Connexion unique** : Keycloak, Entra ID et autres
- **Double authentification** des administrateurs
- **Sauvegarde** chiffrée, à la main ou planifiée
- **Thème** : clair ou sombre
- **Langues** : français, anglais

## Documentation

[Ports réseau](docs/ports.md) · [Construction](docs/building.md) · [Journal des versions](CHANGELOG.md)

Construit sur [socle-immuable-debian](https://github.com/komavil/socle-immuable-debian).

## Licence

[AGPL-3.0-or-later](LICENSE) — Gregory Roche et Claude Code. Version 0.0.1-alpha : l'essayer et garder une sauvegarde avant la production.
