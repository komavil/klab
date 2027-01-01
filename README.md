# klab

**VMware Cloud Director labs on demand**: pick a lab, use its desktop in the browser. Alpha version. *[Français](README.fr.md)*

| Lab catalog | Running lab |
|---|---|
| ![Lab catalog](docs/images/catalog-en-dark.png) | ![Running lab](docs/images/lab-en-dark.png) |

## Download

[Latest release](https://github.com/komavil/klab/releases)

| System | File |
|---|---|
| VMware vSphere | `klab-<version>.ova` |
| Proxmox VE, Hyper-V, XCP-ng, KVM, physical server | `klab-<version>-amd64.iso` |
| Physical server, from a USB drive | `klab-<version>-usb-amd64.img.xz` |
| Docker | see below |

After installation, open `https://<address>:5480/`. The portal is at `https://<address>/`.

With Docker, behind a TLS reverse proxy:

```sh
git clone https://github.com/komavil/klab && cd klab/backend
cp .env.example .env      # addresses, accounts and passwords
docker compose up -d --build
```

## Requirements

VMware Cloud Director with a catalog of vApp templates, an OIDC sign-in provider, labs with a Windows machine open to Remote Desktop.

## Features

- **Catalog** by user group
- **Start** with live progress and queue
- **Windows desktop** in the browser
- **Jump host certificate** checked before the password is sent
- **Remaining time** and access to the lab machines
- **Limits** and sessions of all users
- **Single sign-on**: Keycloak, Entra ID and others
- **Two-factor codes** for administrators
- **Backup**, encrypted, by hand or scheduled
- **Theme**: light or dark
- **Languages**: English, French

## Documentation

[Network ports](docs/ports.en.md) · [Build](docs/building.md) · [Changelog](CHANGELOG.md)

Built on [socle-immuable-debian](https://github.com/komavil/socle-immuable-debian).

## License

[AGPL-3.0-or-later](LICENSE) — Gregory Roche and Claude Code. Version 0.0.1-alpha: try it and keep a backup before production.
