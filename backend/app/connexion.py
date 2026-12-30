# klab — réglages de connexion des utilisateurs du portail
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Fournisseur OIDC, groupes admis et préfixe des groupes de labs, lus par le portail.

Appliance : ils sont réglés dans l'administration (page Accès pour le fournisseur, commun aux deux ; page Portail pour les groupes
du portail, distincts de ceux de l'administration) et gardés dans sa base, scellés avec les comptes. L'administration les écrit
dans KLAB_CONNEXION (/run, lecture seule pour ce compte) à son démarrage et à chaque changement ; un fichier changé est relu sans
relancer le portail. Illisible ou absent : personne ne se connecte.

Conteneur : variables KLAB_OIDC_*, KLAB_ADMIN_GROUPS, KLAB_RO_GROUPS, KLAB_LAB_GROUP_PREFIX."""
from __future__ import annotations

import json
import logging
import os
import stat
import threading

from .config import settings
from .env import lire

log = logging.getLogger("klab.connexion")
TAILLE_MAX = 1 << 20
TEXTES = ("emetteur", "client_id", "secret", "type_client", "auth_client", "portees", "claim_groupes", "claim_utilisateur",
          "ca_pem", "prefixe_labs")
LISTES = ("groupes_admin", "groupes_lecture")
FERMEE = {**dict.fromkeys(TEXTES, ""), **{k: [] for k in LISTES}}
_verrou = threading.Lock()
_vue: tuple | None = None                # (état du fichier, réglages)


def chemin() -> str:
    return lire("KLAB_CONNEXION", "") or ""


def _environnement() -> dict:
    ca = ""
    if settings.OIDC_CA_BUNDLE:
        with open(settings.OIDC_CA_BUNDLE, encoding="utf-8") as f:
            ca = f.read(TAILLE_MAX)
    return {"emetteur": settings.OIDC_ISSUER, "client_id": settings.OIDC_CLIENT_ID, "secret": settings.OIDC_CLIENT_SECRET or "",
            "type_client": "confidentiel" if settings.OIDC_CLIENT_SECRET else "public", "auth_client": "auto",
            "portees": settings.OIDC_SCOPES, "claim_groupes": settings.OIDC_GROUPS_CLAIM,
            "claim_utilisateur": settings.OIDC_USERNAME_CLAIM, "ca_pem": ca, "groupes_admin": settings.ADMIN_GROUPS,
            "groupes_lecture": settings.RO_GROUPS, "prefixe_labs": settings.LAB_GROUP_PREFIX}


def _valider(d) -> dict:
    if not isinstance(d, dict) or not all(isinstance(d.get(k), str) for k in TEXTES) \
            or not all(isinstance(d.get(k), list) and all(isinstance(x, str) for x in d[k]) for k in LISTES):
        raise ValueError("format inattendu")
    return {k: d[k] for k in (*TEXTES, *LISTES)}


def _fichier(f: str) -> dict:
    global _vue
    try:
        fd = os.open(f, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        with os.fdopen(fd, "rb") as h:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_size > TAILLE_MAX:
                raise ValueError("fichier ordinaire de 1 Mio au plus attendu")
            etat = (st.st_ino, st.st_mtime_ns, st.st_size)
            with _verrou:
                if _vue is not None and _vue[0] == etat:
                    return _vue[1]
            d = _valider(json.loads(h.read(TAILLE_MAX + 1)))
    except (OSError, ValueError) as e:
        # jamais les réglages d'avant : un groupe retiré pourrait y être encore
        log.error("réglages de connexion illisibles (%s) : connexion fermée", type(e).__name__)
        return FERMEE
    with _verrou:
        _vue = (etat, d)
    return d


def cfg() -> dict:
    f = chemin()
    return _fichier(f) if f else _environnement()


def ecrire(f: str, d: dict) -> None:
    """Par l'administration seulement : remplacement d'un coup, lisible par le groupe du dossier (setgid : klab-portail)."""
    tmp = f"{f}.tmp"
    if os.path.lexists(tmp):
        os.unlink(tmp)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as h:
        os.fchmod(fd, 0o640)
        h.write(json.dumps(_valider(d), ensure_ascii=False, sort_keys=True) + "\n")
    os.replace(tmp, f)
