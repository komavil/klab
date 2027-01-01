# klab — intégration Apache Guacamole (clientless, via guac-tunnel)
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Le backend forge un TOKEN chiffré (AES-256-CBC) consommé par le service
# guac-tunnel (guacamole-lite) qui ouvre la connexion vers guacd. Le mot de passe
# RDP FIXE du rebond (KLAB_REBOND_RDP_PASSWORD) est placé DANS le token chiffré :
# il ne transite jamais en clair vers le navigateur. Clé AES = SHA-256(secret)
# (même dérivation côté tunnel, cf guac-tunnel/server.js).
from __future__ import annotations

import base64
import hashlib
import json
import os
import time
import secrets

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from .config import settings
from .rebond import pour_guacd


def _aes_key() -> bytes:
    if not settings.GUAC_SECRET:
        raise RuntimeError("KLAB_GUAC_SECRET non défini (aucun secret en dur)")
    raw = settings.GUAC_SECRET.encode("utf-8")
    # KLAB_GUAC_SECRET DOIT faire 32 octets (clé AES-256 utilisée telle quelle,
    # comme guacamole-lite). Repli SHA-256 si longueur != 32 (même règle côté tunnel).
    return raw if len(raw) == 32 else hashlib.sha256(raw).digest()


def _pkcs7_pad(data: bytes, block: int = 16) -> bytes:
    pad = block - (len(data) % block)
    return data + bytes([pad]) * pad


TOKEN_TTL_S = 120


def encrypt_token(payload: dict) -> str:
    """Chiffre le payload au format attendu par guacamole-lite."""
    key = _aes_key()
    iv = os.urandom(16)
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    enc = cipher.encryptor()
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    ct = enc.update(_pkcs7_pad(raw)) + enc.finalize()
    envelope = {
        "iv": base64.b64encode(iv).decode("ascii"),
        "value": base64.b64encode(ct).decode("ascii"),
    }
    return base64.b64encode(json.dumps(envelope).encode("utf-8")).decode("ascii")


def build_rdp_token(rebond_ip: str, empreinte: str, securite: str, width: int | None = None, height: int | None = None,
                    domain: str | None = None, password: str | None = None,
                    username: str | None = None) -> str:
    """Token de connexion RDP dynamique vers le rebond (IP relue depuis VCD).

    `empreinte` (SHA-256 du certificat retenu pour ce lab) est obligatoire : guacd la compare avant d'envoyer le mot de
    passe. `securite` vaut « nla » ou « tls », jamais « any » : avec « any », un équipement qui répond à la place du rebond
    peut imposer le chiffrement RDP d'origine, sans certificat, et recevoir le mot de passe.

    `domain` / `password` permettent d'ouvrir la session avec le **compte domaine**
    du lab (`<NETBIOS>\\Administrateur`, mdp propre) au lieu du compte local : sans ça,
    la session s'ouvre en compte local et AUCUNE GPO utilisateur du domaine (outils,
    RDM, perso) ne s'applique (cf. deploy/rebond-session-domaine-2026-11-16.md).

    `username` / `password` permettent en outre de surcharger PAR LAB le compte RDP
    du rebond (champs `rebond_user` / `rebond_pass` édités en administration, persistés
    dans l'override /data). À défaut, repli sur les valeurs globales d'environnement
    (`KLAB_REBOND_RDP_USER` / `KLAB_REBOND_RDP_PASSWORD`). Le mot de passe
    est injecté DANS le token chiffré : il ne transite jamais en clair vers le client.
    """
    if not rebond_ip:
        raise RuntimeError("IP du rebond inconnue")
    if securite not in ("nla", "tls"):
        raise RuntimeError("sécurité RDP inattendue")
    certificat = pour_guacd(empreinte)
    pwd = password if password is not None else settings.REBOND_RDP_PASSWORD
    if not pwd:
        raise RuntimeError("mot de passe RDP du rebond non défini (aucun secret en dur)")
    settings_dict = {
        "hostname": rebond_ip,
        "port": str(settings.REBOND_RDP_PORT),
        "username": username or settings.REBOND_RDP_USER,
        "password": pwd,                            # FIXE, injecté chiffré
        "domain": domain or "",                     # champ domaine séparé (forme prouvée 2026-11-16) ; vide = compte local
        "security": securite,
        "ignore-cert": "false",
        "cert-tofu": "false",                       # guacd ne retient rien lui-même : seule l'empreinte ci-dessous compte
        "cert-fingerprints": certificat,
        "server-layout": "fr-fr-azerty",            # clavier FR AZERTY
        # Presse-papier bidirectionnel poste utilisateur <-> rebond.
        # Guacamole active le presse-papier PAR DÉFAUT ; on le rend explicite. guacd ne
        # désactive que si la valeur vaut "true" (toute autre valeur = actif), donc "false" = actif.
        # `clipboard-encoding` n'existe PAS pour RDP (VNC only) ; la sync réelle avec le presse-papier
        # du navigateur est câblée côté client (rdp-window.html : onclipboard / createClipboardStream).
        "disable-copy": "false",                    # copie bureau distant -> navigateur : AUTORISÉE
        "disable-paste": "false",                   # coller navigateur -> bureau distant : AUTORISÉ
        "normalize-clipboard": "windows",           # cible Windows : normalise les fins de ligne (CRLF)
        "resize-method": "display-update",
        "enable-wallpaper": "true",
        "width": str(width or settings.GUAC_RDP_WIDTH),
        "height": str(height or settings.GUAC_RDP_HEIGHT),
        "dpi": str(settings.GUAC_RDP_DPI),
    }
    # jeton à usage unique et de courte durée (contrôlé par guac-tunnel : processConnectionSettings) : un jeton relevé
    # (journal, historique) ne rouvre pas le bureau plus tard ; la fenêtre RDP en demande un neuf à chaque ouverture
    return encrypt_token({"connection": {"type": "rdp", "settings": settings_dict},
                          "expiration": int(time.time() * 1000) + TOKEN_TTL_S * 1000,
                          "jti": secrets.token_urlsafe(18)})
