# klab — chiffrement au repos + cookies de session signés
# SPDX-License-Identifier: AGPL-3.0-or-later
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import time

from cryptography.fernet import Fernet, InvalidToken

from .config import settings


# --------------------------------------------------------------------------- #
#  Clé Fernet (chiffrement des secrets de lab au repos : vm_access.access_pwd)
# --------------------------------------------------------------------------- #
def _derive_fernet_key(passphrase: str) -> bytes:
    """Dérive une clé Fernet (urlsafe base64 de 32 octets) depuis une passphrase."""
    digest = hashlib.sha256(passphrase.encode("utf-8")).digest()
    return base64.urlsafe_b64encode(digest)


def _load_or_create_fernet() -> Fernet:
    # 1) passphrase explicite dans l'environnement
    if settings.SECRET_KEY:
        return Fernet(_derive_fernet_key(settings.SECRET_KEY))
    # 2) clé persistée (0600) générée au premier démarrage
    kf = settings.SECRET_KEY_FILE
    try:
        if kf.exists():
            return Fernet(kf.read_bytes().strip())
    except Exception:
        pass
    key = Fernet.generate_key()
    try:
        kf.parent.mkdir(parents=True, exist_ok=True)
        # création atomique en 0600
        fd = os.open(str(kf), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(key)
    except FileExistsError:
        return Fernet(kf.read_bytes().strip())
    except Exception:
        # dernier recours : clé en mémoire (perdue au redémarrage) — loggé par l'appelant
        pass
    return Fernet(key)


_fernet = _load_or_create_fernet()


def encrypt_secret(plaintext: str) -> str:
    if plaintext is None:
        plaintext = ""
    return _fernet.encrypt(plaintext.encode("utf-8")).decode("ascii")


def decrypt_secret(token: str) -> str:
    if not token:
        return ""
    try:
        return _fernet.decrypt(token.encode("ascii")).decode("utf-8")
    except InvalidToken:
        # Jeton chiffré avec une AUTRE clé Fernet (clé changée / volume réinitialisé) :
        # loggé pour ne pas masquer un mot de passe vide silencieux.
        print("[security] decrypt_secret: jeton invalide (clé Fernet différente ?)", flush=True)
        return ""
    except Exception as e:  # noqa: BLE001
        print(f"[security] decrypt_secret: échec {e!r}", flush=True)
        return ""


# --------------------------------------------------------------------------- #
#  Cookie de session signé (HMAC-SHA256) — porte l'identité OIDC résolue
# --------------------------------------------------------------------------- #
def _session_key() -> bytes:
    sk = settings.SESSION_SECRET or settings.SECRET_KEY
    if not sk:
        # dérive depuis la clé Fernet pour rester fonctionnel en dev ; en prod,
        # KLAB_SESSION_SECRET doit être fourni (documenté dans .env.example).
        sk = _fernet._signing_key.hex()  # type: ignore[attr-defined]
    return hashlib.sha256(sk.encode("utf-8")).digest()


def sign_session(payload: dict) -> str:
    body = dict(payload)
    body.setdefault("iat", int(time.time()))
    raw = json.dumps(body, separators=(",", ":"), sort_keys=True).encode("utf-8")
    b = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    sig = hmac.new(_session_key(), b.encode("ascii"), hashlib.sha256).hexdigest()[:32]
    return f"{b}.{sig}"


def verify_session(token: str) -> dict | None:
    if not token or "." not in token:
        return None
    b, sig = token.rsplit(".", 1)
    expected = hmac.new(_session_key(), b.encode("ascii"), hashlib.sha256).hexdigest()[:32]
    if not hmac.compare_digest(sig, expected):
        return None
    try:
        pad = "=" * (-len(b) % 4)
        data = json.loads(base64.urlsafe_b64decode(b + pad))
    except Exception:
        return None
    iat = int(data.get("iat", 0))
    if iat and (time.time() - iat) > settings.SESSION_TTL:
        return None
    return data
