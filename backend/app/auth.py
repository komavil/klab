# klab — authentification Keycloak OIDC (Authorization Code Flow)
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# MFA TOTP gérée côté Keycloak. Rôles :
#   - admin : membre d'un des groupes d'administration du portail (sans rapport avec ceux de l'administration de l'appliance) ;
#   - user  : les autres, labs filtrés par leurs groupes `dl-*`.
# Réglages : connexion.py. Lecture des claims et vérification de l'id_token : ksocle.admin.oidc.
from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
import threading
import time
import urllib.parse
from dataclasses import dataclass, field

import httpx
import jwt
from fastapi import HTTPException, Request
from ksocle.admin import lecture as _lecture
from ksocle.admin import oidc as _o
from ksocle.admin.acces import contexte_ca
from ksocle.admin.messages import Refus

from . import connexion
from .config import settings
from .security import sign_session, verify_session

REPONSE_MAX = 1 << 20            # octets d'une réponse du fournisseur OIDC
CLES_TTL = 3600                  # secondes de cache de la découverte et des clés de signature
CLES_RELECTURE = 60              # secondes au moins entre deux relectures demandées par un « kid » inconnu
ETATS_MAX = 1000                 # connexions commencées gardées ; la plus ancienne cède sa place
COOKIE_LIAISON = "klab_oidc"     # lie la connexion au navigateur qui l'a commencée (RFC 6749 § 10.12)

# découverte et clés du fournisseur ; vidés dès que l'émetteur ou l'autorité change
_cache: dict = {}
_verrou = threading.RLock()
# state -> {exp, suivant, nonce, verif, liaison, emetteur}
_etats: dict[str, dict] = {}


@dataclass
class User:
    upn: str
    is_admin: bool = False
    groups: list[str] = field(default_factory=list)
    name: str = ""
    email: str = ""

    @property
    def lab_groups(self) -> list[str]:
        """Groupes dl-* qui conditionnent la visibilité des labs."""
        pref = connexion.cfg()["prefixe_labs"].lower()
        return [g for g in self.groups if g.lower().lstrip("/").startswith(pref)]


def _ensure_site_access(u: "User") -> None:
    """Porte d'entrée du portail.

    Réservé aux membres (admin ∪ ro) dès qu'un groupe d'accès est réglé ; sinon ouvert.
    L'admin passe toujours. Les labs eux-mêmes ne sont pas filtrés par
    ces groupes : admin et RO voient les mêmes labs, seule l'administration diffère."""
    if u.is_admin:
        return
    ro = {g.lower().lstrip("/") for g in connexion.cfg()["groupes_lecture"]}
    if not ro:
        return  # pas de restriction configurée → portail ouvert (défaut)
    if any(g.lower().lstrip("/") in ro for g in u.groups):
        return
    raise HTTPException(403, "Accès au portail réservé aux membres des groupes "
                             "d'accès (admin ou lecture seule).")


def _httpx(ca_pem: str = "") -> httpx.Client:
    """Certificat du fournisseur toujours vérifié : autorités du système, ou la seule autorité privée réglée."""
    return httpx.Client(timeout=15, verify=contexte_ca(ca_pem) if ca_pem else True, headers=_lecture.ENTETES)


def _requete(methode: str, url: str, **k) -> tuple[int, bytes]:
    """Requête au fournisseur OIDC : redirection non suivie, réponse jamais décompressée (CVE-2026-142228), octets reçus
    et durée bornés."""
    try:
        with _httpx(connexion.cfg()["ca_pem"]) as c, c.stream(methode, url, follow_redirects=False, **k) as r:
            return r.status_code, _lecture.lire(r, REPONSE_MAX, time.monotonic() + 30)
    except (httpx.HTTPError, httpx.InvalidURL, _lecture.ReponseRefusee, Refus) as e:
        raise HTTPException(503, f"fournisseur OIDC injoignable ou réponse refusée : {e}") from None


def _json(methode: str, url: str, **k) -> dict:
    code, corps = _requete(methode, url, **k)
    if code != 200:
        raise HTTPException(503, f"fournisseur OIDC : HTTP {code}")
    try:
        d = _lecture.json_de(corps)
    except ValueError:
        d = None
    if not isinstance(d, dict):
        raise HTTPException(503, "fournisseur OIDC : réponse JSON illisible")
    return d


def _discovery() -> dict:
    c = connexion.cfg()
    if not c["emetteur"] or not c["client_id"]:
        raise HTTPException(503, "connexion des utilisateurs non réglée")
    cle = (c["emetteur"], c["ca_pem"])
    with _verrou:
        if _cache.get("cle") == cle and time.monotonic() - _cache["ts"] < CLES_TTL:
            return _cache["meta"]
    meta = _json("GET", c["emetteur"].rstrip("/") + "/.well-known/openid-configuration")
    if str(meta.get("issuer") or "").rstrip("/") != c["emetteur"].rstrip("/"):
        raise HTTPException(503, "fournisseur OIDC : émetteur annoncé différent de celui réglé")
    # émetteur en https : aucun point en clair (code, secret du client et clés de signature)
    if c["emetteur"].startswith("https://") and any(
            isinstance(meta.get(k), str) and not meta[k].startswith("https://")
            for k in ("authorization_endpoint", "token_endpoint", "jwks_uri", "userinfo_endpoint", "end_session_endpoint")):
        raise HTTPException(503, "fournisseur OIDC : adresse en http refusée, l'émetteur est en https")
    with _verrou:
        _cache.clear()
        _cache.update(cle=cle, ts=time.monotonic(), meta=meta)
    return meta


def _cles(meta: dict, forcer: bool = False) -> jwt.PyJWKSet:
    """Clés de signature, par _requete (même autorité que le reste, aucune redirection : CVE-2026-102267) ; un « kid » inconnu
    (`forcer`) provoque une relecture au plus toutes les CLES_RELECTURE secondes (CVE-2026-101917)."""
    with _verrou:
        jwks, ts = _cache.get("jwks"), _cache.get("jwks_ts", 0.0)
        if jwks is not None and time.monotonic() - ts < (CLES_RELECTURE if forcer else CLES_TTL):
            return jwks
        try:
            d = _json("GET", meta["jwks_uri"])
            jwks = jwt.PyJWKSet.from_dict({"keys": [k for k in d["keys"] if isinstance(k, dict) and k.get("use", "sig") == "sig"]})
        except (jwt.PyJWTError, ValueError, KeyError, TypeError, AttributeError):
            raise HTTPException(503, "clés de signature du fournisseur OIDC illisibles") from None
        _cache.update(jwks=jwks, jwks_ts=time.monotonic())
        return jwks


def _admin(groupes: list[str]) -> bool:
    voulus = {g.lower().lstrip("/") for g in connexion.cfg()["groupes_admin"]}
    return any(g.lower().lstrip("/") in voulus for g in groupes)


def _user_from_claims(claims: dict) -> User:
    c = connexion.cfg()
    groupes = [g.lstrip("/") for g in _o.groupes_des_claims(claims, c)[0]]
    return User(upn=_o.nom_utilisateur(claims, c) or "inconnu", is_admin=_admin(groupes), groups=groupes,
                name=str(claims.get("name", "") or claims.get("preferred_username", "")), email=str(claims.get("email", "")))


# --------------------------------------------------------------------------- #
#  Démarrage du flux : URL d'autorisation
# --------------------------------------------------------------------------- #
def _redirection() -> str:
    return settings.PUBLIC_BASE_URL.rstrip("/") + settings.OIDC_REDIRECT_PATH


def build_authorize_url(redirect_after: str = "/", liaison: str = "") -> str:
    meta, c = _discovery(), connexion.cfg()
    state, nonce, verif = secrets.token_urlsafe(24), secrets.token_urlsafe(24), secrets.token_urlsafe(48)
    with _verrou:
        now = time.time()
        for s in [s for s, e in _etats.items() if e["exp"] < now]:
            _etats.pop(s, None)
        while len(_etats) >= ETATS_MAX:
            _etats.pop(next(iter(_etats)))
        _etats[state] = {"exp": now + 600, "suivant": redirect_after, "nonce": nonce, "verif": verif, "emetteur": meta["issuer"],
                         "liaison": hashlib.sha256(liaison.encode()).hexdigest()}
    params = {
        "response_type": "code", "client_id": c["client_id"], "redirect_uri": _redirection(), "scope": c["portees"],
        "state": state, "nonce": nonce, "code_challenge_method": "S256",
        "code_challenge": base64.urlsafe_b64encode(hashlib.sha256(verif.encode()).digest()).decode().rstrip("="),
    }
    point = meta.get("authorization_endpoint")
    if not isinstance(point, str) or not re.match(r"^https?://[^\s/]+", point):
        raise HTTPException(503, "fournisseur OIDC : réponse JSON illisible")
    return f"{point}{'&' if '?' in point else '?'}{urllib.parse.urlencode(params)}"


def build_logout_url() -> str:
    """Déconnexion RP-initiated : ferme AUSSI la session SSO du fournisseur.

    Sans ça, supprimer le seul cookie local ne déconnecte pas du fournisseur : le flux OIDC suivant se ré-authentifie en silence.
    On redirige vers `end_session_endpoint` avec client_id + post_logout_redirect_uri (= portail). Fournisseur injoignable : le
    portail se déconnecte quand même."""
    base = settings.PUBLIC_BASE_URL.rstrip("/") + "/"
    try:
        end = _discovery().get("end_session_endpoint")
    except HTTPException:
        end = None
    if not isinstance(end, str) or not end.startswith(("https://", "http://")):
        return base
    params = {"client_id": connexion.cfg()["client_id"], "post_logout_redirect_uri": base}
    return f"{end}?{urllib.parse.urlencode(params)}"


# --------------------------------------------------------------------------- #
#  Retour du flux : échange du code → id_token validé → cookie de session
# --------------------------------------------------------------------------- #
def exchange_code(code: str, state: str, liaison: str = "", iss: str = "") -> tuple[User, str, str]:
    with _verrou:
        e = _etats.get(state)
        # state à usage unique, rendu seulement au navigateur qui a commencé : un lien de retour forgé n'ouvre pas de session
        if e and hmac.compare_digest(e["liaison"], hashlib.sha256(liaison.encode()).hexdigest()):
            _etats.pop(state, None)
        else:
            e = None
    if not e or e["exp"] < time.time() or len(code) > 4096:
        raise HTTPException(400, "state OIDC invalide ou expiré")
    meta, c = _discovery(), connexion.cfg()
    if meta["issuer"] != e["emetteur"] or (iss and iss != e["emetteur"]):        # réglage changé entre-temps ; RFC 9207
        raise HTTPException(400, "state OIDC invalide ou expiré")
    data = {"grant_type": "authorization_code", "code": code, "redirect_uri": _redirection(), "client_id": c["client_id"],
            "code_verifier": e["verif"]}
    basic = None
    if c["type_client"] != "public":
        if not c["secret"]:
            raise HTTPException(503, "connexion des utilisateurs non réglée")
        methodes = meta.get("token_endpoint_auth_methods_supported") or ["client_secret_basic"]
        if c["auth_client"] == "client_secret_post" or (c["auth_client"] != "client_secret_basic"
                                                        and "client_secret_post" in methodes):      # comme l'administration
            data["client_secret"] = c["secret"]
        else:                                                   # RFC 6749 § 2.3.1 : encodés avant Basic
            basic = (urllib.parse.quote(c["client_id"], safe=""), urllib.parse.quote(c["secret"], safe=""))
    code_http, corps = _requete("POST", str(meta.get("token_endpoint") or ""), data=data, auth=basic)
    if code_http != 200:
        raise HTTPException(401, f"échec échange de code OIDC : HTTP {code_http}")
    try:
        rep = _lecture.json_de(corps)
        id_token = rep.get("id_token")
    except (ValueError, AttributeError):
        rep, id_token = {}, None
    if not isinstance(id_token, str) or not id_token:
        raise HTTPException(401, "id_token absent de la réponse du fournisseur OIDC")
    try:
        try:
            claims = _o.verifier_id_token(id_token, _cles(meta), meta, c["client_id"], e["nonce"])
        except jwt.PyJWKError:                                  # clés renouvelées chez le fournisseur
            claims = _o.verifier_id_token(id_token, _cles(meta, forcer=True), meta, c["client_id"], e["nonce"])
    except jwt.PyJWTError as x:
        raise HTTPException(401, f"id_token refusé : {x}") from None
    user = _user_from_claims(_userinfo(c, meta, claims, rep.get("access_token")))
    cookie = sign_session(
        {"upn": user.upn, "groups": user.groups, "name": user.name, "email": user.email}
    )
    return user, cookie, e["suivant"]


def _userinfo(c: dict, meta: dict, claims: dict, acces) -> dict:
    """Groupes ou nom absents de l'id_token (Authelia) : lus une fois dans UserInfo ; en échec, l'id_token seul."""
    voulus = [*_o.chemins(c["claim_groupes"], c["client_id"]), c["claim_utilisateur"]]
    point = meta.get("userinfo_endpoint")
    if all(_o.lire_chemin(claims, x) is not None for x in voulus) or not isinstance(acces, str) or not acces \
            or not isinstance(point, str):
        return claims
    try:
        return _o.completer_userinfo(claims, _json("GET", point, headers={"Authorization": f"Bearer {acces}"}))
    except HTTPException:
        return claims


# --------------------------------------------------------------------------- #
#  Dépendance FastAPI : utilisateur courant (cookie de session)
# --------------------------------------------------------------------------- #
def current_user(request: Request) -> User:
    if settings.DEV_AUTH:
        return User(upn=settings.DEV_USER, is_admin=settings.DEV_ADMIN,
                    groups=connexion.cfg()["groupes_admin"] if settings.DEV_ADMIN else ["dl-lab-nsx"],
                    name=settings.DEV_USER)
    raw = request.cookies.get(settings.SESSION_COOKIE)
    data = verify_session(raw) if raw else None
    if not data:
        raise HTTPException(401, "non authentifié")
    user = User(
        upn=data["upn"], is_admin=_admin(list(data.get("groups", []))),      # rôle relu à chaque requête : un groupe retiré agit
        groups=list(data.get("groups", [])), name=data.get("name", ""),
        email=data.get("email", ""),
    )
    _ensure_site_access(user)
    return user


def require_admin(request: Request) -> User:
    u = current_user(request)
    if not u.is_admin:
        raise HTTPException(403, "réservé aux administrateurs")
    return u
