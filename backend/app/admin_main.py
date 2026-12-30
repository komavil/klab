# SPDX-License-Identifier: AGPL-3.0-or-later
"""klab : administration de l'appliance immuable (service klab, https://<adresse>:5480/).

Administration commune ksocle (comptes locaux + TOTP, OIDC, Active Directory, jetons, sessions, assistant, audit, configuration,
alertes, sauvegarde planifiée, Sécurité, Ports, À propos) et page « Système immuable » commune (ksocle.appliance.page).

Propre à klab (/api/v1/klab/*) : réglages du portail (VCD, vCenter, rebond, quotas, secrets : configuration signée par le moteur
root ; groupes du portail : acces_portail.py) et sauvegardes .kbak de l'appliance (base PostgreSQL, labs, réglages et secrets).

Deux secrets distincts : le compte de l'interface ouvre la session ; le MOT DE PASSE DE L'APPLIANCE confirme, avec le nom de la
machine, chaque action sensible, et le moteur root le vérifie seul.

Le portail (app.main) tourne sous un autre compte (klab-portail) ; ce service ne reçoit aucun de ses secrets VCD ou vCenter."""
from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import re
import tempfile
import threading
import time
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

import ksocle
from ksocle import apropos
from ksocle.admin import Refus, Socle, assainir_au_demarrage, messages
from ksocle.admin.routes import langue, lire_ports_js
from ksocle.appliance import page as page_immuable
from ksocle.appliance import sante as sante_service
from ksocle.appliance import travaux
from ksocle.assistant import Assistant, Etape

from . import certificats
from .acces_portail import AccesPortail
from .admin_ctl import appli as _appli
from .version import COMMIT, VERSION

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
log = logging.getLogger("klab.admin")

STATIQUE = Path(__file__).parent / "static_admin"
NOM_KBAK = re.compile(r"^[A-Za-z0-9._-]{1,120}\.kbak$")
CODE_RE = re.compile(r"[a-z0-9-]{1,64}")
SECTIONS = ("portail", "vcd", "vcenter", "rebond", "quotas", "secrets")      # configuration signée
TAILLE_JSON = 1 << 20
TAILLE_MAX_KBAK = 8 << 30
RESERVE_DONNEES = 1 << 30
ENVOIS = ("/api/v1/immuable/maj/envoi/", "/api/v1/klab/backups/upload/")
CONFIRMATIONS_MAX = 10                  # essais de confirmation par compte sur 5 minutes (le moteur compte aussi)
NIVEAUX = {"danger": "crit", "warning": "warn", "warn": "warn", "info": "info"}

TITRES_ALERTES = {
    "klab.portail": ("Portail à configurer : fournisseur OIDC, adresse et VCD", "Portal to configure: OIDC provider, address and VCD"),
    **{f"klab.cert.{k}": t for k, t in certificats.TEXTES.items()},
    "klab.moteur": ("Système immuable injoignable : {e}", "Immutable system unreachable: {e}"),
}

_verrou_envoi = threading.Lock()
_en_envoi: set[str] = set()
_confirmations: dict[str, list[float]] = {}


# sauvegardes de l'application : la base du portail peut être longue à copier
page_immuable.DELAI.update(sauvegarde_creer=1800, sauvegarde_planifiee=1800, sauvegarde_apercu=900, sauvegarde_restaurer=3600,
                           sauvegarde_phrase_definir=120, sauvegarde_supprimer=60)


async def appeler(action: str, **args):
    return await asyncio.to_thread(immuable.appeler, action, **args)


def appeler_sync(action: str, **args):
    """Hors d'une route : RuntimeError avec le motif du moteur."""
    try:
        return immuable.appeler(action, **args)
    except HTTPException as e:
        raise RuntimeError(str(e.detail)[:300]) from None


# ============================================================================================== socle commun (ksocle)
_a = _appli()
assainir_au_demarrage(_a.nom, _a.base)          # base écrite machine éteinte : nettoyée avant de l'ouvrir (ksocle.sceau)
SAUVEGARDES = Path(_a.donnees) / "sauvegardes"
socle = Socle(_a, TITRES_ALERTES)
portail = AccesPortail(socle)
socle.publiques |= {"/api/v1/health"}
# liste des sauvegardes : opérateur ; tout le reste de /api/v1/klab : administrateur
socle.regles[:0] = [
    (("GET", "HEAD"), "/api/v1/klab/backups/", "admin"),      # téléchargement d'un .kbak (secrets chiffrés)
    (("GET", "HEAD"), "/api/v1/klab/backups", "operator"),
    (None, "/api/v1/klab", "admin"),
]
# administration du système et du portail : une personne, jamais un jeton d'API
socle.humains.append((("POST", "PUT", "PATCH", "DELETE"), "/api/v1/immuable", False))
socle.humains.append((("POST", "PUT", "PATCH", "DELETE"), "/api/v1/klab", False))


# --- sauvegarde de l'application : le .kbak de l'appliance (moteur root : pg_dump, labs, configuration, secrets),
#     planifié et envoyé vers une destination par ksocle ; fichiers locaux = <données>/sauvegardes
# Phrase des sauvegardes planifiées : détenue par root (action confirmée sauvegarde_phrase_definir), jamais par ce
# service, qui ne doit pas pouvoir ouvrir un fichier contenant tous les secrets du portail (revue A1 / S2-1).
# ksocle exige une phrase scellée chez lui pour activer la planification : il reçoit ce marqueur, qui ne chiffre rien.
MARQUEUR_PHRASE = "phrase-detenue-par-le-moteur-root"


def _creer(phrase: str | None = None, dossier: Path | None = None) -> tuple[Path, dict]:
    """Remplace Sauvegarde.creer de ksocle : la sauvegarde planifiée (et « Sauvegarder maintenant ») est faite par le
    moteur root, chiffrée par la phrase détenue par root ; une phrase passée par l'appelant est ignorée. Le fichier
    est rangé dans le dossier local des sauvegardes."""
    r = appeler_sync("sauvegarde_planifiee", auteur="planification")
    chemin = SAUVEGARDES / r["nom"]
    if dossier is not None and Path(dossier) != SAUVEGARDES:
        Path(dossier).mkdir(parents=True, exist_ok=True)
        cible = Path(dossier) / r["nom"]
        os.replace(chemin, cible)
        chemin = cible
    return chemin, dict(r.get("entete") or {}, sha256=(r.get("entete") or {}).get("sha256", ""))


SAUVEGARDES.mkdir(parents=True, exist_ok=True)
for _f in SAUVEGARDES.glob(".envoi-*"):    # envois interrompus par un arrêt du service (revue A4)
    with contextlib.suppress(OSError):
        _f.unlink()
socle.sauvegarde.fichiers = SAUVEGARDES
socle.sauvegarde.creer = _creer
# sauvegarde planifiée pendant une mise en service : au tour suivant, au lieu d'être refusée par le moteur et perdue pour la
# journée
_tour_sauvegarde = socle.sauvegarde.tour
socle.sauvegarde.tour = lambda: None if travaux.en_pause() else _tour_sauvegarde()
_poser_sauvegarde = socle.sauvegarde.poser
messages.MESSAGES.setdefault("appbackup.phrase_root", (
    "La phrase des sauvegardes se définit dans Sauvegardes de l'appliance (confirmée par le mot de passe de "
    "l'appliance).", "The backup passphrase is set in the appliance Backups page (confirmed by the appliance "
                     "password)."))


def _poser_sauvegarde_klab(corps, *a, **k):
    """PUT /api/v1/appbackup : la phrase ne se règle pas ici (page Sauvegardes, confirmée par root)."""
    if isinstance(corps, dict) and corps.get("phrase") not in (None, MARQUEUR_PHRASE):
        raise Refus(409, "appbackup.phrase_root")
    return _poser_sauvegarde(corps, *a, **k)


socle.sauvegarde.poser = _poser_sauvegarde_klab
# la restauration fichier par fichier de ksocle ne convient pas à une base PostgreSQL : jamais proposée par
# l'assistant ; la restauration passe par /api/v1/klab/backups/{nom}/restore (moteur root, confirmation)
_setup_status = socle.acces.setup_status
socle.acces.setup_status = lambda: dict(_setup_status(), restore=False, enrolment_hint="klab-ctl enroll-code (console)")


# --- alertes : celles du système immuable (moteur root) et la configuration du portail
def _portail_pret(conf: dict) -> bool:
    return bool(portail.pret() and (conf.get("portail") or {}).get("url_publique") and (conf.get("vcd") or {}).get("url"))


def _problemes() -> list[dict]:
    try:
        al = appeler_sync("alertes") or {}
        conf = appeler_sync("config_courante") or {}
    except RuntimeError as e:
        return [{"cle": "klab.moteur", "niveau": "crit", "code": "klab.moteur", "params": {"e": str(e)[:200]}}]
    out = []
    for code, a in sorted(al.items()):
        if not isinstance(a, dict) or not CODE_RE.fullmatch(code) or code == "klab-a-configurer":
            continue
        cle = f"klab.socle.{code}"
        socle.alertes.titres.setdefault(cle, (str(a.get("titre") or code)[:200] + " : {m}",
                                              str(a.get("titre_en") or code)[:200]))
        out.append({"cle": cle, "niveau": NIVEAUX.get(a.get("niveau"), "warn"), "code": cle,
                    "params": {"m": str(a.get("message") or "")[:300]}})
    if not _portail_pret(conf):
        out.append({"cle": "klab.portail", "niveau": "info", "code": "klab.portail", "params": {}})
    return out + _certificats(conf)


CERT_RELECTURE = 600                    # secondes entre deux lectures d'un même certificat ; tout de suite si la configuration change
_cert_vus: dict[str, tuple] = {}


def _certificats(conf: dict) -> list[dict]:
    """VCD et vCenter : certificat à approuver ou changé (certificats.py)."""
    out = []
    for service, nom in certificats.SERVICES.items():
        c = {k: (conf.get(service) or {}).get(k) for k in ("url", "host", "empreinte", "ca_pem")}
        vu = _cert_vus.get(service)
        if not vu or vu[0] != c or not 0 <= time.monotonic() - vu[1] < CERT_RELECTURE:
            vu = _cert_vus[service] = (c, time.monotonic(), certificats.probleme(c))
        if vu[2]:
            etat, d = vu[2]
            out.append({"cle": f"klab.cert.{service}.{etat}", "niveau": "crit", "code": f"klab.cert.{etat}",
                        "params": {"s": nom, **d}})
    return out


socle.alertes.verifier = _problemes


# --- Ports (page Infrastructure › Ports) : données générées par tools/docs/schema-ports.py
socle.ports = lambda: lire_ports_js(STATIQUE / "ports-data.js")


# --- assistant de configuration (bouton « Setup ») : étapes de l'appliance puis étapes communes
def _conf() -> dict:
    try:
        return appeler_sync("config_courante") or {}
    except RuntimeError:
        return {}


def _identite() -> dict:
    return _conf().get("identite") or {}


_communes = {e.id: e for e in Assistant.communes(
    "reseau", "heure", "dns", "syslog", "acces", "sauvegarde", "alertes", "maj",
    routes={"reseau": "#/immuable", "heure": "#/immuable", "dns": "#/immuable", "syslog": "#/immuable",
            "acces": "#/access", "sauvegarde": "#/appbackup", "alertes": "#/alerts", "maj": "#/immuable"},
    verifier={"reseau": lambda: bool(_identite().get("interfaces")),       # posé au déploiement (OVF, DHCP ou installateur)
              "heure": lambda: bool(_identite().get("ntp")),
              "dns": lambda: bool(_identite().get("dns")),
              "syslog": lambda: bool(_conf().get("syslog")),
              "sauvegarde": lambda: bool(socle.sauvegarde.cfg()["planif"]["actif"]),
              "alertes": lambda: bool(socle.alertes.cfg().get("actif"))})}
_communes["syslog"].facultative = True
socle.etapes_assistant([
    _communes["reseau"], _communes["heure"], _communes["dns"], _communes["syslog"], _communes["acces"],
    Etape("portail", {"fr": "Portail : connexion et VCD", "en": "Portal: sign-in and VCD"},
          route="#/klab-portal",
          aide={"fr": "Fournisseur OIDC (page Accès), groupes du portail, adresse, VCD et rebond (ou restauration).",
                "en": "OIDC provider (Access page), portal groups, address, VCD and jump host (or a restore)."},
          verifier=lambda: _portail_pret(_conf())),
    _communes["sauvegarde"], _communes["alertes"], _communes["maj"],
])


# ============================================================================================== application
@asynccontextmanager
async def cycle(app: FastAPI):
    socle.demarre = time.time()
    travaux.surveiller("klab")
    app.state.taches = taches = [
        asyncio.create_task(sante_service.relancee(socle.maj.boucle)), asyncio.create_task(socle.alertes.boucle()),
        asyncio.create_task(socle.sauvegarde.boucle()), asyncio.create_task(sante_service.relancee(socle.securite.boucle)),
        asyncio.create_task(sante_service.relancee(socle.coupure.boucle)), asyncio.create_task(portail.boucle())]
    yield
    for t in taches:
        t.cancel()


app = FastAPI(title="klab administration", docs_url=None, redoc_url=None, openapi_url=None, lifespan=cycle)


@app.middleware("http")
async def _taille(request: Request, suite):
    """Corps JSON de 1 Mio au plus (les envois de fichiers ont leurs propres bornes) ; réponses de l'API jamais en
    cache."""
    p = request.url.path
    if request.method not in ("GET", "HEAD") and not p.startswith(ENVOIS):
        try:
            n = int(request.headers.get("content-length") or 0)
        except ValueError:
            n = TAILLE_JSON + 1
        if n > TAILLE_JSON or request.headers.get("transfer-encoding"):
            return JSONResponse({"detail": "corps de requête trop grand (1 Mio au plus)"}, status_code=413)
    rep = await suite(request)
    if p.startswith("/api/"):
        rep.headers.setdefault("Cache-Control", "no-store")
    return rep


def ident(request: Request):
    return request.state.identite


def acteur(request: Request) -> str:
    i = ident(request)
    return f"{i.methode}:{i.utilisateur}"[:120] if i else "?"


def _ip(request: Request) -> str:
    return request.client.host if request.client else "?"


def audit(request: Request, action: str, objet: str = "", detail=None, resultat: str = "ok") -> None:
    i = ident(request)
    socle.audit.ecrire(i.utilisateur if i else "?", i.methode if i else "", action, objet, detail, resultat,
                       _ip(request))


async def corps(request: Request) -> dict:
    try:
        c = await request.json()
    except Exception:  # noqa: BLE001 - corps illisible
        c = None
    if not isinstance(c, dict):
        raise HTTPException(400, "corps JSON (objet) attendu")
    return c


def confirmation(b: dict, request: Request, qui: str | None = None) -> dict:
    """Confirmation transmise au moteur root, qui la vérifie SEUL (nom réel de la machine, empreinte du mot de passe de
    l'appliance) ; le service borne seulement les essais, par compte (qui : compte de l'assistant, hors session)."""
    qui = qui or acteur(request)
    t = time.time()
    essais = [x for x in _confirmations.get(qui, []) if t - x < 300]
    if len(essais) >= CONFIRMATIONS_MAX:
        raise HTTPException(429, "trop d'essais de confirmation : réessayer dans quelques minutes")
    machine = str(b.get("confirm") or "").strip().lower()
    pw = b.get("password")
    if not machine or not isinstance(pw, str) or not pw or len(machine) > 64 or len(pw) > 256:
        raise HTTPException(400, "confirmation : nom de la machine et mot de passe de l'appliance")
    essais.append(t)
    _confirmations[qui] = essais
    return {"machine": machine, "utilisateur": qui.split(":", 1)[-1], "secret": pw}


async def confirme(request: Request, action: str, **args):
    r = await appeler(action, **args)
    _confirmations.pop(acteur(request), None)
    audit(request, f"klab.{action}", str(args.get("nom") or args.get("n") or args.get("version") or ""))
    return r


# ---------------------------------------------------------------------------------------------- routes prioritaires
# (déclarées avant socle.installer : elles remplacent les routes communes de même chemin)
@app.get("/api/v1/health")
def sante():
    return sante_service.reponse({"status": "ok", "version": VERSION}, [lambda: socle.stock.reglage("oidc")],
                                 getattr(app.state, "taches", ()), garde=socle.garde)


@app.get("/api/v1/about")
async def a_propos():
    m = socle.maj.a_propos()
    return {**apropos.donnees("klab", VERSION, titre="klab", description={
        "fr": "Portail self-service de labs VMware Cloud Director : catalogue, déploiement, bureau RDP dans le "
              "navigateur, destruction.",
        "en": "Self-service VMware Cloud Director lab portal: catalog, deployment, in-browser RDP desktop, teardown."},
        extra={"commit": COMMIT, "edition": "immuable"}),
        "auteurs": m["auteurs"], "licence": m["licence"], "url_licence": m["url_licence"], "ksocle": m["ksocle"],
        "url_ksocle": m["url_ksocle"], "nom": "klab", "maj": socle.maj.resume(), "aide": socle.aide}


def _refus_restauration_commune():
    raise HTTPException(409, "restauration par l'écran Sauvegardes de l'appliance (moteur root, confirmation) : "
                             "/api/v1/klab/backups/<nom>/restore")


@app.post("/api/v1/appbackup/create", include_in_schema=False)
async def _refus_creation_commune():
    """Création avec une phrase choisie par l'appelant : seulement par /api/v1/klab/backups (confirmée par root) ;
    la sauvegarde planifiée (« Lancer maintenant ») reste sur /api/v1/appbackup/run, chiffrée par la phrase de root."""
    raise HTTPException(409, "sauvegarde avec une phrase choisie : écran Sauvegardes de l'appliance (confirmation), "
                             "/api/v1/klab/backups")


@app.put("/api/v1/setup/appbackup", include_in_schema=False)
async def setup_sauvegarde(request: Request):
    """Étape Sauvegarde de l'assistant : la phrase saisie est remise au moteur root (même action confirmée que la page
    Sauvegardes : nom de la machine et mot de passe de l'appliance, champs ajoutés à l'étape par l'interface) ; ksocle
    reçoit le marqueur et règle la planification et la destination. Sans phrase : planification seule."""
    b = await corps(request)
    i = await asyncio.to_thread(socle.acces.setup_identite, str(b.get("session", "")))
    reste = {k: v for k, v in b.items() if k not in ("session", "confirm", "password")}
    phrase = reste.get("phrase")
    if phrase not in (None, "", MARQUEUR_PHRASE):
        if not isinstance(phrase, str) or not 12 <= len(phrase) <= 1024:
            raise HTTPException(400, "phrase de chiffrement : 12 caractères au moins")
        if reste.get("phrase_confirmation") not in (None, phrase):
            raise HTTPException(400, "les deux saisies de la phrase diffèrent")
        qui = f"setup:{i.utilisateur}"[:120]
        c = confirmation(b, request, qui)
        await appeler("sauvegarde_phrase_definir", phrase=phrase, auteur=qui, confirmation=c)
        _confirmations.pop(qui, None)
        socle.audit.ecrire(i.utilisateur, i.methode, "klab.sauvegarde_phrase_definir", "", None, "ok", _ip(request))
        await asyncio.to_thread(socle.sauvegarde._sceller, "appbackup-phrase", MARQUEUR_PHRASE)
        reste["phrase"] = reste["phrase_confirmation"] = MARQUEUR_PHRASE
    else:
        reste.pop("phrase", None)
        reste.pop("phrase_confirmation", None)
    return await asyncio.to_thread(_poser_sauvegarde, reste, i, _ip(request))


for _c in ("/api/v1/appbackup/restore/upload", "/api/v1/appbackup/restore/fetch",
           "/api/v1/appbackup/restore/preview", "/api/v1/appbackup/restore/apply",
           "/api/v1/setup/restore/upload", "/api/v1/setup/restore/list", "/api/v1/setup/restore/fetch",
           "/api/v1/setup/restore/preview", "/api/v1/setup/restore/apply"):
    app.add_api_route(_c, _refus_restauration_commune, methods=["POST"], include_in_schema=False)


@app.delete("/api/v1/appbackup/files/{nom}")
async def sauvegarde_supprimer_commune(nom: str, request: Request):
    """Suppression d'une sauvegarde locale : confirmée par le mot de passe de l'appliance (moteur root)."""
    return await sauvegarde_supprimer(nom, request)


# ============================================================================================== routes klab
# ---------------------------------------------------------------------------------------------- portail
@app.get("/api/v1/klab/portal")
async def portail_lire():
    """Réglages signés (secrets : « défini » seulement) et groupes du portail."""
    d = await appeler("config_courante")
    return {"n": d.get("n"), **{k: d[k] for k in SECTIONS}, "labs": d["labs"], "acces": await asyncio.to_thread(portail.lire),
            "oidc": {"emetteur": (await asyncio.to_thread(socle.acces.oidc_cfg))["emetteur"]}}


@app.put("/api/v1/klab/portal")
async def portail_ecrire(request: Request):
    b = await corps(request)
    modif = {k: v for k, v in b.items() if k in SECTIONS}
    inconnues = set(b) - set(SECTIONS) - {"confirm", "password", "motif"}
    if inconnues:
        raise HTTPException(400, "sections inconnues : " + ", ".join(sorted(inconnues))[:200])
    c = confirmation(b, request)
    return await confirme(request, "config_ecrire", modif=modif, confirmation=c, auteur=acteur(request),
                          motif=str(b.get("motif") or "")[:200] or "réglages du portail")


@app.put("/api/v1/klab/portal/access")
async def portail_acces(request: Request):
    """Groupes du portail : ils ouvrent un accès, l'identité est redemandée (comme pour la page Accès)."""
    b = await corps(request)
    preuve = await asyncio.to_thread(socle.acces.reauth, ident(request), b.pop("reauth_password", None), request.cookies,
                                     _ip(request), False)
    r = await asyncio.to_thread(portail.poser, b, preuve)
    audit(request, "klab.portail_acces", "", r)
    return r


@app.post("/api/v1/klab/portal/certificate")
async def portail_certificat(request: Request):
    """Certificat présenté par VCD ou vCenter, à comparer puis approuver ; aucun identifiant n'est envoyé."""
    b = await corps(request)
    adr, ca = b.get("adresse"), b.get("ca_pem") or ""
    if not isinstance(adr, str) or not isinstance(ca, str) or not 0 < len(adr) <= 300 or len(ca) > 65536:
        raise HTTPException(400, "adresse invalide")
    try:
        r = await asyncio.to_thread(certificats.lire, adr, ca)
    except ValueError:
        raise HTTPException(400, "adresse invalide") from None
    except OSError as e:
        raise HTTPException(502, f"certificat illisible : {str(e)[:200]}") from None
    audit(request, "klab.certificat_lire", f"{r['hote']}:{r['port']}", {"empreinte": r["empreinte"]})
    return r


# ---------------------------------------------------------------------------------------------- sauvegardes
def _kbak(nom: str) -> Path:
    if not NOM_KBAK.fullmatch(nom or "") or ".." in nom:
        raise HTTPException(400, "nom de sauvegarde invalide")
    return SAUVEGARDES / nom


@app.get("/api/v1/klab/backups")
async def sauvegardes():
    out = []
    try:
        noms = os.listdir(SAUVEGARDES)
    except OSError:
        noms = []
    for n in sorted(noms, reverse=True):
        p = SAUVEGARDES / n
        if NOM_KBAK.fullmatch(n) and p.is_file() and not p.is_symlink():
            st = p.stat()
            out.append({"nom": n, "taille": st.st_size,
                        "date": time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(st.st_mtime))})
    return {"fichiers": out, "planification": socle.sauvegarde.statut(),
            "phrase_definie": bool(socle.acces.lire_secret("appbackup-phrase"))}


@app.post("/api/v1/klab/backups")
async def sauvegarde_creer(request: Request):
    b = await corps(request)
    phrase = b.get("phrase")
    if not isinstance(phrase, str) or not 12 <= len(phrase) <= 1024:
        raise HTTPException(400, "phrase de chiffrement : 12 caractères au moins")
    c = confirmation(b, request)        # le fichier contient tous les secrets du portail (chiffrés par la phrase)
    return await confirme(request, "sauvegarde_creer", phrase=phrase, auteur=acteur(request), confirmation=c)


@app.put("/api/v1/klab/backups/phrase")
async def sauvegarde_phrase_definir(request: Request):
    """Phrase des sauvegardes planifiées, détenue par root (confirmée) ; ksocle reçoit un marqueur pour autoriser la
    planification."""
    b = await corps(request)
    phrase = b.get("phrase")
    if not isinstance(phrase, str) or not 12 <= len(phrase) <= 1024:
        raise HTTPException(400, "phrase de chiffrement : 12 caractères au moins")
    c = confirmation(b, request)
    r = await confirme(request, "sauvegarde_phrase_definir", phrase=phrase, auteur=acteur(request),
                       confirmation=c)
    await asyncio.to_thread(socle.sauvegarde._sceller, "appbackup-phrase", MARQUEUR_PHRASE)
    return r


@app.get("/api/v1/klab/backups/{nom}")
async def sauvegarde_telecharger(nom: str, request: Request):
    p = _kbak(nom)
    if not p.is_file() or p.is_symlink():
        raise HTTPException(404, "sauvegarde introuvable")
    audit(request, "klab.sauvegarde_telecharger", nom)
    return FileResponse(p, media_type="application/octet-stream", filename=nom)


@app.delete("/api/v1/klab/backups/{nom}")
async def sauvegarde_supprimer(nom: str, request: Request):
    p = _kbak(nom)
    if not p.is_file() or p.is_symlink():
        raise HTTPException(404, "sauvegarde introuvable")
    c = confirmation(await corps(request), request)
    return await confirme(request, "sauvegarde_supprimer", nom=nom, auteur=acteur(request), confirmation=c)


@app.put("/api/v1/klab/backups/upload/{nom}")
async def sauvegarde_envoi(nom: str, request: Request):
    if _kbak(nom).exists():             # jamais d'écrasement d'une sauvegarde existante (revue A4)
        raise HTTPException(409, f"{nom} : une sauvegarde de ce nom existe déjà (la supprimer d'abord)")
    with _verrou_envoi:
        if ("kbak:" + nom) in _en_envoi:
            raise HTTPException(409, f"{nom} : envoi déjà en cours")
        _en_envoi.add("kbak:" + nom)
    try:
        n = await recevoir(SAUVEGARDES, nom, request, TAILLE_MAX_KBAK)
    finally:
        with _verrou_envoi:
            _en_envoi.discard("kbak:" + nom)
    audit(request, "klab.sauvegarde_envoi", nom, {"octets": n})
    return {"nom": nom, "octets": n}


@app.post("/api/v1/klab/backups/fetch")
async def sauvegarde_chercher(request: Request):
    """Copie dans le dossier local une sauvegarde de la destination réglée (SMB, NFS, SFTP, dossier), pour l'aperçu et
    la restauration."""
    b = await corps(request)
    nom = str(b.get("nom") or "")
    cible = _kbak(nom)
    if cible.exists():
        raise HTTPException(409, f"{nom} : déjà dans le dossier local")

    def chercher():
        _, o = socle.sauvegarde._destination(None, None)
        fd, tmp = tempfile.mkstemp(dir=SAUVEGARDES, prefix=".recu-")
        os.close(fd)
        try:
            o.recuperer(nom, Path(tmp))
            os.chmod(tmp, 0o600)
            os.replace(tmp, cible)
        finally:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(tmp)
    try:
        await asyncio.to_thread(chercher)
    except Refus as e:
        raise HTTPException(e.code, e.corps(langue())["detail"]) from None
    audit(request, "klab.sauvegarde_chercher", nom)
    return {"nom": nom, "taille": cible.stat().st_size}


@app.post("/api/v1/klab/backups/{nom}/preview")
async def sauvegarde_apercu(nom: str, request: Request):
    _kbak(nom)
    b = await corps(request)
    return await appeler("sauvegarde_apercu", nom=nom, phrase=str(b.get("phrase") or ""))


@app.post("/api/v1/klab/backups/{nom}/restore")
async def sauvegarde_restaurer(nom: str, request: Request):
    _kbak(nom)
    b = await corps(request)
    if b.get("portee") not in ("tout", "donnees"):
        raise HTTPException(400, "portée : « tout » ou « donnees »")
    c = confirmation(b, request)
    r = await confirme(request, "sauvegarde_restaurer", nom=nom, phrase=str(b.get("phrase") or ""), portee=b["portee"],
                       auteur=acteur(request), confirmation=c)
    # secret du client compris : jamais rendu au navigateur
    r["connexion_reprise"] = await asyncio.to_thread(portail.reprendre, r.pop("connexion", None) or {})
    return r


async def recevoir(dossier: Path, nom: str, request: Request, maxi: int) -> int:
    """Corps brut écrit en flux dans `dossier` (disque de données), puis renommé."""
    try:
        attendu = int(request.headers.get("content-length") or 0)
    except ValueError:
        attendu = 0
    if attendu > maxi:
        raise HTTPException(413, "fichier trop gros")
    dossier.mkdir(mode=0o700, parents=True, exist_ok=True)
    st = os.statvfs(dossier)
    if st.f_bavail * st.f_frsize < RESERVE_DONNEES + attendu:
        raise HTTPException(507, "disque de données presque plein : envoi refusé")
    loop = asyncio.get_running_loop()
    fd, tmp = tempfile.mkstemp(dir=dossier, prefix=".envoi-")
    out = os.fdopen(fd, "wb")
    n, tampon, taille = 0, [], 0

    def vider(parts: list[bytes]) -> None:
        s = os.statvfs(dossier)
        if s.f_bavail * s.f_frsize < RESERVE_DONNEES:
            raise HTTPException(507, "disque de données presque plein : envoi arrêté")
        out.write(b"".join(parts))
    try:
        async for morceau in request.stream():
            n += len(morceau)
            if n > maxi:
                raise HTTPException(413, "fichier trop gros")
            tampon.append(morceau)
            taille += len(morceau)
            if taille >= 8 << 20:
                parts, tampon, taille = tampon, [], 0
                await loop.run_in_executor(None, vider, parts)
        if tampon:
            await loop.run_in_executor(None, vider, tampon)
        out.close()
        os.chmod(tmp, 0o600)
        with _verrou_envoi:
            os.replace(tmp, dossier / nom)
    except BaseException:
        out.close()
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    return n


# ============================================================================================== routes communes
socle.installer(app)
immuable = page_immuable.installer(app, socle, "klab")


@app.get("/", include_in_schema=False)
async def accueil():
    return FileResponse(STATIQUE / "index.html", headers={"Cache-Control": "no-cache"})


# interface commune (socle d'administration, charte, composant Ports) servie depuis ksocle (copie figée app/_vendor),
# avant le dossier statique de l'administration
app.mount("/static/socle", StaticFiles(directory=Path(ksocle.chemin_web()) / "socle"), name="ksocle-socle")
app.mount("/static/charte", StaticFiles(directory=Path(ksocle.chemin_web()) / "charte"), name="ksocle-charte")


@app.get("/static/ports-view.js", include_in_schema=False)
def ports_view():
    return FileResponse(Path(ksocle.chemin_web()) / "ports-view.js", media_type="text/javascript")


app.mount("/static", StaticFiles(directory=STATIQUE), name="static")
