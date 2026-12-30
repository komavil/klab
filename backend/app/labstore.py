# klab — persistance + validation des labs édités/créés (administration)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Stockage durable des labs modifiés ou créés depuis la section Administration.

`labs.yaml` est bâti dans l'image Docker (lecture seule, source upstream du dépôt).
Les modifications faites par un admin NE sont PAS écrites dedans — elles le seraient
dans le conteneur et perdues au prochain rebuild. Elles sont écrites dans un fichier
d'overrides sur le volume persistant `/data` (`KLAB_LABS_OVERRIDES`).

Le catalogue (`catalog.load_metadata`) fusionne « baked labs.yaml » + overrides au
chargement : les entrées d'overrides remplacent/ajoutent celles du fichier bâti, par
clé de lab. Une modif survit donc à un rebuild de l'image (le volume est conservé).

Sécurité :
  - toutes les entrées sont validées ici côté serveur (types, IP, proto, clé unique) ;
  - jamais de mot de passe en clair : le formulaire fournit un NOM DE VARIABLE D'ENV
    (`pwd_env`) ; un littéral `pwd` n'est toléré que s'il est explicitement présent
    (secret de lab non sensible) ;
  - aucune concaténation de YAML : on écrit des structures Python validées via
    `yaml.safe_dump` (pas d'injection possible), en écriture atomique (os.replace).
"""
from __future__ import annotations

import ipaddress
import contextvars
import os
import re
import tempfile
import threading

import yaml

from .config import settings
from .env import lire

# Valeurs connues côté front (icônes/accents de app.js, protos de la table d'accès).
ACCENTS = {"cyan", "magenta", "orange", "violet", "green"}
ICONS = {"directory", "shield", "grid", "storage", "nodes", "san", "cube"}
PROTOS = {"RDP", "SSH", "HTTPS", "HTTP", "VNC"}
SPEC_KEYS = ("vms", "vcpu", "ram_gb", "storage_gb", "lease_h")

LAB_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,120}$")   # = nom de vApp template VCD
ENV_VAR_RE = re.compile(r"^[A-Z][A-Z0-9_]{0,80}$")
# variables de mot de passe qu'un lab peut nommer (pwd_env) : mots de passe de lab et des rebonds SEULEMENT, jamais
# un secret du portail (VCD, vCenter, OIDC, clés) qu'un administrateur du portail ferait afficher ou envoyer aux VM
PWD_ENV_RE = re.compile(r"^KLAB_(LAB_[A-Z0-9_]{1,40}_PASSWORD|REBOND_(RDP|DOMAIN)_PASSWORD)$")


def pwd_env_autorise(nom) -> bool:
    return isinstance(nom, str) and bool(PWD_ENV_RE.fullmatch(nom))


def pwd_env_valeur(nom) -> str:
    """Mot de passe nommé par un lab (pwd_env autorisé seulement) ; vide si absent."""
    return (lire(nom, "") or "") if pwd_env_autorise(nom) else ""
WALLPAPER_RE = re.compile(r"^[A-Za-z0-9._-]{1,60}$")

_write_lock = threading.Lock()

_HEADER = (
    "# klab — overrides de labs (édités/créés depuis l'administration).\n"
    "# Fichier GÉNÉRÉ sur le volume persistant, fusionné par-dessus labs.yaml.\n"
    "# Ne pas éditer à la main : il est réécrit à chaque enregistrement admin.\n"
)


class LabValidationError(ValueError):
    """Entrée de lab invalide (remontée en HTTP 422 par l'API)."""


# --------------------------------------------------------------------------- #
#  Lecture des overrides
# --------------------------------------------------------------------------- #
def overrides_mtime() -> float:
    try:
        return settings.LABS_OVERRIDES.stat().st_mtime
    except FileNotFoundError:
        return 0.0


def load_overrides() -> dict:
    """Overrides persistés (ou {'labs': {}} si le fichier n'existe pas encore)."""
    try:
        with settings.LABS_OVERRIDES.open(encoding="utf-8") as f:
            data = yaml.safe_load(f) or {}
    except FileNotFoundError:
        return {"labs": {}}
    if not isinstance(data, dict):
        return {"labs": {}}
    labs = data.get("labs")
    if not isinstance(labs, dict):
        data["labs"] = {}
    return data


def override_keys() -> set[str]:
    return set((load_overrides().get("labs") or {}).keys())


# --------------------------------------------------------------------------- #
#  Validation
# --------------------------------------------------------------------------- #
def _str(v, field: str, *, required: bool = False, maxlen: int = 20000) -> str:
    if v is None:
        v = ""
    if not isinstance(v, (str, int, float)):
        raise LabValidationError(f"{field} : chaîne attendue")
    v = str(v).strip()
    if required and not v:
        raise LabValidationError(f"{field} : obligatoire")
    if len(v) > maxlen:
        raise LabValidationError(f"{field} : trop long (max {maxlen})")
    return v


def _str_list(v, field: str) -> list[str]:
    if v in (None, ""):
        return []
    if isinstance(v, str):
        v = [x.strip() for x in v.split(",")]
    if not isinstance(v, list):
        raise LabValidationError(f"{field} : liste attendue")
    out: list[str] = []
    for item in v:
        s = str(item).strip()
        if not s:
            continue
        if len(s) > 200:
            raise LabValidationError(f"{field} : élément trop long")
        out.append(s)
    return out


def _validate_box(box, i: int) -> dict:
    tag = f"box #{i + 1}"
    if not isinstance(box, dict):
        raise LabValidationError(f"{tag} : objet attendu")
    out: dict = {
        "vm_role": _str(box.get("vm_role"), f"{tag} rôle", required=True, maxlen=60),
        "vm_name": _str(box.get("vm_name"), f"{tag} nom de VM", required=True, maxlen=120),
    }
    ip = _str(box.get("ip"), f"{tag} IP", maxlen=45)
    if ip:
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            raise LabValidationError(f"{tag} : adresse IP invalide ({ip})")
        out["ip"] = ip
    out["access_user"] = _str(box.get("access_user"), f"{tag} utilisateur", maxlen=120)
    proto = (_str(box.get("access_proto"), f"{tag} protocole", maxlen=10) or "RDP").upper()
    if proto not in PROTOS:
        raise LabValidationError(f"{tag} : protocole inconnu (attendu {sorted(PROTOS)})")
    out["access_proto"] = proto
    # Secret : nom de variable d'env prioritaire (jamais de mot de passe en clair
    # depuis le formulaire). Un littéral `pwd` n'est conservé que s'il est présent.
    pwd_env = _str(box.get("pwd_env"), f"{tag} variable d'env (mot de passe)", maxlen=80)
    pwd = box.get("pwd")
    if pwd_env:
        if not pwd_env_autorise(pwd_env):
            raise LabValidationError(
                f"{tag} : variable de mot de passe refusée ({pwd_env}) — attendu KLAB_LAB_<NOM>_PASSWORD, "
                f"KLAB_REBOND_RDP_PASSWORD ou KLAB_REBOND_DOMAIN_PASSWORD"
            )
        out["pwd_env"] = pwd_env
    elif isinstance(pwd, str) and pwd.strip():
        out["pwd"] = pwd.strip()
    return out


def validate_lab_entry(raw: dict) -> dict:
    """Valide et normalise une entrée de lab. Lève LabValidationError sinon."""
    if not isinstance(raw, dict):
        raise LabValidationError("payload invalide (objet attendu)")

    out: dict = {
        "title": _str(raw.get("title"), "Titre", required=True, maxlen=200),
        "category_label": _str(raw.get("category_label"), "Libellé de catégorie", maxlen=200),
        "short": _str(raw.get("short"), "Résumé", maxlen=2000),
        "description": _str(raw.get("description"), "Description", maxlen=8000),
        "documentation": _str(raw.get("documentation"), "Documentation", maxlen=20000),
    }

    icon = _str(raw.get("icon"), "Icône", maxlen=40) or "cube"
    if icon not in ICONS:
        raise LabValidationError(f"Icône inconnue (attendu {sorted(ICONS)})")
    out["icon"] = icon

    accent = _str(raw.get("accent"), "Accent", maxlen=40) or "cyan"
    if accent not in ACCENTS:
        raise LabValidationError(f"Accent inconnu (attendu {sorted(ACCENTS)})")
    out["accent"] = accent

    wallpaper = _str(raw.get("wallpaper"), "Fond", maxlen=60) or "generic"
    if not WALLPAPER_RE.match(wallpaper):
        raise LabValidationError("Fond : caractères autorisés A-Z, a-z, 0-9, . _ -")
    out["wallpaper"] = wallpaper

    brand = _str(raw.get("brand"), "Marque", maxlen=60)
    out["brand"] = brand or None

    out["categories"] = _str_list(raw.get("categories"), "Catégories")
    out["chips"] = _str_list(raw.get("chips"), "Étiquettes")

    groups = _str_list(raw.get("groups"), "Groupes d'accès")
    if groups:
        out["groups"] = groups

    rd = _str(raw.get("rebond_domain"), "Domaine du rebond", maxlen=64)
    if rd:
        out["rebond_domain"] = rd
    rn = _str(raw.get("rebond_name"), "Nom du rebond", maxlen=120)
    if rn:
        out["rebond_name"] = rn
    # Compte RDP du rebond éditable par lab (prioritaire sur les valeurs globales
    # KLAB_REBOND_RDP_USER / *_PASSWORD, cf. guacamole.build_rdp_token).
    # Le mot de passe est persisté EN CLAIR dans l'override /data (volume privé,
    # non versionné) — même endroit que les autres champs édités ; il n'est JAMAIS
    # journalisé ni renvoyé aux utilisateurs non-admin (cf. catalog.lab_detail).
    ru = _str(raw.get("rebond_user"), "Utilisateur du rebond", maxlen=120)
    if ru:
        out["rebond_user"] = ru
    rp = _str(raw.get("rebond_pass"), "Mot de passe du rebond", maxlen=200)
    if rp:
        out["rebond_pass"] = rp

    specs = raw.get("specs") or {}
    if not isinstance(specs, dict):
        raise LabValidationError("Caractéristiques : objet attendu")
    clean_specs: dict = {}
    for k in SPEC_KEYS:
        val = specs.get(k)
        if val in (None, "", []):
            continue
        try:
            n = int(val)
        except (TypeError, ValueError):
            raise LabValidationError(f"Caractéristique « {k} » : entier attendu")
        if n < 0 or n > 100000:
            raise LabValidationError(f"Caractéristique « {k} » : hors bornes (0–100000)")
        clean_specs[k] = n
    out["specs"] = clean_specs

    plan_raw = raw.get("access_plan") or []
    if not isinstance(plan_raw, list):
        raise LabValidationError("Plan d'accès : liste attendue")
    out["access_plan"] = [_validate_box(box, i) for i, box in enumerate(plan_raw)]

    # État de maintenance : booléen par lab, persisté dans l'override. Un lab en
    # maintenance reste visible (badge/bandeau) mais n'est pas déployable par un
    # utilisateur normal (cf. main.start_session). On ne l'écrit que s'il est vrai,
    # pour garder le YAML propre (absence = en service).
    if bool(raw.get("maintenance")):
        out["maintenance"] = True

    return out


# --------------------------------------------------------------------------- #
#  Écriture (atomique) d'un override de lab
# --------------------------------------------------------------------------- #
# Crochet de l'édition « appliance immuable » (posé par main.py) : reçoit le texte écrit, le fait signer dans la
# configuration de l'appliance (moteur root). Une erreur annule l'enregistrement (fichier remis à l'état précédent).
APRES_ECRITURE = None
# auteur inscrit dans le journal signé (posé par les routes d'administration : « portail:<upn> »)
AUTEUR: contextvars.ContextVar[str] = contextvars.ContextVar("auteur", default="administration-du-portail")


class LabSigningError(LabValidationError):
    pass


def _atomic_write(data: dict) -> None:
    path = settings.LABS_OVERRIDES
    avant = path.read_bytes() if path.exists() else None
    _atomic_write_fichier(data)
    if APRES_ECRITURE is not None:
        try:
            APRES_ECRITURE(path.read_text(encoding="utf-8"), AUTEUR.get())
        except Exception as e:  # noqa: BLE001 - remis à l'état précédent, erreur rendue à l'administrateur
            if avant is None:
                path.unlink(missing_ok=True)
            else:
                fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".labs-ovr-", suffix=".tmp")
                with os.fdopen(fd, "wb") as f:
                    f.write(avant)
                os.replace(tmp, path)
            raise LabSigningError(f"lab non enregistré : signature dans la configuration de l'appliance "
                                  f"refusée ({str(e)[:300]})") from None


def _atomic_write_fichier(data: dict) -> None:
    path = settings.LABS_OVERRIDES
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".labs-ovr-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(_HEADER)
            yaml.safe_dump(data, f, allow_unicode=True, sort_keys=True, default_flow_style=False)
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def save_lab(lab_id: str, entry: dict) -> dict:
    """Valide `entry` et persiste le lab `lab_id` dans les overrides. Retourne
    l'entrée normalisée telle qu'écrite."""
    lab_id = (lab_id or "").strip()
    if not LAB_ID_RE.match(lab_id):
        raise LabValidationError(
            "Clé de lab invalide : caractères autorisés A-Z, a-z, 0-9, . _ - (max 120). "
            "La clé doit correspondre au nom du vApp template VCD."
        )
    clean = validate_lab_entry(entry)
    with _write_lock:
        data = load_overrides()
        data.setdefault("labs", {})[lab_id] = clean
        _atomic_write(data)
    return clean


def set_maintenance(lab_id: str, current_entry: dict, on: bool) -> dict:
    """Bascule l'état de maintenance d'un lab et persiste l'override.

    `current_entry` est l'entrée FUSIONNÉE courante (baked ∪ override) : on la
    revalide/normalise puis on fixe le drapeau `maintenance`. Pour un lab « baked »
    (sans override), cela crée un override complet contenant toutes ses métadonnées
    — cohérent avec l'édition admin, et nécessaire car la fusion remplace l'entrée
    entière par clé (un override partiel écraserait le reste). L'écriture est atomique.
    Retourne l'entrée normalisée telle qu'écrite."""
    lab_id = (lab_id or "").strip()
    if not LAB_ID_RE.match(lab_id):
        raise LabValidationError(
            "Clé de lab invalide : caractères autorisés A-Z, a-z, 0-9, . _ - (max 120)."
        )
    if not isinstance(current_entry, dict):
        raise LabValidationError("lab inconnu")
    entry = dict(current_entry)
    entry["maintenance"] = bool(on)
    clean = validate_lab_entry(entry)
    with _write_lock:
        data = load_overrides()
        data.setdefault("labs", {})[lab_id] = clean
        _atomic_write(data)
    return clean
