# klab — catalogue : métadonnées (labs.yaml) + templates VCD réels
# SPDX-License-Identifier: AGPL-3.0-or-later
from __future__ import annotations

import time

import yaml

from . import labstore
from .auth import User
from .config import settings
from .vcd import VcdClient

_meta_cache: dict | None = None
_meta_mtime: tuple[float, float] = (0.0, 0.0)


def load_metadata() -> dict:
    """Charge les métadonnées des labs : labs.yaml bâti dans l'image FUSIONNÉ avec les
    overrides persistants (/data) édités/créés depuis l'administration.

    Les entrées d'overrides remplacent/ajoutent celles du fichier bâti, par clé de lab.
    Rechargé automatiquement dès que l'un des deux fichiers change (mtime)."""
    global _meta_cache, _meta_mtime
    path = settings.LABS_YAML
    try:
        baked_mtime = path.stat().st_mtime
    except FileNotFoundError:
        baked_mtime = 0.0
    key = (baked_mtime, labstore.overrides_mtime())
    if _meta_cache is None or key != _meta_mtime:
        baked: dict = {}
        if baked_mtime:
            with path.open(encoding="utf-8") as f:
                baked = yaml.safe_load(f) or {}
        overrides = labstore.load_overrides()
        _meta_cache = {
            "defaults": overrides.get("defaults") or baked.get("defaults") or {},
            "labs": {**(baked.get("labs") or {}), **(overrides.get("labs") or {})},
        }
        _meta_mtime = key
    return _meta_cache


def invalidate_cache() -> None:
    """Force le rechargement au prochain load_metadata (après un enregistrement admin)."""
    global _meta_cache
    _meta_cache = None


def lab_meta(lab_id: str) -> dict | None:
    return load_metadata().get("labs", {}).get(lab_id)


def _tags_of(meta: dict) -> dict:
    cats = meta.get("categories", []) or []
    brand = meta.get("brand")
    return {"categories": cats, "brand": brand}


def user_allowed(lab_id: str, meta: dict, user: User) -> bool:
    """Un admin voit tout ; un user voit les labs autorisés par ses dl-*.

    Autorisation : si le lab déclare `group` (ou `groups`), l'utilisateur doit en
    être membre ; sinon le lab est ouvert à tous les utilisateurs authentifiés.
    """
    if user.is_admin:
        return True
    needed = meta.get("groups") or ([meta["group"]] if meta.get("group") else [])
    if not needed:
        return True
    ugroups = {g.lower() for g in user.groups}
    return any(g.lower() in ugroups for g in needed)


async def build_catalog(user: User, vcd: VcdClient) -> dict:
    """Catalogue dynamique : templates VCD réels enrichis par labs.yaml, filtrés
    par les droits de l'utilisateur. Les tags proviennent des métadonnées.
    """
    md = load_metadata()
    try:
        templates = await vcd.list_lab_templates()
        tmpl_names = {t["name"] for t in templates}
        vcd_ok = True
    except Exception:
        # VCD injoignable : on expose quand même le catalogue connu via métadonnées,
        # marqué indisponible (le front peut l'indiquer). Jamais de 500 bloquant.
        tmpl_names = set(md.get("labs", {}).keys())
        vcd_ok = False

    labs = []
    all_categories: set[str] = set()
    all_brands: set[str] = set()
    for lab_id in sorted(tmpl_names):
        meta = md.get("labs", {}).get(lab_id)
        if not meta:
            # template présent dans VCD mais sans métadonnées : exposé en minimal
            meta = {"title": lab_id, "categories": [], "brand": None, "short": "",
                    "description": "", "specs": {}, "chips": []}
        if not user_allowed(lab_id, meta, user):
            continue
        tags = _tags_of(meta)
        all_categories.update(tags["categories"])
        if tags["brand"]:
            all_brands.add(tags["brand"])
        labs.append({
            "lab_id": lab_id,
            "title": meta.get("title", lab_id),
            "category_label": meta.get("category_label", ""),
            "icon": meta.get("icon", "cube"),
            "accent": meta.get("accent", "cyan"),
            "wallpaper": meta.get("wallpaper", "generic"),
            "short": _clean(meta.get("short", "")),
            "specs": meta.get("specs", {}),
            "tags": {"categories": tags["categories"], "brand": tags["brand"]},
            "available": vcd_ok,
            "maintenance": bool(meta.get("maintenance")),
        })

    return {
        "vcd_available": vcd_ok,
        "org": settings.VCD_ORG,
        "vdc": settings.VCD_VDC,
        "labs": labs,
        "facets": {
            "categories": sorted(all_categories),
            "brands": sorted(all_brands),
        },
        "generated_at": int(time.time()),
    }


async def lab_detail(lab_id: str, user: User, vcd: VcdClient) -> dict:
    meta = lab_meta(lab_id)
    if not meta:
        raise KeyError(lab_id)
    if not user_allowed(lab_id, meta, user):
        raise PermissionError(lab_id)
    return {
        "lab_id": lab_id,
        "title": meta.get("title", lab_id),
        "category_label": meta.get("category_label", ""),
        "icon": meta.get("icon", "cube"),
        "accent": meta.get("accent", "cyan"),
        "wallpaper": meta.get("wallpaper", "generic"),
        "short": _clean(meta.get("short", "")),
        "description": _clean(meta.get("description", "")),
        "documentation": (meta.get("documentation") or "").strip(),
        "chips": meta.get("chips", []),
        "specs": meta.get("specs", {}),
        "tags": _tags_of(meta),
        "maintenance": bool(meta.get("maintenance")),
    }


def _clean(s: str) -> str:
    return " ".join((s or "").split())
