#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""SBOM CycloneDX 1.5 (JSON) des composants que klab ajoute à l'image, écrit par build-appli.sh dans
/usr/lib/klab/sbom.cdx.json (page Sécurité de l'administration : KLAB_SBOM) et dans les livrables.

Composants : roues Python figées (wheels-<v>.txt : « <fichier .whl> sha256:<empreinte> »), modules npm du tunnel
Guacamole (npm-<v>.txt : « <nom> <version> sha512-<intégrité> »), copie figée de ksocle (_vendor/KSOCLE). Les paquets
Debian de l'image et les dépendances Python de l'interpréteur sont relevés par la page Sécurité elle-même
(dpkg-query, importlib.metadata) : ils ne sont pas répétés ici. guacd vient d'une image OCI amont (guacd-<v>.json,
empreinte gardée) : il figure comme composant « application » sans purl comparable.

Usage : sbom.py --version <v> --wheels <wheels.txt> --npm <npm.txt> [--ksocle <_vendor/KSOCLE>] [--guacd <json>]
        --sortie <sbom.cdx.json>
"""
from __future__ import annotations

import argparse
import json
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path

ROUE = re.compile(r"^(?P<nom>[A-Za-z0-9_.]+)-(?P<version>[0-9][A-Za-z0-9_.+!]*)-[^-]+-[^-]+-[^-]+\.whl$")


def roues(texte: str) -> list[dict]:
    out = []
    for ligne in texte.splitlines():
        p = ligne.split()
        if not p:
            continue
        m = ROUE.match(p[0])
        if not m:
            raise SystemExit(f"roue illisible : {p[0]}")
        nom = re.sub(r"[-_.]+", "-", m["nom"]).lower()
        c = {"type": "library", "name": nom, "version": m["version"], "purl": f"pkg:pypi/{nom}@{m['version']}",
             "bom-ref": f"pkg:pypi/{nom}@{m['version']}"}
        if len(p) > 1 and p[1].startswith("sha256:"):
            c["hashes"] = [{"alg": "SHA-256", "content": p[1].removeprefix("sha256:")}]
        out.append(c)
    return out


def npm(texte: str) -> list[dict]:
    out = []
    for ligne in texte.splitlines():
        p = ligne.split()
        if len(p) < 2:
            continue
        nom, version = p[0], p[1]
        if not re.fullmatch(r"[a-z0-9@/._-]{1,214}", nom) or not re.fullmatch(r"[0-9A-Za-z.+-]{1,64}", version):
            raise SystemExit(f"module npm illisible : {ligne}")
        out.append({"type": "library", "name": nom, "version": version, "purl": f"pkg:npm/{nom}@{version}",
                    "bom-ref": f"pkg:npm/{nom}@{version}"})
    return out


def ksocle(texte: str) -> list[dict]:
    m = re.search(r"ksocle-(\d+\.\d+\.\d+)-py3-none-any\.whl\s+sha256 ([0-9a-f]{64})", texte)
    if not m:
        return []
    return [{"type": "library", "name": "ksocle", "version": m[1], "bom-ref": f"ksocle@{m[1]}",
             "description": "bibliothèque commune figée (app/_vendor)",
             "hashes": [{"alg": "SHA-256", "content": m[2]}]}]


def guacd(doc: dict) -> list[dict]:
    ref = str(doc.get("reference") or doc.get("image") or "guacamole/guacd:1.6.0")[:200]
    emp = str(doc.get("digest") or doc.get("empreinte") or "")[:200]
    c = {"type": "application", "name": "guacd", "version": "1.6.0", "bom-ref": "guacd@1.6.0",
         "description": f"image OCI amont {ref}"}
    m = re.search(r"sha256:([0-9a-f]{64})", emp)
    if m:
        c["hashes"] = [{"alg": "SHA-256", "content": m[1]}]
    return [c]


def sbom(version: str, composants: list[dict], quand: datetime | None = None) -> dict:
    return {"bomFormat": "CycloneDX", "specVersion": "1.5", "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
            "metadata": {"timestamp": (quand or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                         "component": {"type": "application", "name": "klab", "version": version,
                                       "bom-ref": f"klab@{version}", "licenses": [{"license": {"id": "AGPL-3.0-or-later"}}]}},
            "components": composants}


def main(argv=None) -> int:
    a = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    a.add_argument("--version", required=True)
    a.add_argument("--wheels", required=True)
    a.add_argument("--npm", required=True)
    a.add_argument("--ksocle")
    a.add_argument("--guacd")
    a.add_argument("--sortie", required=True)
    o = a.parse_args(argv)
    if not re.fullmatch(r"\d+\.\d+\.\d+(-(alpha|beta|rc))?", o.version):
        raise SystemExit("version x.y.z attendue")
    c = roues(Path(o.wheels).read_text()) + npm(Path(o.npm).read_text())
    if o.ksocle:
        c += ksocle(Path(o.ksocle).read_text())
    if o.guacd:
        c += guacd(json.loads(Path(o.guacd).read_text()))
    Path(o.sortie).write_text(json.dumps(sbom(o.version, c), ensure_ascii=False, indent=1) + "\n")
    print(f"SBOM : {len(c)} composants -> {o.sortie}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
