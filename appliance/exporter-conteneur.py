#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Fabrique la sauvegarde .kbak d'une instance klab en CONTENEURS (stack Docker Compose : postgres, backend,
worker, guac-tunnel, guacd, edge), à restaurer sur l'appliance immuable (Appliance › Sauvegarde › Restaurer). Même
format que les sauvegardes faites par l'appliance (norme docs/norme-sauvegarde-applis.md, appliance/klab_socle) :

  base.dump             pg_dump au format « custom » de la base (pg_dump -Fc, fait AVANT, à la main, en lecture seule sur le conteneur postgres) ;
  labs-overrides.yaml   labs modifiés depuis l'administration (copie de /data/labs-overrides.yaml du backend) ;
  config.json           réglages du portail et secrets, lus dans le fichier .env de la stack (--env) : fournisseur OIDC,
                        groupes, VCD (+ certificat d'autorité de --ca), vCenter, rebond, quotas, mots de passe des labs
                        et KLAB_SECRET_KEY (clé des mots de passe de lab chiffrés en base). Sans --env :
                        --secret-key-fichier seul (sauvegarde « données » : base, labs, clé ; restaurer avec la
                        portée « données »).

Usage (sur une machine qui a python3, python3-cryptography, python3-yaml et zstd ou python3-zstandard, depuis le dépôt
klab ; rien n'est modifié dans les fichiers lus) :
  python3 appliance/exporter-conteneur.py --dump base.dump --overrides labs-overrides.yaml \
      (--env .env [--ca prod-ca.pem] | --secret-key-fichier cle.txt) --phrase-fichier phrase.txt --sortie <dossier>
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

RACINE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RACINE / "appliance"))
sys.path.insert(0, str(RACINE / "backend" / "app" / "_vendor"))

from ksocle import kbak  # noqa: E402

import klab_socle  # noqa: E402,F401  (déclaration : avant le moteur commun)
from ksocle.appliance import moteur  # noqa: E402,F401

from klab_socle import configuration as c  # noqa: E402
from klab_socle import sauvegarde  # noqa: E402

BOOL = {"1": True, "true": True, "yes": True, "on": True, "0": False, "false": False, "no": False, "off": False}


def lire_env(p: Path) -> dict:
    """Fichier .env de Docker Compose : CLE=valeur, guillemets simples ou doubles retirés, commentaires ignorés."""
    return lire_env_texte(p.read_text(encoding="utf-8"))


def lire_env_texte(texte: str) -> dict:
    """Variables du .env."""
    d = {}
    for ligne in texte.splitlines():
        ligne = ligne.strip()
        if not ligne or ligne.startswith("#") or "=" not in ligne:
            continue
        k, v = ligne.split("=", 1)
        k, v = k.strip(), v.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
            v = v[1:-1]
        d[k] = v
    return d


def liste(v: str) -> list[str]:
    return [x.strip() for x in (v or "").split(",") if x.strip()]


def booleen(e: dict, k: str, defaut: bool) -> bool:
    v = e.get(k)
    return defaut if v in (None, "") else BOOL.get(v.strip().lower(), defaut)


def application(e: dict, vcd_ca: str = "", vcenter_ca: str = "") -> dict:
    """Sections de la configuration signée ; variable absente ou vide : valeur d'usine."""
    out = {}
    for s, champs in c.SECTIONS.items():
        out[s] = {}
        for k, (defaut, _, var, _) in champs.items():
            v = e.get(f"KLAB_{var}", "") if var else ""
            if v:
                out[s][k] = booleen(e, f"KLAB_{var}", defaut) if isinstance(defaut, bool) else int(v) if isinstance(defaut, int) \
                    else liste(v) if isinstance(defaut, list) else v
    out["vcd"]["ca_pem"], out["vcenter"]["ca_pem"] = vcd_ca, vcenter_ca
    return c.valider_sections(out)


def connexion(e: dict, ca: str = "") -> dict:
    """Connexion des utilisateurs : reprise par l'administration de l'appliance si aucun fournisseur n'y est encore réglé."""
    g = lambda k, d="": e.get("KLAB_" + k) or d   # noqa: E731
    return {"emetteur": g("OIDC_ISSUER"), "client_id": g("OIDC_CLIENT_ID", "klab"), "secret": g("OIDC_CLIENT_SECRET"),
            "type_client": "confidentiel" if g("OIDC_CLIENT_SECRET") else "public", "auth_client": "auto",
            "portees": g("OIDC_SCOPES", "openid profile email"), "claim_groupes": g("OIDC_GROUPS_CLAIM", "groups"),
            "claim_utilisateur": g("OIDC_USERNAME_CLAIM", "preferred_username"), "ca_pem": ca,
            "groupes_admin": liste(g("ADMIN_GROUPS")), "groupes_lecture": liste(g("RO_GROUPS")),
            "prefixe_labs": g("LAB_GROUP_PREFIX", "dl-")}


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--dump", required=True, help="pg_dump -Fc de la base klab")
    p.add_argument("--overrides", help="copie de /data/labs-overrides.yaml (facultatif : aucun lab modifié)")
    p.add_argument("--env", help="copie du fichier .env de la stack (paramètres et secrets)")
    p.add_argument("--ca", help="certificat d'autorité de VCD (fichier de KLAB_VCD_CA_BUNDLE)")
    p.add_argument("--vcenter-ca", help="certificat d'autorité de vCenter (fichier de KLAB_VCENTER_CA_BUNDLE)")
    p.add_argument("--oidc-ca", help="certificat d'autorité du fournisseur OIDC (fichier de KLAB_OIDC_CA_BUNDLE)")
    p.add_argument("--secret-key-fichier", help="sans --env : fichier contenant KLAB_SECRET_KEY")
    p.add_argument("--phrase-fichier", required=True, help="fichier texte : phrase de la sauvegarde (12 car. min.)")
    p.add_argument("--sortie", required=True, help="dossier où écrire le .kbak")
    p.add_argument("--hote", default="klab", help="nom d'hôte inscrit dans la sauvegarde")
    a = p.parse_args()
    phrase = Path(a.phrase_fichier).read_text(encoding="utf-8").strip()
    kbak.verifier_phrase(phrase)
    dump = Path(a.dump)
    if dump.read_bytes()[:5] != b"PGDMP":
        sys.exit("--dump : archive pg_dump au format « custom » (-Fc) attendue")
    if shutil.which("pg_restore"):
        r = subprocess.run(["pg_restore", "--list", str(dump)], capture_output=True, text=True)
        if r.returncode or "TABLE DATA public lab_session" not in r.stdout:
            sys.exit(f"--dump : base klab illisible ou sans lab_session ({r.stderr.strip()[-200:]})")
    labs = None
    if a.overrides:
        labs = c.valider_labs(Path(a.overrides).read_text(encoding="utf-8"))
    if a.env:
        e = lire_env(Path(a.env))
        if (e.get("KLAB_OIDC_REDIRECT_PATH") or "/auth/callback") != "/auth/callback":
            sys.exit("KLAB_OIDC_REDIRECT_PATH différent de /auth/callback : l'appliance utilise /auth/callback")
        ca = ""
        if e.get("KLAB_OIDC_CA_BUNDLE") and not a.oidc_ca:
            sys.exit("KLAB_OIDC_CA_BUNDLE est défini : donner le fichier par --oidc-ca")
        if e.get("KLAB_VCD_CA_BUNDLE"):
            if not a.ca:
                sys.exit("KLAB_VCD_CA_BUNDLE est défini : donner le fichier par --ca")
            ca = Path(a.ca).read_text(encoding="utf-8")
        vca = ""
        if e.get("KLAB_VCENTER_CA_BUNDLE"):
            if not a.vcenter_ca:
                sys.exit("KLAB_VCENTER_CA_BUNDLE est défini : donner le fichier par --vcenter-ca")
            vca = Path(a.vcenter_ca).read_text(encoding="utf-8")
        app = application(e, ca, vca)       # contrôlée ici : refus clair maintenant, pas à la restauration
        cnx = connexion(e, Path(a.oidc_ca).read_text(encoding="utf-8") if a.oidc_ca else "")
        sec = {n: v for k, v in e.items() if k.startswith("KLAB_") and v and c.nom_secret(n := k.removeprefix("KLAB_"))}
        cle = e.get("KLAB_SECRET_KEY", "")
    else:
        if not a.secret_key_fichier:
            sys.exit("--env ou --secret-key-fichier requis (clé des mots de passe de lab chiffrés en base)")
        app, cnx, sec = {}, {}, {}
        t = Path(a.secret_key_fichier).read_text(encoding="utf-8").strip()
        if "\n" in t or t.startswith("KLAB_SECRET_KEY="):   # ligne du .env acceptée telle quelle
            t = lire_env_texte(t).get("KLAB_SECRET_KEY", "")
        cle = t
    if not cle:
        sys.exit("KLAB_SECRET_KEY absente ou vide : clé des mots de passe de lab introuvable")
    if len(cle) == 44 and re.fullmatch(r"[A-Za-z0-9_-]{43}=", cle):
        # forme d'une clé Fernet brute (fichier /data/.klab_secret.key) : l'appli dérive sa clé de la PHRASE
        # KLAB_SECRET_KEY (sha256) ; la clé brute donnée ici rendrait les mots de passe de lab illisibles
        sys.exit("SECRET_KEY ressemble à une clé Fernet brute : donner la phrase KLAB_SECRET_KEY du .env")
    with tempfile.TemporaryDirectory(prefix="klab-export-") as t:
        os.chmod(t, 0o700)
        shutil.copyfile(dump, os.path.join(t, "base.dump"))
        if labs:
            Path(t, "labs-overrides.yaml").write_text(labs, encoding="utf-8")
        conf = {"format": sauvegarde.FORMAT, "version": 1, "application": app, "secrets": sec, "cle_base": cle, "connexion": cnx}
        fd = os.open(os.path.join(t, "config.json"), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(conf, f, ensure_ascii=False, indent=1, sort_keys=True)
        version = (RACINE / "backend" / "VERSION").read_text().strip()
        nom = kbak.nom_fichier("klab", a.hote, version)
        Path(a.sortie).mkdir(parents=True, exist_ok=True)
        ent = kbak.creer(os.path.join(a.sortie, nom), appli="klab", version=version, hote=a.hote,
                         phrase=phrase, dossier=t, extra={"motif": "export de l'instance en conteneurs",
                                                          "portee": "tout" if a.env else "donnees"})
    print(f"{a.sortie}/{nom} : {ent['taille']} octets, {ent['elements']} éléments "
          f"({'base, labs, configuration et secrets' if a.env else 'base, labs et clé'})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
