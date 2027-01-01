#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Captures du portail pour le site public : français et anglais en clair, catalogue aussi en sombre (1440×900).

  <python avec Playwright> tools/demo/captures_site.py --racine backend --sortie <dossier> --python-backend <python>
"""
import argparse
import sys
from pathlib import Path

from playwright.sync_api import sync_playwright

sys.path.insert(0, str(Path(__file__).resolve().parent))
from captures import Captures, Harnais, contexte_portail, titre_lab_charge, vignette_chargee  # noqa: E402


def main() -> None:
    a = argparse.ArgumentParser(description=__doc__)
    for o in ("--racine", "--sortie", "--python-backend"):
        a.add_argument(o, required=True)
    a = a.parse_args()
    sortie = Path(a.sortie).resolve()
    sortie.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as pw:
        c = Captures(pw, sortie)
        for lang in ("fr", "en"):
            with Harnais(a.python_backend, str(Path(a.racine).resolve()), "--langue", lang) as h:
                langue(c, h, lang)
        c.fermer()


def langue(c: Captures, h: Harnais, lang: str) -> None:
    b, s = h.info["http"], h.info["sessions"]
    for theme, th in (("clair", "light"), ("sombre", "dark")):
        p = contexte_portail(c, theme, th, lang).new_page()
        p.goto(b + "/")
        p.wait_for_selector(".lab-card")
        c.prendre(p, f"klab-tableau-de-bord-{theme}-{lang}", pleine=False)
        p.goto(b + "/lab-running.html?sid=" + s["actif"])
        p.wait_for_selector("#accessZone:not([hidden])")
        vignette_chargee(p)
        c.prendre(p, f"klab-lab-{lang}" if theme == "clair" else f"klab-lab-sombre-{lang}", pleine=False)
        if theme == "sombre":
            continue
        p.goto(b + "/lab.html?lab=catalogue-lab_annuaire-multisite")
        p.wait_for_selector("#labSpecs li")
        c.prendre(p, f"klab-fiche-{lang}", pleine=False)
        p.goto(b + "/lab-running.html?sid=" + s["file"])
        titre_lab_charge(p)
        p.wait_for_timeout(300)
        c.prendre(p, f"klab-file-attente-{lang}", pleine=False)
        p.goto(b + "/admin.html")
        p.wait_for_selector("#adminLabs .edit-btn")
        p.wait_for_selector("#adminSessions .pill")
        c.prendre(p, f"klab-administration-{lang}", pleine=False)


if __name__ == "__main__":
    main()
