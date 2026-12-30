#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Captures de l'interface d'administration de l'appliance klab, lancée par tools/demo/lancer_admin.py.

Chaque écran en clair ET sombre, français ET anglais : admin-<écran>-<fr|en>-<clair|sombre>.png dans le dossier de
sortie. Les erreurs de la console (clés i18n absentes comprises) sont listées à la fin ; code de sortie 1 s'il y en a.

Usage (interpréteur ayant Playwright) :
  python captures_admin.py --compte '<ligne PRET du harnais --mode compte>' \
      [--premier '<ligne PRET du harnais --mode premier>'] [--totp '<ligne PRET du harnais --mode compte --totp>'] \
      --sortie <dossier> [--seulement portail,systeme-immuable]
La page « Système immuable » est celle de ksocle.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from playwright.sync_api import sync_playwright

LANGUES = ("fr", "en")
THEMES = ("clair", "sombre")
LARGEUR, HAUTEUR = 1440, 900


def pret(ligne: str) -> dict:
    return json.loads(ligne.split("PRET ", 1)[1] if "PRET " in ligne else ligne)


class Capteur:
    def __init__(self, nav, sortie: Path, seulement: set[str]):
        self.nav, self.sortie, self.seulement = nav, sortie, seulement
        self.erreurs: list[str] = []
        self.fichiers: list[Path] = []
        self.remplacements: list[list[str]] = []

    def contexte(self, langue: str, theme: str):
        ctx = self.nav.new_context(viewport={"width": LARGEUR, "height": HAUTEUR}, locale="fr-FR" if langue == "fr" else "en-GB",
                                   color_scheme="light" if theme == "clair" else "dark", accept_downloads=False,
                                   bypass_csp=True)    # attentes de Playwright (évaluation) ; la page reste servie avec sa CSP
        ctx.add_init_script(f"localStorage.setItem('klab.lang','{langue}');localStorage.setItem('klab.theme','{theme}')")
        pg = ctx.new_page()
        pg.on("console", lambda m, l=langue, t=theme: m.type == "error" and self.erreurs.append(f"[{l}/{t}] {m.text}"))
        pg.on("pageerror", lambda e, l=langue, t=theme: self.erreurs.append(f"[{l}/{t}] {e}"))
        return ctx, pg

    def voulu(self, nom: str) -> bool:
        return not self.seulement or nom in self.seulement

    def masquer(self, pg) -> None:
        """Remplace dans la page le dossier jetable du harnais (chemin du poste) par le chemin réel de l'appliance et
        le nom du poste qui fait tourner le harnais par celui de la machine simulée (aucun nom local dans les images)."""
        pg.evaluate("""([rempl]) => {
          const w = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
          for (let n = w.nextNode(); n; n = w.nextNode()) {
            let v = n.nodeValue;
            for (const [a, b] of rempl) if (a && v.includes(a)) v = v.split(a).join(b);
            if (v !== n.nodeValue) n.nodeValue = v;
          }
          document.querySelectorAll('input').forEach(i => { for (const [a, b] of rempl) if (a && i.value.includes(a)) i.value = i.value.split(a).join(b); });
        }""", [self.remplacements])

    def prendre(self, pg, nom: str, langue: str, theme: str, plein: bool = True, element=None) -> None:
        pg.wait_for_timeout(350)
        self.masquer(pg)
        f = self.sortie / f"admin-{nom}-{langue}-{theme}.png"
        if element is not None:
            element.screenshot(path=str(f))
        else:
            pg.screenshot(path=str(f), full_page=plein)
        self.fichiers.append(f)
        print(f, flush=True)


def connecter(pg, url: str, info: dict, mdp: str | None = None) -> None:
    pg.goto(url + "#/tableau")
    pg.wait_for_selector("#cx-u", timeout=15000)
    pg.fill("#cx-u", info["utilisateur"])
    pg.fill("#cx-p", mdp or info["mot_de_passe"])
    pg.click("#f-cnx button[type=submit]")


def attendre_appli(pg) -> None:
    pg.wait_for_function("!document.body.classList.contains('mode-plein')", timeout=15000)
    pg.wait_for_selector("#app .ph, #app .card", timeout=15000)
    pg.wait_for_timeout(500)


def aller(pg, ancre: str, attente: str = "#app .card") -> None:
    pg.evaluate(f"location.hash = {json.dumps(ancre)}")
    pg.wait_for_selector(attente, timeout=15000)
    pg.wait_for_function("!document.querySelector('#app .chargement')", timeout=15000)
    pg.wait_for_timeout(400)


def confirmer(pg, info: dict) -> None:
    """Remplit la fenêtre de confirmation (nom de la machine, mot de passe de l'appliance) et valide."""
    pg.wait_for_selector("#cf-nom", timeout=10000)
    pg.fill("#cf-nom", info["machine"])
    pg.fill("#cf-mdp", info["mot_de_passe_appliance"])
    pg.click(".kl-dlg button[type=submit]")
    pg.wait_for_selector("#cf-nom", state="detached", timeout=15000)


def ecrans_compte(c: Capteur, info: dict, langue: str, theme: str) -> None:
    ctx, pg = c.contexte(langue, theme)
    url = info["url"]
    pg.goto(url)
    pg.wait_for_selector("#cx-u", timeout=15000)
    pg.wait_for_timeout(300)
    if c.voulu("connexion"):
        c.prendre(pg, "connexion", langue, theme, plein=False)
    connecter(pg, url, info)
    pg.wait_for_timeout(800)
    attendre_appli(pg)
    vues = [
        ("tableau", "#/tableau", "#app .card"),
        ("portail", "#/klab-portal", "#app .kl-portail"),
        ("systeme-immuable", "#/immuable", "#im-zone .mv [data-mv]"),
        ("sauvegardes-appliance", "#/appbackup?onglet=appliance", "#bk-liste .tbl"),
        ("sauvegarde-planification", "#/appbackup?onglet=planification", "#svp-form form"),
        ("acces", "#/access", "#app .socle-onglets"),
        ("alertes", "#/alerts", "#app .card"),
        ("securite", "#/security", "#app .card"),
        ("journal", "#/audit", "#app .card"),
        ("configuration", "#/settings", "#app .card"),
        ("ports", "#/ports", "#ports-vue *"),
        ("a-propos", "#/about", "#app .card"),
    ]
    for nom, ancre, attente in vues:
        if not c.voulu(nom):
            continue
        aller(pg, ancre, attente)
        c.prendre(pg, nom, langue, theme)
    if c.voulu("portail-confirmation"):
        aller(pg, "#/klab-portal", "#app .kl-portail")
        pg.click("[data-grp=quotas] > summary")
        pg.fill("#pf-quotas-max_active_labs", "12")
        pg.wait_for_timeout(200)
        c.prendre(pg, "portail-modifie", langue, theme)
        pg.click("[data-enreg]")
        pg.wait_for_selector("#cf-nom", timeout=10000)
        pg.fill("#cf-nom", info["machine"])
        c.prendre(pg, "portail-confirmation", langue, theme, plein=False)
        pg.keyboard.press("Escape")
        pg.wait_for_timeout(300)
        pg.click("[data-annuler]")
    if c.voulu("sauvegarde-restauration"):
        aller(pg, "#/appbackup?onglet=appliance", "#bk-liste .tbl")
        pg.locator("[data-restaurer]").last.click()
        pg.wait_for_selector("#rs-phrase", timeout=10000)
        pg.fill("#rs-phrase", "phrase-de-demonstration")
        pg.click(".kl-dlg form button[type=submit]")
        pg.wait_for_selector("input[name=rs-portee]", timeout=15000)
        c.prendre(pg, "sauvegarde-restauration", langue, theme, plein=False)
        pg.click(".kl-dlg [data-go]")
        pg.wait_for_selector("#cf-nom", timeout=10000)
        c.prendre(pg, "sauvegarde-restauration-confirmation", langue, theme, plein=False)
        confirmer(pg, info)
        pg.wait_for_selector("#rw-etat .resultat", timeout=30000)
        c.prendre(pg, "sauvegarde-restauration-attente", langue, theme, plein=False)
        pg.click(".dlg [data-ok]")
    if c.voulu("menu-utilisateur"):
        pg.click("#tb-user")
        pg.wait_for_timeout(300)
        c.prendre(pg, "menu-utilisateur", langue, theme, plein=False)
        pg.keyboard.press("Escape")
    ctx.close()


def ecrans_premier(c: Capteur, info: dict, langue: str, theme: str) -> None:
    ctx, pg = c.contexte(langue, theme)
    pg.goto(info["url"])
    pg.wait_for_selector("#w-code", timeout=15000)
    c.prendre(pg, "assistant-code", langue, theme, plein=False)
    pg.fill("#w-code", info["code_enrolement"])
    pg.click("#w-f button[type=submit]")
    pg.wait_for_selector("#w-p", timeout=15000)
    c.prendre(pg, "assistant-compte", langue, theme, plein=False)
    ctx.close()


def ecrans_totp(c: Capteur, info: dict, langue: str, theme: str) -> None:
    ctx, pg = c.contexte(langue, theme)
    connecter(pg, info["url"], info)
    pg.wait_for_selector("img[src^='data:image'], svg.qr, .qr", timeout=15000)
    pg.wait_for_timeout(400)
    c.prendre(pg, "totp-qr", langue, theme, plein=False)
    ctx.close()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--compte", required=True)
    ap.add_argument("--premier")
    ap.add_argument("--totp")
    ap.add_argument("--sortie", required=True, type=Path)
    ap.add_argument("--seulement", default="")
    ap.add_argument("--langues", default="fr,en")
    ap.add_argument("--themes", default="clair,sombre")
    o = ap.parse_args()
    o.sortie.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as p:
        nav = p.chromium.launch(executable_path=os.environ.get("PLAYWRIGHT_CHROMIUM") or None)
        c = Capteur(nav, o.sortie, {x for x in o.seulement.split(",") if x})
        for ligne in (o.compte, o.premier, o.totp):
            if ligne:
                c.remplacements.append([pret(ligne)["dossier"] + "/admin", "/var/lib/klab/data"])
                c.remplacements.append([pret(ligne)["dossier"], "/var/lib/klab"])
        c.remplacements.append([os.uname().nodename, pret(o.compte)["machine"]])
        for langue in o.langues.split(","):
            for theme in o.themes.split(","):
                ecrans_compte(c, pret(o.compte), langue, theme)
                if o.premier and (c.voulu("assistant-code") or c.voulu("assistant-compte")):
                    ecrans_premier(c, pret(o.premier), langue, theme)
                if o.totp and c.voulu("totp-qr"):
                    ecrans_totp(c, pret(o.totp), langue, theme)
        nav.close()
    for e in c.erreurs:
        print("ERREUR", e)
    print(f"{len(c.fichiers)} captures, {len(c.erreurs)} erreurs")
    return 1 if c.erreurs else 0


if __name__ == "__main__":
    sys.exit(main())
