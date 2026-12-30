#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Captures d'écran du portail de labs sur le harnais de démonstration local (l'administration 5480 a son propre
harnais : lancer_admin.py).

Lance tools/demo/lancer.py (une fois par scénario : administrateur, utilisateur simple, catalogue vide, VCD
injoignable), pilote Chromium par Playwright, écrit les PNG dans --sortie puis arrête tout. Rien ne sort de
127.0.0.1 : toute requête vers une autre adresse est bloquée.

Noms de fichiers : <ecran>-<theme>-<langue>.png (theme = clair | sombre, langue = fr | en) : le portail sur la charte
commune propose clair, sombre, français et anglais, soit quatre combinaisons par écran. Les captures « avant refonte »
(portail sombre et français seulement, interface Appliance) ont été faites avec la version 699cfd9 de ce fichier.

Usage (interpréteur ayant Playwright, ex. ~/.local/kstore-tools/venv) :
  ~/.local/kstore-tools/venv/bin/python tools/demo/captures.py --racine <dossier backend> --sortie <dossier>
        [--python-backend .local/venv/bin/python]
"""
from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit

from playwright.sync_api import sync_playwright

DEPOT = Path(__file__).resolve().parents[2]
LANCER = Path(__file__).resolve().parent / "lancer.py"
LARGEUR, HAUTEUR = 1440, 900

# Client Guacamole factice servi à la place de /guac/guacamole-common.js (aucun vrai tunnel RDP dans le harnais) :
# la fenêtre RDP reste dans son état « Connexion… », tel qu'elle l'affiche avant la réponse du rebond.
GUAC_FACTICE = """
window.Guacamole = {
  WebSocketTunnel: function () {},
  Client: function () {
    var self = this, el = document.createElement('div');
    var disp = { getElement: function () { return el; }, scale: function () {}, onresize: null };
    this.getDisplay = function () { return disp; };
    this.connect = function () { setTimeout(function () { if (self.onstatechange) self.onstatechange(1); }, 50); };
    this.sendSize = this.disconnect = this.sendMouseState = this.sendKeyEvent = function () {};
  },
  Mouse: function () {}, Keyboard: function () {}, StringReader: function () {}, StringWriter: function () {}
};
window.Guacamole.Mouse.State = function () {};
"""


# Préparation de la page juste avant la capture : la notification passagère est masquée.
JS_PREPARER = """() => { const t = document.getElementById('toast'); if (t) t.hidden = true; }"""


# ============================================================================================== harnais
class Harnais:
    """Une instance de lancer.py (sous-processus) ; lit la ligne PRET puis vide la sortie en arrière-plan."""

    def __init__(self, python: str, racine: str, *options: str) -> None:
        self.cmd = [python, str(LANCER), "--racine", racine, "--port", "0", *options]
        self.p = None
        self.info: dict = {}
        self.journal: list[str] = []

    def __enter__(self) -> "Harnais":
        self.p = subprocess.Popen(self.cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
        limite = time.monotonic() + 120
        while time.monotonic() < limite:
            ligne = self.p.stdout.readline()
            if not ligne:
                break
            self.journal.append(ligne.rstrip())
            if ligne.startswith("PRET "):
                self.info = json.loads(ligne[5:])
                threading.Thread(target=self._vider, daemon=True).start()
                return self
            if ligne.startswith("ECHEC"):
                break
        self.__exit__(None, None, None)
        raise RuntimeError("le harnais n'a pas démarré :\n" + "\n".join(self.journal[-30:]))

    def _vider(self) -> None:
        for ligne in self.p.stdout:
            self.journal.append(ligne.rstrip())

    def __exit__(self, *exc) -> None:
        if self.p and self.p.poll() is None:
            self.p.send_signal(signal.SIGTERM)
            try:
                self.p.wait(timeout=45)
            except subprocess.TimeoutExpired:
                self.p.kill()
                self.p.wait()


# ============================================================================================== navigateur
class Captures:
    def __init__(self, pw, sortie: Path) -> None:
        self.nav = pw.chromium.launch()
        self.sortie = sortie
        self.faites: list[str] = []

    def contexte(self, largeur=LARGEUR, hauteur=HAUTEUR, theme="dark", init: str = "", locale: str = "fr-FR"):
        ctx = self.nav.new_context(viewport={"width": largeur, "height": hauteur}, color_scheme=theme,
                                   locale=locale, timezone_id="Europe/Paris")

        def filtre(route):
            hote = urlsplit(route.request.url).hostname or ""
            if hote in ("127.0.0.1", "localhost"):
                return route.continue_()
            return route.abort()
        ctx.route("**/*", filtre)
        ctx.route("**/guac/guacamole-common.js",
                  lambda r: r.fulfill(status=200, content_type="application/javascript", body=GUAC_FACTICE))
        if init:
            ctx.add_init_script(init)
        return ctx

    def prendre(self, page, nom: str, pleine: bool = True) -> None:
        """Capture d'écran. Pleine page : la fenêtre est agrandie à la hauteur du document (sinon les éléments
        fixes, comme l'en-tête du portail, se dessinent au milieu de l'image). Avant la capture : notification
        passagère retirée (elle se superposerait au contenu)."""
        page.wait_for_timeout(350)
        page.evaluate(JS_PREPARER)
        chemin = self.sortie / f"{nom}.png"
        taille = page.viewport_size
        if pleine:
            page.evaluate("window.scrollTo(0, 0)")
            haut = page.evaluate("Math.max(document.documentElement.scrollHeight, document.body.scrollHeight)")
            if haut > taille["height"]:
                page.set_viewport_size({"width": taille["width"], "height": haut})
                page.wait_for_timeout(250)
        page.screenshot(path=str(chemin), full_page=False)
        if page.viewport_size != taille:
            page.set_viewport_size(taille)
        self.faites.append(chemin.name)
        print(f"  {chemin.name}", flush=True)

    def fermer(self) -> None:
        self.nav.close()


# ============================================================================================== portail
# Le portail (charte commune) propose les thèmes clair et sombre et les langues française et anglaise : chaque écran
# est capturé dans les quatre combinaisons. Thème et langue sont posés avant le premier rendu par les clés
# « klab.theme » / « klab.lang » du navigateur, comme les mémorise le menu utilisateur.
COMBINAISONS = [("clair", "light", "fr"), ("sombre", "dark", "fr"), ("clair", "light", "en"), ("sombre", "dark", "en")]


def contexte_portail(c: Captures, theme: str, th: str, lang: str, largeur=LARGEUR, hauteur=HAUTEUR):
    init = f"try{{localStorage.setItem('klab.theme','{theme}');localStorage.setItem('klab.lang','{lang}');}}catch(e){{}}"
    return c.contexte(largeur=largeur, hauteur=hauteur, theme=th, init=init,
                      locale="fr-FR" if lang == "fr" else "en-GB")


def vignette_chargee(p) -> None:
    p.wait_for_function("document.getElementById('thumbImg').complete && "
                        "document.getElementById('thumbImg').naturalWidth > 10")


def titre_lab_charge(p) -> None:
    p.wait_for_function("document.getElementById('runTitle').textContent.trim() !== 'Lab'")


def portail_admin(c: Captures, h: Harnais) -> None:
    """Portail vu par un administrateur (scénario complet)."""
    b, s = h.info["http"], h.info["sessions"]
    for theme, th, lang in COMBINAISONS:
        suf = f"-{theme}-{lang}"
        ctx = contexte_portail(c, theme, th, lang)
        p = ctx.new_page()
        p.goto(b + "/")
        p.wait_for_selector(".lab-card")
        c.prendre(p, "catalogue-cartes" + suf)
        p.click("#tb-user")
        p.wait_for_selector("#menu-user:not([hidden])")
        c.prendre(p, "menu-utilisateur" + suf, pleine=False)
        p.keyboard.press("Escape")
        p.click('#viewToggle [data-view="list"]')
        p.wait_for_selector(".lab-row")
        c.prendre(p, "catalogue-liste" + suf)
        p.click('#viewToggle [data-view="cards"]')
        p.wait_for_selector(".lab-card")
        p.click('#catChips .tag-chip:has-text("stockage")')
        c.prendre(p, "catalogue-filtre" + suf)
        p.click('#catChips .tag-chip:has-text("annuaire")')
        p.click('#filterLogic [data-logic="and"]')
        p.wait_for_selector(".catalog-empty")
        c.prendre(p, "catalogue-aucun-resultat" + suf)
        p.click("#clearFilters")
        p.click('#filterLogic [data-logic="or"]')

        p.goto(b + "/lab.html?lab=catalogue-lab_annuaire-multisite")
        p.wait_for_selector("#labSpecs li")
        c.prendre(p, "fiche-lab" + suf)
        p.goto(b + "/lab.html?lab=catalogue-lab_san-iscsi")
        p.wait_for_selector("#maintBanner:not([hidden])")
        c.prendre(p, "fiche-lab-maintenance-admin" + suf)
        p.goto(b + "/lab.html?lab=catalogue-lab_routage-bgp")
        p.wait_for_selector("#maintToggle")
        p.click("#maintToggle")
        p.wait_for_selector(".dlg:not([hidden])")
        c.prendre(p, "fiche-lab-confirmation-maintenance" + suf, pleine=False)
        p.keyboard.press("Escape")
        p.goto(b + "/lab.html?lab=catalogue-lab_inexistant")
        p.wait_for_selector("#labDetail .vide")
        c.prendre(p, "fiche-lab-inconnu" + suf)

        p.goto(b + "/lab-running.html?sid=" + s["actif"])
        p.wait_for_selector("#accessZone:not([hidden])")
        p.wait_for_selector("#guideZone:not([hidden])")
        vignette_chargee(p)
        c.prendre(p, "lab-actif" + suf)
        p.click("#togglePwd")
        c.prendre(p, "lab-actif-mots-de-passe" + suf)
        p.click("#snapCreateBtn")
        p.wait_for_selector("#snapFeedback.ok")
        c.prendre(p, "lab-actif-snapshot-cree" + suf, pleine=False)
        p.click("#destroyBtn")
        p.wait_for_selector(".dlg:not([hidden])")
        c.prendre(p, "lab-actif-confirmation-detruire" + suf, pleine=False)
        p.keyboard.press("Escape")
        p.click("#captureBtn")
        p.wait_for_selector(".dlg:not([hidden])")
        c.prendre(p, "lab-actif-confirmation-capture" + suf, pleine=False)
        p.keyboard.press("Escape")
        for cle, nom in (("preparation", "lab-preparation"), ("file", "lab-file-attente"), ("erreur", "lab-erreur")):
            p.goto(b + "/lab-running.html?sid=" + s[cle])
            titre_lab_charge(p)
            p.wait_for_timeout(300)
            c.prendre(p, nom + suf)

        p.goto(b + "/sessions.html")
        p.wait_for_selector("#sessActive tr td")
        c.prendre(p, "sessions" + suf)
        p.goto(b + "/sessions.html#historique")
        p.wait_for_selector("#sessHistory tr td .pill")
        c.prendre(p, "historique" + suf)

        p.goto(b + "/admin.html")
        p.wait_for_selector("#adminLabs .edit-btn")
        p.wait_for_selector("#adminSessions .pill")
        c.prendre(p, "administration" + suf)
        p.click("#adminQueue tr:first-child .btn-danger")
        p.wait_for_selector(".dlg:not([hidden])")
        c.prendre(p, "administration-confirmation-retirer" + suf, pleine=False)
        p.keyboard.press("Escape")
        p.click("#adminLabs tr:first-child .edit-btn")
        p.wait_for_selector("#labModal:not([hidden])")
        p.wait_for_selector("#boxList .box-row-rebond")
        c.prendre(p, "administration-edition-lab" + suf, pleine=False)
        p.evaluate("document.getElementById('labModalBody').scrollTop = 1e6")
        c.prendre(p, "administration-edition-lab-box" + suf, pleine=False)
        p.click("#labCancel")
        p.click("#labCreateBtn")
        p.wait_for_selector("#labModal:not([hidden])")
        c.prendre(p, "administration-nouveau-lab" + suf, pleine=False)
        p.evaluate("document.getElementById('labModalBody').scrollTop = 1e6")
        c.prendre(p, "administration-nouveau-lab-box" + suf, pleine=False)
        p.click("#labCancel")

        r = ctx.new_page()
        r.set_viewport_size({"width": 1300, "height": 850})
        r.goto(b + "/rdp-window.html?sid=" + s["actif"])
        r.wait_for_selector("#connDot.reco")
        r.wait_for_function("['Connexion…', 'Connecting…'].includes(document.getElementById('connTitle').textContent)")
        c.prendre(r, "rdp-connexion" + suf, pleine=False)
        r.goto(b + "/rdp-window.html?sid=" + s["preparation"])
        r.wait_for_selector("#status.erreur")
        c.prendre(r, "rdp-erreur" + suf, pleine=False)
        ctx.close()

        ctx = contexte_portail(c, theme, th, lang, largeur=1024, hauteur=768)
        p = ctx.new_page()
        p.goto(b + "/")
        p.wait_for_selector(".lab-card")
        c.prendre(p, "catalogue-cartes-1024" + suf)
        p.goto(b + "/lab-running.html?sid=" + s["actif"])
        p.wait_for_selector("#accessZone:not([hidden])")
        vignette_chargee(p)
        c.prendre(p, "lab-actif-1024" + suf)
        ctx.close()


def portail_utilisateur(c: Captures, h: Harnais) -> None:
    """Portail vu par un utilisateur non administrateur."""
    b, s = h.info["http"], h.info["sessions"]
    for theme, th, lang in COMBINAISONS:
        suf = f"-{theme}-{lang}"
        ctx = contexte_portail(c, theme, th, lang)
        p = ctx.new_page()
        p.goto(b + "/")
        p.wait_for_selector(".lab-card")
        c.prendre(p, "catalogue-utilisateur" + suf)
        p.goto(b + "/lab.html?lab=catalogue-lab_san-iscsi")
        p.wait_for_selector("#maintBanner:not([hidden])")
        c.prendre(p, "fiche-lab-maintenance-utilisateur" + suf)
        p.goto(b + "/lab.html?lab=catalogue-lab_routage-bgp")
        p.wait_for_selector("#startBtn:not([disabled])")
        p.click("#startBtn")                    # un lab déjà actif : le portail propose de l'ouvrir (409)
        p.wait_for_selector(".dlg:not([hidden])")
        c.prendre(p, "fiche-lab-deja-actif" + suf, pleine=False)
        p.keyboard.press("Escape")
        p.goto(b + "/lab-running.html?sid=" + s["actif"])
        p.wait_for_selector("#accessZone:not([hidden])")
        vignette_chargee(p)
        c.prendre(p, "lab-actif-utilisateur" + suf)
        p.goto(b + "/sessions.html")
        p.wait_for_selector("#sessActive tr td")
        c.prendre(p, "sessions-utilisateur" + suf)
        p.goto(b + "/sessions.html#historique")
        p.wait_for_selector("#sessHistory tr td .pill")
        c.prendre(p, "historique-utilisateur" + suf)
        p.goto(b + "/admin.html")
        p.wait_for_selector("#adminMain .vide")
        c.prendre(p, "administration-refusee-utilisateur" + suf)
        ctx.close()


def portail_vide(c: Captures, h: Harnais) -> None:
    b = h.info["http"]
    for theme, th, lang in COMBINAISONS:
        suf = f"-{theme}-{lang}"
        ctx = contexte_portail(c, theme, th, lang)
        p = ctx.new_page()
        p.goto(b + "/")
        p.wait_for_selector(".catalog-empty")
        c.prendre(p, "catalogue-vide" + suf)
        p.goto(b + "/sessions.html")
        p.wait_for_selector("#sessActive tr td")
        c.prendre(p, "sessions-vide" + suf)
        p.goto(b + "/sessions.html#historique")
        p.wait_for_selector("#sessHistory tr td")
        c.prendre(p, "historique-vide" + suf)
        p.goto(b + "/admin.html")
        p.wait_for_selector("#adminLabs tr td")
        p.wait_for_selector("#adminQueue tr td")
        c.prendre(p, "administration-vide" + suf)
        ctx.close()


def portail_vcd_injoignable(c: Captures, h: Harnais) -> None:
    b = h.info["http"]
    for theme, th, lang in COMBINAISONS:
        ctx = contexte_portail(c, theme, th, lang)
        p = ctx.new_page()
        p.goto(b + "/")
        p.wait_for_selector(".lab-card")
        p.wait_for_selector("#catalogBanner.note-warn")
        c.prendre(p, f"catalogue-vcd-injoignable-{theme}-{lang}")
        ctx.close()


# ============================================================================================== programme
def main() -> int:
    ap = argparse.ArgumentParser(description="Captures d'écran du portail de labs sur le harnais local.")
    ap.add_argument("--racine", required=True, help="dossier backend de l'appli à capturer")
    ap.add_argument("--sortie", required=True, help="dossier des PNG")
    ap.add_argument("--python-backend", default=str(DEPOT / ".local" / "venv" / "bin" / "python"),
                    help="interpréteur ayant les dépendances du backend (lance lancer.py)")
    o = ap.parse_args()
    sortie = Path(o.sortie).resolve()
    sortie.mkdir(parents=True, exist_ok=True)
    racine = str(Path(o.racine).resolve())
    py = o.python_backend

    with sync_playwright() as pw:
        c = Captures(pw, sortie)
        try:
            print("== portail : administrateur", flush=True)
            with Harnais(py, racine) as h:
                portail_admin(c, h)
            print("== portail : utilisateur simple", flush=True)
            with Harnais(py, racine, "--utilisateur-simple") as h:
                portail_utilisateur(c, h)
            print("== portail : catalogue vide", flush=True)
            with Harnais(py, racine, "--scenario", "vide") as h:
                portail_vide(c, h)
            print("== portail : VCD injoignable", flush=True)
            with Harnais(py, racine, "--scenario", "vcd-injoignable") as h:
                portail_vcd_injoignable(c, h)
        finally:
            c.fermer()
    print(f"{len(c.faites)} captures dans {sortie}", flush=True)
    return 0


if __name__ == "__main__":
    os.environ.setdefault("PLAYWRIGHT_BROWSERS_PATH", str(Path.home() / ".cache" / "ms-playwright"))
    sys.exit(main())
