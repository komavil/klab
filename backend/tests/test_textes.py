# SPDX-License-Identifier: AGPL-3.0-or-later
"""Aucun message français des moteurs dans l'interface anglaise : tous les textes levés, rangés en base ou inscrits
au journal ont leur anglais (relevé dans le code, pas dans une liste tenue à la main), la traduction est entière,
et les textes saisis par l'utilisateur ne sont jamais traduits."""
import ast
import re
from pathlib import Path

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from app import main, textes
from app.textes_en import CATALOGUE

APP = Path(__file__).resolve().parents[1] / "app"
# connexion.py : motifs du journal seulement
# administration : phrases traduites dans la page (static_admin/i18n.js, table SX) ; console : langue de la console
HORS = {"textes.py", "textes_en.py", "admin_main.py", "admin_ctl.py", "connexion.py"}
# appels dont le texte n'atteint pas l'interface : journal du service, console, SQL, actions décrites en deux langues
MUETS = {"exception", "warning", "error", "info", "debug", "execute", "un", "lire", "RuntimeError", "add_argument",
         "Action", "_t", "compile", "print", "_log"}
MOTS = re.compile(r"[àâçéèêëîïôûùœÀÉÈÊÇ]|\b(?:le|la|les|un|une|des|du|de|et|ou|pas|non|sans|avec|sur|dans"
                  r"|par|pour|est"
                  r"|sont|vers|deux|aucun|aucune|trop|hors|inconnu|absent|jeton|serveur|fichier|adresse|manque"
                  r"|illisible|invalides?|refus|attendue?s?|inattendue?|impossible|introuvable|injoignable|certificat"
                  r"|connexion"
                  r"|commutateur|pont|envoi|requise?|canal|objet|racine|baies|ressources|facteurs|plateforme|noms"
                  r"|interrompue?|manquante?|vague|sortie|correction|cible|collecte|au plus|commande|parmi|confirmation"
                  r"|restante?s?|restant\(s\)|constructeur)\b|\b[ldnsc]'|\S : |[«»]", re.I)
TECHNIQUE = re.compile(r"\b(?:SELECT|UPDATE|INSERT|DELETE|CREATE)\b|\$\(|/dev/null|/etc/|^ AND |^<svg|^<!doctype html>"
                       r"|^(?:tr |p=|command -v|test -|for f in|if command)|SPDX|^# klab")
SQL_ERREUR = re.compile(r"\berreur='((?:[^']|'')+)'")

MINIMUM = 90
EXEMPLES = [
    ("Création du snapshot : échec VCD — délai de déploiement dépassé",
     "Snapshot creation: VCD failure — deployment timed out"),
    ("Mise sous tension des machines (2/5)", "Powering on the machines (2/5)"),
    ("destruction: tâche VCD en échec: canceled", "deletion: VCD task failed: canceled"),
    ("3 MAJ installée(s), redémarrage requis", "3 update(s) installed, restart required"),
]


def gabarit(n):
    """Texte d'une chaîne, d'une f-string ou d'une concaténation ; « {} » à la place des valeurs."""
    if isinstance(n, ast.Constant):
        return n.value if isinstance(n.value, str) else None
    if isinstance(n, ast.JoinedStr):
        return "".join(v.value if isinstance(v, ast.Constant) else "{}" for v in n.values)
    if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Add):
        a, b = gabarit(n.left), gabarit(n.right)
        return None if a is None and b is None else ("{}" if a is None else a) + ("{}" if b is None else b)
    return None


def messages_du_code(source: str) -> list[tuple[int, str]]:
    arbre = ast.parse(source)
    ignores = set()
    for n in ast.walk(arbre):
        corps = getattr(n, "body", None)
        if (isinstance(corps, list) and corps and isinstance(corps[0], ast.Expr)
                and isinstance(corps[0].value, ast.Constant)):
            ignores.add(id(corps[0].value))                                          # docstring
        deux = isinstance(n, (ast.Tuple, ast.List)) and len(n.elts) == 2 and all(gabarit(e) for e in n.elts)
        cles = [k.value for k in n.keys if isinstance(k, ast.Constant)] if isinstance(n, ast.Dict) else []
        if deux or "en" in cles or any(str(k).endswith("_en") for k in cles):    # français et anglais côte à côte
            ignores |= {id(c) for c in ast.walk(n)}
    vus = []

    def visite(n, appel):
        if id(n) in ignores or isinstance(n, ast.Compare):
            return
        if isinstance(n, ast.Call):
            appel = n.func.attr if isinstance(n.func, ast.Attribute) else getattr(n.func, "id", "")
            if appel in MUETS:
                return
        g = gabarit(n)
        if g is None:
            for c in ast.iter_child_nodes(n):
                visite(c, appel)
            return
        if " " in g.strip() and MOTS.search(g.replace("{}", "x")) and not TECHNIQUE.search(g):
            vus.append((n.lineno, g))
        vus.extend((n.lineno, m.replace("''", "'")) for m in SQL_ERREUR.findall(g) if " " in m)
        for c in ast.walk(n):
            if isinstance(c, ast.FormattedValue):
                visite(c.value, appel)

    visite(arbre, "")
    return vus


def relever():
    for f in sorted(APP.rglob("*.py")):
        if "_vendor" not in f.parts and f.name not in HORS:
            for ligne, g in messages_du_code(f.read_text(encoding="utf-8")):
                yield f"{f.relative_to(APP)}:{ligne}", g


def test_releve_des_messages():
    """Le relevé voit une f-string, une concaténation et un message imbriqué, pas un texte donné en anglais."""
    vus = [g for _, g in messages_du_code(
        "def f(a):\n    '''aide de la fonction'''\n    x = ('la cible', 'the target')\n"
        "    log.info('service de veille prêt')\n"
        "    raise Erreur('c.x', f'réponse de {a}' + (' (tâche en cours)' if a else ''))\n")]
    assert vus == ["réponse de {}{}"]
    assert len(list(relever())) > MINIMUM, "relevé cassé"


def test_messages_des_moteurs_traduits():
    connus = {fr for fr, _ in CATALOGUE}
    sans = [(ou, g) for ou, g in relever() if g not in connus]
    assert not sans, f"{len(sans)} message(s) sans anglais dans textes_en.py : {sans[:15]}"


def test_catalogue():
    assert len({fr for fr, _ in CATALOGUE}) == len(CATALOGUE), "message en double"
    for fr, en in CATALOGUE:
        assert fr.count("{}") == en.count("{}"), fr
        assert fr.strip() and en.strip(), fr
        reste = re.sub(r"\{\}|“[^”]*”|<[^>]*>|§.*|cle-maitre|hors-ligne", "", en)
        assert not re.search(r"[éèêàçùœ]|\b(?:le|les|une|des|du|pas|avec|dans|pour|est|aucune?)\b", reste), en


def test_phrase_entiere():
    """Un message imbriqué est traduit jusqu'au bout ; un message inconnu reste tel quel, jamais à moitié."""
    for fr, en in EXEMPLES:
        assert textes.traduire(fr, "en") == en
        assert textes.traduire(fr, "fr") == fr
    for inconnu in ("phrase que personne n'a écrite", "", None, 12):
        assert textes.traduire(inconnu, "en") == inconnu


LIGNE = dict.fromkeys(("id", "user_upn", "lab_id", "vapp_name", "rebond_ip", "lease_end", "created_at", "ready_at",
                       "destroyed_at", "progress"))


@pytest.mark.parametrize("langue", ["fr", "en"])
def test_portail_dans_la_langue_de_la_page(langue):
    """Étape et erreur d'une session, refus de l'API : dans la langue demandée ; titre du lab (saisi) inchangé."""
    i = ["fr", "en"].index(langue)
    jeton = textes.LANGUE.set(langue)
    try:
        r = main._row_public(LIGNE | {"status": "error", "lab_title": "Lab prêt", "step": "Lab prêt",
                                      "error": "délai de déploiement dépassé"})
    finally:
        textes.LANGUE.reset(jeton)
    assert (r["step"], r["lab_title"]) == (("Lab prêt", "Lab ready")[i], "Lab prêt")
    assert r["error"] == ("délai de déploiement dépassé", "deployment timed out")[i]

    c = TestClient(main.app, base_url="http://klab.test", follow_redirects=False)
    attendu = ("en-tête X-Requested-With manquant", "X-Requested-With header missing")[i]
    assert c.post("/api/sessions", headers={"X-Langue": langue}).json() == {"detail": attendu}
    assert c.post(f"/api/sessions?langue={langue}").json() == {"detail": attendu}
    r = c.get("/api/sessions", headers={"X-Langue": langue})
    assert r.status_code == 401 and r.json() == {"detail": ("non authentifié", "not signed in")[i]}


def test_refus_compose_traduit():
    """Un refus qui porte aussi des données garde les siennes : seule la phrase est traduite."""
    import asyncio
    import json
    jeton = textes.LANGUE.set("en")
    try:
        r = asyncio.run(main._refus(None, HTTPException(409, {
            "error": "lab_actif_existant", "message": "Vous avez déjà un lab actif. 1 lab à la fois.",
            "session": {"id": "1", "lab_title": "lab inconnu"}})))
    finally:
        textes.LANGUE.reset(jeton)
    d = json.loads(r.body)["detail"]
    assert d["message"] == "You already have an active lab. One lab at a time."
    assert d["error"] == "lab_actif_existant" and d["session"] == {"id": "1", "lab_title": "lab inconnu"}


def test_pages_du_portail_annoncent_leur_langue():
    """Chaque appel du portail dit sa langue ; sinon les messages suivraient le navigateur, pas le choix fait."""
    for nom in ("app.js", "rdp.js"):
        s = (APP / "static" / nom).read_text(encoding="utf-8")
        for m in re.finditer(r"\bfetch\((?:(?!\bfetch\()[\s\S]){0,400}", s):
            if "/thumbnail" not in m[0]:                       # envoi d'image, sans message affiché
                assert "LG" in m[0] or "'X-Langue'" in m[0], (nom, m[0][:120])
    assert "/events?langue=' + LANGUE" in (APP / "static" / "app.js").read_text(encoding="utf-8")


def test_messages_de_l_administration_dans_sx():
    """Page d'administration : chaque phrase de admin_main.py est dans la table SX ou un de ses motifs."""
    import json
    import subprocess
    vus = [g for _, g in messages_du_code((APP / "admin_main.py").read_text(encoding="utf-8"))]
    assert len(vus) > 20, "relevé cassé"
    js = ("const fs=require('fs'),vm=require('vm');const lire=f=>fs.readFileSync(process.argv[1]+'/'+f,'utf8');"
          "const c={window:{}};vm.createContext(c);const i=lire('i18n.js');"
          "vm.runInContext(i.slice(i.indexOf('window.SX')),c);const n=lire('noyau.js');"
          "const d=n.indexOf('const pli');"
          "vm.runInContext(\"const LANGUE='en';\"+n.slice(d,n.indexOf('/* ---',d))"
          "+';window.sx=sx',c);"
          "console.log(JSON.stringify(JSON.parse(process.argv[2]).filter(m=>c.window.sx(m)===m)))")
    r = subprocess.run(["node", "-e", js, str(APP / "static_admin"),
                        json.dumps([g.replace("{}", "7") for g in vus])], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert set(json.loads(r.stdout)) <= {"7 : {m}"}, r.stdout         # titre d'alerte du moteur, qui a son anglais
