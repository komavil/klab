"""Menu d'aide de klab : les quatre entrées (site, prérequis, documentation, base de connaissances) ouvrent les pages de klab sur
le site komavil, dans le portail comme dans l'administration. Le menu (aide.js) est joué sous node quand il est installé ;
réponses /api/v1/about et /api/v1/auth/methods : test_admin.py."""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from app import admin_ctl

STATIQUE = Path(__file__).resolve().parent.parent / "app"
AIDE_JS = STATIQUE / "_vendor" / "ksocle" / "web" / "socle" / "aide.js"


def test_serveur_donne_les_quatre_entrees():
    from ksocle.aide import ENTREES, liens_aide_langues
    a = admin_ctl.appli()
    liens = liens_aide_langues(a.nom, a.aide_base, a.aide)
    assert liens["fr"] == {"site": "https://komavil.eu/fr/klab/", "prerequis": "https://komavil.eu/fr/klab/prerequis/",
                           "documentation": "https://komavil.eu/fr/manuels/klab/", "kb": "https://komavil.eu/fr/klab/kb/"}
    assert liens["en"] == {"site": "https://komavil.eu/en/klab/", "prerequis": "https://komavil.eu/en/klab/requirements/",
                           "documentation": "https://komavil.eu/en/manuals/klab/", "kb": "https://komavil.eu/en/klab/kb/"}
    assert a.nom == "klab" and not a.aide and [list(liens[x]) for x in ("fr", "en")] == [list(ENTREES)] * 2


def test_interfaces_sans_surcharge():
    portail = (STATIQUE / "static" / "app.js").read_text(encoding="utf-8")
    admin = (STATIQUE / "static_admin" / "app.js").read_text(encoding="utf-8")
    assert "window.KAide.monter($('.brand', tb), { appli: 'klab', langue: LANGUE });" in portail
    assert "aide: {" not in admin and "SOCLE.aide" not in admin
    for f in (STATIQUE / "static").glob("*.html"):
        assert "data-ks-aide" not in f.read_text(encoding="utf-8"), f.name        # monté une seule fois, par app.js


@pytest.mark.skipif(not shutil.which("node"), reason="node absent")
def test_entrees_du_portail_comme_celles_du_serveur():
    from ksocle.aide import liens_aide
    script = f"""
const K = require({json.dumps(str(AIDE_JS))});
console.log(JSON.stringify(['fr', 'en'].map(langue => K.normaliser(undefined, {{ appli: 'klab', langue }}))));
"""
    r = subprocess.run(["node", "-e", script], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    for lg, recu in zip(("fr", "en"), json.loads(r.stdout)):
        assert {x["id"]: x["url"] for x in recu} == liens_aide("klab", lg)
