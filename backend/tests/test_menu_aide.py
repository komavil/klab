"""Menu d'aide de klab : portail interne sans page publique. Le serveur d'administration masque les quatre entrées
kapsule par défaut de ksocle ; l'interface d'administration n'ajoute que « Prérequis » vers sa page locale Ports ;
le portail n'a aucune entrée (le logo reste un lien vers l'accueil). Le comportement du menu lui-même (aide.js) est
vérifié sous node quand node est installé ; réponses /api/v1/about et /api/v1/auth/methods : test_admin.py."""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from app import admin_ctl

STATIQUE = Path(__file__).resolve().parent.parent / "app"
AIDE_JS = STATIQUE / "_vendor" / "ksocle" / "web" / "socle" / "aide.js"


def test_serveur_masque_les_entrees_kapsule():
    from ksocle.aide import liens_aide_langues
    assert admin_ctl.AIDE == {"site": None, "prerequis": None, "documentation": None, "kb": None}
    a = admin_ctl.appli()
    assert a.aide == admin_ctl.AIDE
    assert liens_aide_langues(a.nom, a.aide_base, a.aide) == {"fr": {}, "en": {}}


def test_interfaces_sans_page_kapsule():
    portail = (STATIQUE / "static" / "app.js").read_text(encoding="utf-8")
    admin = (STATIQUE / "static_admin" / "app.js").read_text(encoding="utf-8")
    assert "const AIDE_LIENS = { site: null, prerequis: null, documentation: null, kb: null };" in portail
    assert "liens: AIDE_LIENS, defauts: false" in portail
    assert "data-ks-aide" not in portail          # sinon montage automatique avec les adresses kapsule par défaut
    assert "aide: { site: null, prerequis: location.origin + '/#/ports', documentation: null, kb: null }," in admin
    for f in (STATIQUE / "static").glob("*.html"):
        assert "data-ks-aide" not in f.read_text(encoding="utf-8"), f.name


@pytest.mark.skipif(not shutil.which("node"), reason="node absent")
def test_entrees_rendues_par_aide_js():
    """normaliser() d'aide.js avec les réglages de klab : portail → aucune entrée ; administration → Prérequis seul,
    vers la page Ports locale, même si /api/v1/auth/methods ne répond pas (adresses par défaut remplacées)."""
    script = f"""
const K = require({json.dumps(str(AIDE_JS))});
const portail = K.normaliser({{ site: null, prerequis: null, documentation: null, kb: null }},
                             {{ appli: 'klab', langue: 'fr', defauts: false }});
const page = {{ site: null, prerequis: 'https://klab.example.com:5480/#/ports', documentation: null, kb: null }};
const admin = K.normaliser(Object.assign({{}}, {{}}, page), {{ appli: 'klab', langue: 'fr', defauts: false }});
const repli = K.normaliser(Object.assign({{}}, K.liensDefaut('klab', 'en'), page), {{ appli: 'klab', langue: 'en', defauts: false }});
console.log(JSON.stringify({{ portail, admin, repli }}));
"""
    r = subprocess.run(["node", "-e", script], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    d = json.loads(r.stdout)
    assert d["portail"] == []
    attendu = [{"id": "prerequis", "url": "https://klab.example.com:5480/#/ports"}]
    assert d["admin"] == attendu and d["repli"] == attendu
